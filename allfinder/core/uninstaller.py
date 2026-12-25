"""Safe, cross-platform removal of ``allfinder`` from the system and terminal.

Every deletion target is strictly validated before removal (never touches
filesystem roots, the user's home directory, unverified folders, or shared
external binaries such as ``subfinder``, ``amass``, ``httpx``, or ``nuclei``).
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

from allfinder.core.config import Config
from allfinder.core.updater import detect_install_mode
from allfinder.utils.subprocess import run_capture

_PYPROJECT_NAME_RE = re.compile(r'^\s*name\s*=\s*["\']allfinder["\']\s*$', re.MULTILINE)
_SCRIPT_NAMES = ("allfinder", "all_finder", "allfinder.exe", "all_finder.exe")


@dataclass(slots=True)
class RemovalItem:
    kind: str  # pipx | pip | script | data | venv | repo | out
    label: str
    path: Path | None = None
    requires_deferred: bool = False


@dataclass(slots=True)
class RemovalResult:
    label: str
    status: str  # removed | scheduled | skipped | failed
    message: str

    @property
    def ok(self) -> bool:
        return self.status in ("removed", "scheduled", "skipped")


def _is_within(child: Path, parent: Path) -> bool:
    try:
        child.resolve().relative_to(parent.resolve())
    except ValueError:
        return False
    return True


def _is_safe_path(path: Path) -> bool:
    """Reject root, user home, and overly shallow paths."""
    try:
        resolved = path.resolve()
        home = Path.home().resolve()
    except OSError:
        return False
    if resolved == resolved.parent:
        return False
    if resolved == home:
        return False
    if len(resolved.parts) < 3:
        return False
    return True


def _is_verified_repo(path: Path) -> bool:
    """Return True only when *path* looks like an actual allfinder checkout."""
    if not _is_safe_path(path):
        return False
    pyproject = path / "pyproject.toml"
    if not pyproject.is_file():
        return False
    try:
        text = pyproject.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    return bool(_PYPROJECT_NAME_RE.search(text))


def _is_safe_data_dir(path: Path) -> bool:
    if not _is_safe_path(path):
        return False
    resolved = path.resolve()
    env_home = os.environ.get("ALLFINDER_HOME")
    if env_home:
        try:
            if resolved == Path(env_home).resolve():
                return True
        except OSError:
            pass
    return resolved.name.lower() in (".allfinder", "allfinder")


def _is_safe_script(path: Path) -> bool:
    if path.name.lower() not in _SCRIPT_NAMES:
        return False
    if not path.is_file() and not path.is_symlink():
        return False
    return _is_safe_path(path)


def _find_stray_scripts(exclude_dirs: list[Path]) -> list[Path]:
    """Find ``allfinder`` / ``all_finder`` command shims in standard bin dirs."""
    candidates: list[Path] = []
    home = Path.home()
    dirs = [home / ".local" / "bin", Path(sys.executable).resolve().parent]
    seen: set[Path] = set()
    for d in dirs:
        if not d.is_dir():
            continue
        for name in _SCRIPT_NAMES:
            p = d / name
            if p in seen or not _is_safe_script(p):
                continue
            if any(_is_within(p, ex) for ex in exclude_dirs):
                continue
            seen.add(p)
            candidates.append(p)
    return candidates


def _default_repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def _schedule_deferred_delete(paths: list[Path]) -> tuple[bool, str]:
    """Delete locked Windows directories/files after the current process exits."""
    valid = [str(p.resolve()) for p in paths if _is_safe_path(p)]
    if not valid:
        return False, "no safe paths to schedule"
    pid = os.getpid()
    try:
        if os.name == "nt":
            fd, script_path = tempfile.mkstemp(prefix="allfinder_rm_", suffix=".ps1")
            lines = [
                f"while (Get-Process -Id {pid} -ErrorAction SilentlyContinue) "
                "{ Start-Sleep -Milliseconds 200 }",
            ]
            for target in valid:
                escaped = target.replace("'", "''")
                lines.append(
                    f"if (Test-Path -LiteralPath '{escaped}') {{ "
                    f"Remove-Item -LiteralPath '{escaped}' -Recurse -Force -ErrorAction SilentlyContinue }}"
                )
            lines.append("Remove-Item -LiteralPath $MyInvocation.MyCommand.Path -Force -ErrorAction SilentlyContinue")
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write("\n".join(lines) + "\n")
            flags = getattr(subprocess, "DETACHED_PROCESS", 0) | getattr(
                subprocess, "CREATE_NEW_PROCESS_GROUP", 0
            )
            subprocess.Popen(
                [
                    "powershell",
                    "-NoProfile",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-File",
                    script_path,
                ],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=flags,
                close_fds=True,
            )
            return True, script_path
        # POSIX fallback (normally immediate rmtree succeeds on POSIX)
        fd, script_path = tempfile.mkstemp(prefix="allfinder_rm_", suffix=".sh")
        lines = ["#!/bin/sh", f"while kill -0 {pid} 2>/dev/null; do sleep 0.2; done"]
        for target in valid:
            quoted = "'" + target.replace("'", "'\"'\"'") + "'"
            lines.append(f"rm -rf -- {quoted}")
        lines.append('rm -f -- "$0"')
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
        os.chmod(script_path, 0o700)
        subprocess.Popen(
            ["sh", script_path],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
            close_fds=True,
        )
        return True, script_path
    except OSError as exc:
        return False, str(exc)


def plan_removal(
    cfg: Config,
    *,
    keep_data: bool = False,
    keep_repo: bool = False,
    with_out: bool = False,
    repo_root: Path | None = None,
    cwd: Path | None = None,
) -> list[RemovalItem]:
    """Discover everything ``all_finder remove`` would uninstall or delete."""
    items: list[RemovalItem] = []
    mode, detected_root = detect_install_mode(repo_root)
    verified_repo: Path | None = None
    if detected_root is not None and _is_verified_repo(detected_root):
        verified_repo = detected_root.resolve()
    elif repo_root is not None and _is_verified_repo(repo_root):
        verified_repo = repo_root.resolve()
    elif _is_verified_repo(_default_repo_root()):
        verified_repo = _default_repo_root().resolve()

    exe_path = Path(sys.executable).resolve()
    dir_deletions: list[Path] = []

    if mode == "pipx" or shutil.which("pipx"):
        # pipx uninstall is attempted if we are running inside a pipx venv,
        # or if pipx is installed (run_removal checks actual presence before failing).
        if mode == "pipx":
            items.append(RemovalItem("pipx", "pipx package 'allfinder'"))

    venv_dir = (verified_repo / ".venv") if verified_repo is not None else None
    removing_repo = verified_repo is not None and not keep_repo
    removing_venv = (
        venv_dir is not None and venv_dir.is_dir() and _is_safe_path(venv_dir) and not keep_repo
    )

    exe_inside_venv = venv_dir is not None and _is_within(exe_path, venv_dir)
    if mode != "pipx" and not (removing_venv and exe_inside_venv):
        items.append(RemovalItem("pip", f"Python package 'allfinder' ({sys.executable})"))

    if not keep_data:
        data_dir = cfg.data_dir
        if data_dir.exists() and _is_safe_data_dir(data_dir):
            items.append(RemovalItem("data", f"config, keys, DB & data ({data_dir})", data_dir))

    if with_out:
        out_dir = ((cwd or Path.cwd()) / "out").resolve()
        if out_dir.is_dir() and out_dir.name == "out" and _is_safe_path(out_dir):
            items.append(RemovalItem("out", f"output directory ({out_dir})", out_dir))

    if removing_repo and verified_repo is not None:
        needs_defer = os.name == "nt" and _is_within(exe_path, verified_repo)
        items.append(
            RemovalItem(
                "repo",
                f"repository folder & virtualenv ({verified_repo})",
                verified_repo,
                requires_deferred=needs_defer,
            )
        )
        dir_deletions.append(verified_repo)
    elif removing_venv and venv_dir is not None:
        needs_defer = os.name == "nt" and _is_within(exe_path, venv_dir)
        items.append(
            RemovalItem(
                "venv",
                f"virtualenv ({venv_dir})",
                venv_dir,
                requires_deferred=needs_defer,
            )
        )
        dir_deletions.append(venv_dir)

    for script in _find_stray_scripts(dir_deletions):
        if mode == "pipx" and script.parent == Path.home() / ".local" / "bin":
            continue  # pipx uninstall removes its own shims cleanly
        needs_defer = os.name == "nt" and _is_within(script, exe_path.parent)
        items.append(
            RemovalItem(
                "script",
                f"command shim ({script})",
                script,
                requires_deferred=needs_defer,
            )
        )
    return items


async def _uninstall_pipx() -> RemovalResult:
    pipx_bin = shutil.which("pipx")
    if not pipx_bin:
        return RemovalResult("pipx package 'allfinder'", "skipped", "pipx not found on PATH")
    try:
        _, res = await run_capture([pipx_bin, "uninstall", "allfinder"], timeout=120, check=False)
    except TimeoutError:
        return RemovalResult("pipx package 'allfinder'", "failed", "pipx uninstall timed out")
    if res.returncode != 0:
        msg = res.stderr_text.strip() or f"pipx exited {res.returncode}"
        if "is not installed" in msg.lower():
            return RemovalResult("pipx package 'allfinder'", "skipped", "not installed in pipx")
        return RemovalResult("pipx package 'allfinder'", "failed", msg[:240])
    return RemovalResult("pipx package 'allfinder'", "removed", "uninstalled via pipx")


async def _uninstall_pip() -> RemovalResult:
    try:
        _, res = await run_capture(
            [sys.executable, "-m", "pip", "uninstall", "-y", "allfinder"],
            timeout=120,
            check=False,
        )
    except TimeoutError:
        return RemovalResult("Python package 'allfinder'", "failed", "pip uninstall timed out")
    if res.returncode != 0:
        msg = res.stderr_text.strip() or f"pip exited {res.returncode}"
        return RemovalResult("Python package 'allfinder'", "failed", msg[:240])
    return RemovalResult("Python package 'allfinder'", "removed", "uninstalled via pip")


async def execute_removal(items: list[RemovalItem]) -> tuple[int, list[RemovalResult]]:
    """Execute a previously planned list of :class:`RemovalItem` entries."""
    results: list[RemovalResult] = []
    deferred: list[RemovalItem] = []

    for item in items:
        if item.kind == "pipx":
            results.append(await _uninstall_pipx())
        elif item.kind == "pip":
            results.append(await _uninstall_pip())
        elif item.requires_deferred and item.path is not None:
            deferred.append(item)
        elif item.path is not None:
            if not _is_safe_path(item.path):
                results.append(
                    RemovalResult(item.label, "failed", "refused unsafe deletion path")
                )
                continue
            try:
                if item.path.is_dir() and not item.path.is_symlink():
                    shutil.rmtree(item.path)
                elif item.path.exists() or item.path.is_symlink():
                    item.path.unlink()
                else:
                    results.append(RemovalResult(item.label, "skipped", "already removed"))
                    continue
            except OSError as exc:
                if os.name == "nt":
                    deferred.append(item)
                else:
                    results.append(RemovalResult(item.label, "failed", str(exc)[:240]))
                continue
            results.append(RemovalResult(item.label, "removed", "deleted"))

    if deferred:
        ok, detail = _schedule_deferred_delete([i.path for i in deferred if i.path is not None])
        for item in deferred:
            if ok:
                results.append(
                    RemovalResult(
                        item.label,
                        "scheduled",
                        "will be removed right after this process exits",
                    )
                )
            else:
                results.append(
                    RemovalResult(
                        item.label,
                        "failed",
                        f"could not schedule removal ({detail}); delete manually: {item.path}",
                    )
                )

    exit_code = 0 if all(r.ok for r in results) else 1
    return exit_code, results
