"""Self-update from GitHub, data-file refresh, and optional external tool updates.

Supports three installation modes safely (no destructive ``git reset`` and no
``shell=True``):

- **git**: editable checkout cloned from GitHub (``git fetch`` + ``--ff-only``
  pull + editable ``pip install`` refresh).
- **pipx**: system-wide pipx install (``git ls-remote`` / GitHub API check +
  ``pipx install --force git+<url>@<branch>``).
- **pip**: standard venv / site-packages install (``git ls-remote`` / GitHub
  API check + ``python -m pip install --upgrade git+<url>@<branch>``).
"""

from __future__ import annotations

import json
import os
import re
import shutil
import sys
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx
from rich.console import Console

from allfinder.core.config import Config, write_private_text
from allfinder.core.http import sanitize_url
from allfinder.core.wordlists import DATA_FILES, is_fresh, path_for, update_all
from allfinder.utils.subprocess import run_capture

DEFAULT_REPO_URL = "https://github.com/Manjeet81/allfinder.git"
DEFAULT_BRANCH = "main"
INSTALL_META_FILE = "install.json"

_BRANCH_RE = re.compile(r"^[A-Za-z0-9._/\-]+$")
_SHA_RE = re.compile(r"^[0-9a-fA-F]{7,64}$")
_WIN_LOCK_HINTS = ("access is denied", "winerror 5", "winerror 32", "being used by another process")


@dataclass(slots=True)
class UpdateResult:
    component: str  # self | data | tools
    status: str  # updated | up_to_date | update_available | skipped | blocked | failed
    message: str
    local_sha: str | None = None
    remote_sha: str | None = None
    commits: list[str] | None = None

    @property
    def ok(self) -> bool:
        return self.status in ("updated", "up_to_date", "update_available", "skipped")


def validate_repo_url(url: str) -> str:
    """Allow only clean HTTPS repository URLs."""
    cleaned = url.strip()
    if not cleaned or cleaned.startswith("-") or any(ch.isspace() for ch in cleaned):
        raise ValueError(f"invalid repository URL: {url!r}")
    if any(ord(ch) < 32 for ch in cleaned):
        raise ValueError(f"invalid repository URL: {url!r}")
    parts = urlsplit(cleaned)
    if parts.scheme != "https" or not parts.netloc:
        raise ValueError(f"repository URL must use https://: {url!r}")
    return cleaned


def validate_branch(branch: str) -> str:
    """Allow only safe git branch names (prevents option injection)."""
    cleaned = branch.strip()
    if (
        not cleaned
        or cleaned.startswith("-")
        or ".." in cleaned
        or not _BRANCH_RE.match(cleaned)
    ):
        raise ValueError(f"invalid branch name: {branch!r}")
    return cleaned


def _repo_root() -> Path:
    # allfinder/core/updater.py -> <repo>/allfinder/core/updater.py
    return Path(__file__).resolve().parents[2]


def detect_install_mode(
    repo_root: Path | None = None, *, executable: str | None = None
) -> tuple[str, Path | None]:
    """Return ``("git", root)``, ``("pipx", None)``, or ``("pip", None)``."""
    candidate = repo_root if repo_root is not None else _repo_root()
    if (candidate / ".git").exists():
        return "git", candidate
    exe_parts = {p.lower() for p in Path(executable or sys.executable).parts}
    if "pipx" in exe_parts:
        return "pipx", None
    return "pip", None


def _meta_path(data_dir: Path) -> Path:
    return data_dir / INSTALL_META_FILE


def load_install_meta(data_dir: Path) -> dict[str, str]:
    p = _meta_path(data_dir)
    if not p.is_file():
        return {}
    try:
        raw = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(raw, dict):
        return {}
    return {str(k): str(v) for k, v in raw.items() if v is not None}


def save_install_meta(
    data_dir: Path,
    *,
    repo_url: str,
    branch: str,
    sha: str,
    mode: str,
) -> None:
    payload: dict[str, Any] = {
        "repo_url": repo_url,
        "branch": branch,
        "installed_sha": sha,
        "mode": mode,
        "updated_at": datetime.now(UTC).isoformat(),
    }
    write_private_text(_meta_path(data_dir), json.dumps(payload, indent=2) + "\n")


def _github_api_commit_url(repo_url: str, branch: str) -> str | None:
    parts = urlsplit(repo_url)
    if parts.hostname != "github.com":
        return None
    slug = parts.path.strip("/")
    if slug.endswith(".git"):
        slug = slug[:-4]
    if slug.count("/") != 1:
        return None
    return f"https://api.github.com/repos/{slug}/commits/{branch}"


def _short(sha: str | None) -> str:
    return sha[:7] if sha else "unknown"


def _is_win_exe_lock(text: str) -> bool:
    low = text.lower()
    return any(hint in low for hint in _WIN_LOCK_HINTS)


async def _fetch_remote_sha(repo_url: str, branch: str) -> tuple[str | None, str | None]:
    """Return ``(sha, error)`` using ``git ls-remote``, falling back to GitHub API."""
    git_bin = shutil.which("git")
    if git_bin:
        try:
            lines, res = await run_capture(
                [git_bin, "ls-remote", "--", repo_url, f"refs/heads/{branch}"],
                timeout=30,
                check=False,
            )
            if res.returncode == 0:
                for line in lines:
                    sha = line.split()[0].strip() if line.strip() else ""
                    if _SHA_RE.match(sha):
                        return sha.lower(), None
                return None, f"branch {branch!r} not found at {sanitize_url(repo_url)}"
        except (OSError, TimeoutError) as exc:
            err_msg = str(exc)
        else:
            err_msg = res.stderr_text.strip() or f"git ls-remote exited {res.returncode}"
    else:
        err_msg = "git not installed"

    api_url = _github_api_commit_url(repo_url, branch)
    if api_url is None:
        return None, err_msg
    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(20, connect=10)) as client:
            resp = await client.get(
                api_url,
                headers={"Accept": "application/vnd.github+json", "User-Agent": "allfinder-updater"},
            )
        if resp.status_code >= 400:
            return None, f"GitHub API HTTP {resp.status_code} for {branch!r}"
        data = resp.json()
        sha = str(data.get("sha") or "") if isinstance(data, dict) else ""
        if _SHA_RE.match(sha):
            return sha.lower(), None
        return None, "GitHub API response did not contain a commit SHA"
    except (httpx.HTTPError, ValueError) as exc:
        return None, f"{err_msg}; GitHub API fallback failed: {exc}"


def _clean_error(text: str, redact: Any = None) -> str:
    msg = text.strip().splitlines()[-1] if text.strip() else "unknown error"
    msg = sanitize_url(msg)[:240]
    return redact(msg) if callable(redact) else msg


async def _update_git_checkout(
    cfg: Config,
    repo_root: Path,
    *,
    branch: str | None,
    check_only: bool,
    force: bool,
    redact: Any,
    console: Console,
) -> UpdateResult:
    git_bin = shutil.which("git")
    if not git_bin:
        return UpdateResult("self", "failed", "git is required to update a git checkout")

    target_branch = branch
    if not target_branch:
        b_lines, b_res = await run_capture(
            [git_bin, "-C", str(repo_root), "rev-parse", "--abbrev-ref", "HEAD"],
            timeout=15,
            check=False,
        )
        detected = b_lines[0].strip() if b_res.returncode == 0 and b_lines else ""
        target_branch = detected if detected and detected != "HEAD" else DEFAULT_BRANCH
    target_branch = validate_branch(target_branch)

    # Read origin URL for metadata
    r_lines, _ = await run_capture(
        [git_bin, "-C", str(repo_root), "remote", "get-url", "origin"],
        timeout=15,
        check=False,
    )
    origin_url = r_lines[0].strip() if r_lines else DEFAULT_REPO_URL

    l_lines, l_res = await run_capture(
        [git_bin, "-C", str(repo_root), "rev-parse", "HEAD"],
        timeout=15,
        check=False,
    )
    if l_res.returncode != 0 or not l_lines:
        return UpdateResult("self", "failed", "could not read local git commit")
    local_sha = l_lines[0].strip().lower()

    console.print(f"  [dim]checking GitHub ({target_branch})...[/dim]")
    try:
        _, f_res = await run_capture(
            [git_bin, "-C", str(repo_root), "fetch", "--quiet", "origin", target_branch],
            timeout=60,
            check=False,
        )
    except TimeoutError:
        return UpdateResult("self", "failed", "timed out connecting to GitHub", local_sha=local_sha)
    if f_res.returncode != 0:
        return UpdateResult(
            "self",
            "failed",
            f"git fetch failed: {_clean_error(f_res.stderr_text, redact)}",
            local_sha=local_sha,
        )

    fh_lines, fh_res = await run_capture(
        [git_bin, "-C", str(repo_root), "rev-parse", "FETCH_HEAD"],
        timeout=15,
        check=False,
    )
    if fh_res.returncode != 0 or not fh_lines:
        return UpdateResult("self", "failed", "could not resolve remote commit", local_sha=local_sha)
    remote_sha = fh_lines[0].strip().lower()

    cnt_lines, _ = await run_capture(
        [git_bin, "-C", str(repo_root), "rev-list", "--count", "HEAD..FETCH_HEAD"],
        timeout=15,
        check=False,
    )
    behind = int(cnt_lines[0].strip()) if cnt_lines and cnt_lines[0].strip().isdigit() else 0

    if behind == 0 and not force:
        if not check_only:
            save_install_meta(
                cfg.data_dir, repo_url=origin_url, branch=target_branch, sha=local_sha, mode="git"
            )
        msg = f"already up to date ({_short(local_sha)})"
        if local_sha != remote_sha:
            msg = f"local commit {_short(local_sha)} is ahead of origin/{target_branch}"
        return UpdateResult("self", "up_to_date", msg, local_sha=local_sha, remote_sha=remote_sha)

    log_lines, _ = await run_capture(
        [git_bin, "-C", str(repo_root), "log", "--oneline", "-n", "5", "HEAD..FETCH_HEAD"],
        timeout=15,
        check=False,
    )
    if check_only:
        return UpdateResult(
            "self",
            "update_available",
            f"{behind} new commit(s) on origin/{target_branch} "
            f"({_short(local_sha)} -> {_short(remote_sha)})",
            local_sha=local_sha,
            remote_sha=remote_sha,
            commits=log_lines,
        )

    st_lines, st_res = await run_capture(
        [git_bin, "-C", str(repo_root), "status", "--porcelain"],
        timeout=15,
        check=False,
    )
    if st_res.returncode == 0 and st_lines:
        return UpdateResult(
            "self",
            "blocked",
            "local uncommitted changes detected; commit or stash them before updating "
            "(no files were overwritten)",
            local_sha=local_sha,
            remote_sha=remote_sha,
            commits=log_lines,
        )

    if behind > 0:
        try:
            _, p_res = await run_capture(
                [git_bin, "-C", str(repo_root), "pull", "--ff-only", "origin", target_branch],
                timeout=90,
                check=False,
            )
        except TimeoutError:
            return UpdateResult(
                "self", "failed", "git pull timed out", local_sha=local_sha, remote_sha=remote_sha
            )
        if p_res.returncode != 0:
            return UpdateResult(
                "self",
                "failed",
                f"git pull failed (non-fast-forward or conflict): "
                f"{_clean_error(p_res.stderr_text, redact)}",
                local_sha=local_sha,
                remote_sha=remote_sha,
            )

    new_lines, _ = await run_capture(
        [git_bin, "-C", str(repo_root), "rev-parse", "HEAD"],
        timeout=15,
        check=False,
    )
    new_sha = new_lines[0].strip().lower() if new_lines else remote_sha

    console.print("  [dim]refreshing installed package and dependencies...[/dim]")
    try:
        _, pip_res = await run_capture(
            [sys.executable, "-m", "pip", "install", "-e", str(repo_root)],
            timeout=300,
            check=False,
        )
    except TimeoutError:
        return UpdateResult(
            "self", "failed", "pip install timed out after pulling", local_sha=local_sha, remote_sha=new_sha
        )
    if pip_res.returncode != 0:
        err = _clean_error(pip_res.stderr_text, redact)
        if _is_win_exe_lock(pip_res.stderr_text):
            err = (
                "code pulled, but Windows locked the running executable; re-run: "
                f"{sys.executable} -m pip install -e {repo_root}"
            )
        return UpdateResult(
            "self", "failed", err, local_sha=local_sha, remote_sha=new_sha, commits=log_lines
        )

    save_install_meta(
        cfg.data_dir, repo_url=origin_url, branch=target_branch, sha=new_sha, mode="git"
    )
    return UpdateResult(
        "self",
        "updated",
        f"updated {_short(local_sha)} -> {_short(new_sha)} ({behind} commit(s))",
        local_sha=local_sha,
        remote_sha=new_sha,
        commits=log_lines,
    )


async def _update_remote_package(
    cfg: Config,
    mode: str,
    *,
    repo_url: str,
    branch: str,
    check_only: bool,
    force: bool,
    redact: Any,
    console: Console,
) -> UpdateResult:
    repo_url = validate_repo_url(repo_url)
    branch = validate_branch(branch)
    meta = load_install_meta(cfg.data_dir)
    local_sha = meta.get("installed_sha") or None

    console.print(f"  [dim]checking GitHub ({branch})...[/dim]")
    remote_sha, err = await _fetch_remote_sha(repo_url, branch)
    if err or not remote_sha:
        return UpdateResult(
            "self", "failed", f"could not check GitHub: {err or 'unknown error'}", local_sha=local_sha
        )

    if local_sha and local_sha.lower() == remote_sha and not force:
        return UpdateResult(
            "self",
            "up_to_date",
            f"already up to date ({_short(remote_sha)})",
            local_sha=local_sha,
            remote_sha=remote_sha,
        )

    if check_only:
        detail = (
            f"update available ({_short(local_sha)} -> {_short(remote_sha)})"
            if local_sha
            else f"latest GitHub commit is {_short(remote_sha)} (no local commit recorded)"
        )
        return UpdateResult(
            "self", "update_available", detail, local_sha=local_sha, remote_sha=remote_sha
        )

    target = f"git+{repo_url}@{branch}"
    if mode == "pipx":
        pipx_bin = shutil.which("pipx")
        if not pipx_bin:
            return UpdateResult("self", "failed", "pipx executable not found on PATH")
        cmd = [pipx_bin, "install", "--force", target]
    else:
        cmd = [sys.executable, "-m", "pip", "install", "--upgrade", "--no-cache-dir", target]

    console.print(f"  [dim]installing latest code from GitHub via {mode}...[/dim]")
    try:
        _, res = await run_capture(cmd, timeout=300, check=False)
    except TimeoutError:
        return UpdateResult(
            "self", "failed", f"{mode} install timed out", local_sha=local_sha, remote_sha=remote_sha
        )
    if res.returncode != 0:
        err_msg = _clean_error(res.stderr_text, redact)
        if _is_win_exe_lock(res.stderr_text):
            err_msg = (
                "Windows locked the active executable; run: "
                f"{sys.executable} -m allfinder update"
            )
        return UpdateResult(
            "self", "failed", f"{mode} update failed: {err_msg}", local_sha=local_sha, remote_sha=remote_sha
        )

    save_install_meta(cfg.data_dir, repo_url=repo_url, branch=branch, sha=remote_sha, mode=mode)
    return UpdateResult(
        "self",
        "updated",
        f"updated {_short(local_sha)} -> {_short(remote_sha)} via {mode}",
        local_sha=local_sha,
        remote_sha=remote_sha,
    )


async def self_update(
    cfg: Config,
    *,
    repo_url: str | None = None,
    branch: str | None = None,
    check_only: bool = False,
    force: bool = False,
    redact: Any = None,
    console: Console | None = None,
) -> UpdateResult:
    """Check GitHub and update this ``allfinder`` installation safely."""
    console = console or Console(stderr=True)
    mode, root = detect_install_mode()
    if mode == "git" and root is not None:
        return await _update_git_checkout(
            cfg,
            root,
            branch=branch,
            check_only=check_only,
            force=force,
            redact=redact,
            console=console,
        )
    chosen_url = repo_url or os.environ.get("ALLFINDER_REPO_URL") or DEFAULT_REPO_URL
    chosen_branch = branch or DEFAULT_BRANCH
    return await _update_remote_package(
        cfg,
        mode,
        repo_url=chosen_url,
        branch=chosen_branch,
        check_only=check_only,
        force=force,
        redact=redact,
        console=console,
    )


async def update_data(
    cfg: Config,
    *,
    check_only: bool = False,
    force: bool = False,
    include_large: bool = False,
    console: Console | None = None,
) -> UpdateResult:
    """Check or refresh resolvers, wordlists, and takeover fingerprints."""
    console = console or Console(stderr=True)
    wanted = [n for n in DATA_FILES if include_large or n != "wordlist-large"]
    if check_only:
        stale = [
            n for n in wanted if not is_fresh(path_for(cfg, n), DATA_FILES[n].max_age_days)
        ]
        if stale:
            return UpdateResult(
                "data", "update_available", f"missing/stale: {', '.join(stale)}"
            )
        return UpdateResult("data", "up_to_date", f"all {len(wanted)} data files are fresh")

    results = await update_all(
        cfg, names=wanted, force=force, include_large=include_large, console=console
    )
    failed = [n for n, p in results.items() if p is None]
    if failed:
        return UpdateResult("data", "failed", f"failed to download: {', '.join(failed)}")
    return UpdateResult("data", "updated", f"{len(results)} data file(s) checked/updated")


async def update_tools(
    *,
    check_only: bool = False,
    console: Console | None = None,
) -> UpdateResult:
    """Optionally run the platform external-tool installer script."""
    root = _repo_root()
    if os.name == "nt":
        script = root / "scripts" / "install_tools.ps1"
        cmd = ["powershell", "-ExecutionPolicy", "Bypass", "-File", str(script)]
    else:
        script = root / "scripts" / "install_tools.sh"
        cmd = ["bash", str(script)]
    if not script.is_file():
        return UpdateResult("tools", "skipped", f"installer script not found: {script.name}")
    if check_only:
        return UpdateResult("tools", "update_available", f"would run {script.name}")
    if console is not None:
        console.print(f"  [dim]running {script.name}...[/dim]")
    try:
        _, res = await run_capture(cmd, timeout=1800, check=False)
    except TimeoutError:
        return UpdateResult("tools", "failed", f"{script.name} timed out")
    if res.returncode != 0:
        return UpdateResult("tools", "failed", _clean_error(res.stderr_text))
    return UpdateResult("tools", "updated", f"ran {script.name}")


async def run_update(
    cfg: Config,
    *,
    do_self: bool = True,
    do_data: bool = True,
    do_tools: bool = False,
    repo_url: str | None = None,
    branch: str | None = None,
    check_only: bool = False,
    force: bool = False,
    include_large: bool = False,
    redact: Any = None,
    console: Console | None = None,
) -> tuple[int, list[UpdateResult]]:
    """Run requested update components and return ``(exit_code, results)``."""
    console = console or Console(stderr=True)
    results: list[UpdateResult] = []
    if do_self:
        results.append(
            await self_update(
                cfg,
                repo_url=repo_url,
                branch=branch,
                check_only=check_only,
                force=force,
                redact=redact,
                console=console,
            )
        )
    if do_data:
        results.append(
            await update_data(
                cfg,
                check_only=check_only,
                force=force,
                include_large=include_large,
                console=console,
            )
        )
    if do_tools:
        results.append(await update_tools(check_only=check_only, console=console))
    exit_code = 0 if all(r.ok for r in results) else 1
    return exit_code, results
