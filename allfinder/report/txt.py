"""Plain-text list writers (``grep``-friendly, one hostname per line)."""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path

from allfinder.core.models import SourceStats, Subdomain
from allfinder.utils.text import human_duration


def write_lines(path: Path, lines: Iterable[str]) -> int:
    path.parent.mkdir(parents=True, exist_ok=True)
    n = 0
    with path.open("w", encoding="utf-8", newline="\n") as fh:
        for line in lines:
            fh.write(line)
            fh.write("\n")
            n += 1
    return n


def write_txt_reports(
    out_dir: Path,
    subs: list[Subdomain],
    related: list[str],
    *,
    full: bool = False,
) -> dict[str, Path]:
    files: dict[str, Path] = {}
    subs_sorted = sorted(subs, key=lambda s: s.hostname)
    files["alive.txt"] = out_dir / "alive.txt"
    write_lines(
        files["alive.txt"],
        ((s.http.url if s.http and s.http.url else s.hostname) for s in subs_sorted if s.alive),
    )
    files["subdomains.txt"] = out_dir / "subdomains.txt"
    write_lines(files["subdomains.txt"], (s.hostname for s in subs_sorted))
    if full:
        files["resolved.txt"] = out_dir / "resolved.txt"
        write_lines(files["resolved.txt"], (s.hostname for s in subs_sorted if s.resolved))
        files["wildcards.txt"] = out_dir / "wildcards.txt"
        write_lines(files["wildcards.txt"], (s.hostname for s in subs_sorted if s.wildcard))
        files["related_domains.txt"] = out_dir / "related_domains.txt"
        write_lines(files["related_domains.txt"], sorted(related))
    return files


def write_sources_txt(out_dir: Path, stats: list[SourceStats]) -> Path:
    path = out_dir / "sources.txt"
    rows = sorted(stats, key=lambda s: (-s.unique, -s.found, s.source))
    lines = [f"{'source':<20} {'status':<12} {'found':>8} {'unique':>8} {'time':>8}  note"]
    for s in rows:
        note = s.error or ""
        if s.attempts > 1 and (s.error_count or s.timeout_count or s.rate_limited_count):
            parts: list[str] = []
            if s.error_count:
                parts.append(f"{s.error_count} err")
            if s.timeout_count:
                parts.append(f"{s.timeout_count} timeout")
            if s.rate_limited_count:
                parts.append(f"{s.rate_limited_count} limited")
            note = f"[{', '.join(parts)} / {s.attempts} calls] {note}".rstrip()
        lines.append(
            f"{s.source:<20} {s.status.value:<12} {s.found:>8} {s.unique:>8} {human_duration(s.duration):>8}"
            f"  {note}".rstrip()
        )
    write_lines(path, lines)
    return path
