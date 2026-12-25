"""SQLite-backed result store with an in-memory cache for fast dedup.

One database per output root (``~/.allfinder/allfinder.db`` by default)
keeps every target, run, subdomain and per-source finding so runs are
resumable and diffable.  Writes are batched and committed every few hundred
rows (or on :meth:`flush`) so partial results survive Ctrl+C.
"""

from __future__ import annotations

import json
import os
import secrets
import sqlite3
import stat
import threading
import time
from collections.abc import Iterable
from dataclasses import fields
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from allfinder.core.models import (
    Finding,
    HttpInfo,
    Resolution,
    RunInfo,
    SourceStats,
    SourceStatus,
    Subdomain,
    utcnow,
)

SCHEMA = """
CREATE TABLE IF NOT EXISTS targets (
    id INTEGER PRIMARY KEY,
    root_domain TEXT UNIQUE NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS runs (
    id TEXT PRIMARY KEY,
    roots_json TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    args_json TEXT NOT NULL DEFAULT '{}',
    version TEXT NOT NULL DEFAULT '',
    out_dir TEXT
);
CREATE TABLE IF NOT EXISTS subdomains (
    id INTEGER PRIMARY KEY,
    hostname TEXT UNIQUE NOT NULL,
    root TEXT NOT NULL,
    first_seen_run TEXT,
    last_seen_run TEXT,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    resolved INTEGER NOT NULL DEFAULT 0,
    wildcard INTEGER NOT NULL DEFAULT 0,
    cname TEXT,
    ips_json TEXT NOT NULL DEFAULT '[]',
    asn TEXT,
    org TEXT,
    http_json TEXT,
    takeover_json TEXT,
    depth INTEGER NOT NULL DEFAULT 0,
    in_scope INTEGER NOT NULL DEFAULT 1,
    dns_status TEXT NOT NULL DEFAULT 'unknown',
    dns_error TEXT,
    probe_status TEXT NOT NULL DEFAULT 'unknown',
    probe_error TEXT
);
CREATE INDEX IF NOT EXISTS idx_subdomains_root ON subdomains(root);
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY,
    run_id TEXT NOT NULL,
    hostname TEXT NOT NULL,
    source TEXT NOT NULL,
    ts TEXT NOT NULL,
    UNIQUE(run_id, hostname, source)
);
CREATE INDEX IF NOT EXISTS idx_findings_host ON findings(hostname);
CREATE TABLE IF NOT EXISTS source_stats (
    run_id TEXT NOT NULL,
    source TEXT NOT NULL,
    status TEXT NOT NULL,
    found INTEGER NOT NULL DEFAULT 0,
    unique_count INTEGER NOT NULL DEFAULT 0,
    duration REAL NOT NULL DEFAULT 0,
    error TEXT,
    PRIMARY KEY (run_id, source)
);
"""


def new_run_id() -> str:
    return datetime.now(UTC).strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(2)


def _iso(dt: datetime) -> str:
    return dt.isoformat()


def _parse_dt(value: str | None) -> datetime:
    if not value:
        return utcnow()
    dt = datetime.fromisoformat(value)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt


class Store:
    """Thread-safe (single writer) SQLite DAO + in-memory ``Subdomain`` cache."""

    COMMIT_EVERY = 250
    COMMIT_SECONDS = 2.0

    def __init__(self, path: Path | str = ":memory:") -> None:
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None)
        self._conn.row_factory = sqlite3.Row
        self._lock = threading.RLock()
        self._pending = 0
        self._last_commit = time.monotonic()
        self._in_tx = False
        self._cache: dict[str, Subdomain] = {}
        self._run_sources: dict[str, set[str]] = {}  # hostname -> sources seen this run
        self._new_this_run: set[str] = set()  # hostnames first inserted in this run
        self.run: RunInfo | None = None
        self._init()

    # ------------------------------------------------------------------ setup
    def _init(self) -> None:
        with self._lock:
            if self.path != ":memory:":
                if os.name != "nt":
                    try:
                        os.chmod(self.path, stat.S_IRUSR | stat.S_IWUSR)
                    except OSError:
                        pass
                self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA synchronous=NORMAL")
            self._conn.execute("PRAGMA foreign_keys=ON")
            self._conn.executescript(SCHEMA)
            self._ensure_columns()

    def _ensure_columns(self) -> None:
        """Add new status columns transparently when opening older databases."""
        existing = {
            row["name"] for row in self._conn.execute("PRAGMA table_info(subdomains)").fetchall()
        }
        migrations = (
            ("dns_status", "TEXT NOT NULL DEFAULT 'unknown'"),
            ("dns_error", "TEXT"),
            ("probe_status", "TEXT NOT NULL DEFAULT 'unknown'"),
            ("probe_error", "TEXT"),
        )
        for col, ddl in migrations:
            if col not in existing:
                self._conn.execute(f"ALTER TABLE subdomains ADD COLUMN {col} {ddl}")

    def _begin(self) -> None:
        if not self._in_tx:
            self._conn.execute("BEGIN")
            self._in_tx = True

    def _maybe_commit(self) -> None:
        self._pending += 1
        if (
            self._pending >= self.COMMIT_EVERY
            or time.monotonic() - self._last_commit > self.COMMIT_SECONDS
        ):
            self.flush()

    def flush(self) -> None:
        with self._lock:
            if self._in_tx:
                self._conn.execute("COMMIT")
                self._in_tx = False
            self._pending = 0
            self._last_commit = time.monotonic()

    def close(self) -> None:
        with self._lock:
            try:
                self.flush()
            finally:
                self._conn.close()

    def __enter__(self) -> Store:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # ------------------------------------------------------------------ runs
    def start_run(
        self,
        roots: Iterable[str],
        *,
        args: dict[str, Any] | None = None,
        version: str = "",
        out_dir: str | Path | None = None,
        run_id: str | None = None,
    ) -> RunInfo:
        roots_t = tuple(roots)
        run = RunInfo(
            id=run_id or new_run_id(),
            roots=roots_t,
            args=dict(args or {}),
            version=version,
            out_dir=str(out_dir) if out_dir else None,
        )
        with self._lock:
            self._begin()
            now = _iso(run.started_at)
            for root in roots_t:
                self._conn.execute(
                    "INSERT OR IGNORE INTO targets(root_domain, created_at) VALUES (?, ?)",
                    (root, now),
                )
            self._conn.execute(
                "INSERT OR REPLACE INTO runs(id, roots_json, started_at, finished_at, args_json, version, out_dir)"  # noqa: E501
                " VALUES (?, ?, ?, NULL, ?, ?, ?)",
                (
                    run.id,
                    json.dumps(list(roots_t)),
                    now,
                    json.dumps(run.args, default=str),
                    version,
                    run.out_dir,
                ),
            )
            self.flush()
            self.run = run
            self._run_sources.clear()
            self._new_this_run.clear()
            self.load(roots_t)
        return run

    def finish_run(self, run_id: str | None = None) -> None:
        rid = run_id or (self.run.id if self.run else None)
        if rid is None:
            return
        with self._lock:
            self._begin()
            now = utcnow()
            self._conn.execute("UPDATE runs SET finished_at=? WHERE id=?", (_iso(now), rid))
            self.flush()
            if self.run and self.run.id == rid:
                self.run.finished_at = now

    def runs(self, root: str | None = None) -> list[RunInfo]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM runs ORDER BY started_at").fetchall()
        out: list[RunInfo] = []
        for r in rows:
            roots = tuple(json.loads(r["roots_json"]))
            if root is not None and root not in roots:
                continue
            out.append(
                RunInfo(
                    id=r["id"],
                    roots=roots,
                    started_at=_parse_dt(r["started_at"]),
                    finished_at=_parse_dt(r["finished_at"]) if r["finished_at"] else None,
                    args=json.loads(r["args_json"] or "{}"),
                    version=r["version"] or "",
                    out_dir=r["out_dir"],
                )
            )
        return out

    def get_run(self, run_id: str) -> RunInfo | None:
        for r in self.runs():
            if r.id == run_id:
                return r
        return None

    # ------------------------------------------------------------------ cache
    def load(self, roots: Iterable[str]) -> int:
        """Populate the cache with every known subdomain under *roots*."""
        roots_list = list(dict.fromkeys(roots))
        if not roots_list:
            return 0
        count = 0
        with self._lock:
            # batch-fetch provenance for all roots to avoid N+1 queries
            sources_by_host: dict[str, set[str]] = {}
            placeholders = ",".join("?" for _ in roots_list)
            src_rows = self._conn.execute(
                f"SELECT DISTINCT f.hostname, f.source FROM findings f"
                f" JOIN subdomains s ON s.hostname = f.hostname"
                f" WHERE s.root IN ({placeholders})",
                tuple(roots_list),
            ).fetchall()
            for srow in src_rows:
                sources_by_host.setdefault(srow["hostname"], set()).add(srow["source"])
            rows = self._conn.execute(
                f"SELECT * FROM subdomains WHERE root IN ({placeholders})",
                tuple(roots_list),
            ).fetchall()
            for row in rows:
                sub = self._row_to_sub(row, sources_by_host.get(row["hostname"], set()))
                self._cache[sub.hostname] = sub
                count += 1
        return count

    def _row_to_sub(self, row: sqlite3.Row, sources: set[str] | None = None) -> Subdomain:
        hostname = row["hostname"]
        if sources is None:
            with self._lock:
                srcs = self._conn.execute(
                    "SELECT DISTINCT source FROM findings WHERE hostname=?", (hostname,)
                ).fetchall()
            sources = {s["source"] for s in srcs}
        http_raw = json.loads(row["http_json"]) if row["http_json"] else None
        http_obj: HttpInfo | None = None
        if isinstance(http_raw, dict):
            valid_fields = {f.name for f in fields(HttpInfo)}
            filtered = {k: v for k, v in http_raw.items() if k in valid_fields}
            if "url" in filtered:
                http_obj = HttpInfo(**filtered)
        resolved = bool(row["resolved"])
        wildcard = bool(row["wildcard"])
        keys = set(row.keys())
        dns_status = (row["dns_status"] if "dns_status" in keys else None) or "unknown"
        if dns_status == "unknown":
            if resolved:
                dns_status = "resolved"
            elif wildcard:
                dns_status = "wildcard"
        probe_status = (row["probe_status"] if "probe_status" in keys else None) or "unknown"
        if probe_status == "unknown" and http_obj is not None and http_obj.status is not None:
            if 100 <= http_obj.status <= 599:
                probe_status = "alive"
        return Subdomain(
            hostname=hostname,
            root=row["root"],
            sources=set(sources),
            first_seen=_parse_dt(row["first_seen"]),
            last_seen=_parse_dt(row["last_seen"]),
            resolved=resolved,
            wildcard=wildcard,
            ips=json.loads(row["ips_json"] or "[]"),
            cname=row["cname"],
            asn=row["asn"],
            org=row["org"],
            http=http_obj,
            takeover=json.loads(row["takeover_json"]) if row["takeover_json"] else None,
            depth=int(row["depth"] or 0),
            in_scope=bool(row["in_scope"]),
            dns_status=dns_status,
            dns_error=row["dns_error"] if "dns_error" in keys else None,
            probe_status=probe_status,
            probe_error=row["probe_error"] if "probe_error" in keys else None,
        )

    def __contains__(self, hostname: object) -> bool:
        with self._lock:
            return isinstance(hostname, str) and hostname in self._cache

    def __len__(self) -> int:
        with self._lock:
            return len(self._cache)

    def get(self, hostname: str) -> Subdomain | None:
        with self._lock:
            return self._cache.get(hostname)

    # ------------------------------------------------------------------ writes
    def add_finding(
        self,
        finding: Finding,
        *,
        root: str,
        depth: int = 0,
        in_scope: bool = True,
    ) -> bool:
        """Record *finding*; return ``True`` if the hostname is new to the store."""
        run_id = self.run.id if self.run else None
        host = finding.hostname
        now = finding.ts or utcnow()
        with self._lock:
            self._begin()
            sub = self._cache.get(host)
            is_new = sub is None
            if sub is None:
                sub = Subdomain(
                    hostname=host,
                    root=root,
                    first_seen=now,
                    last_seen=now,
                    depth=depth,
                    in_scope=in_scope,
                )
                if finding.ips:
                    sub.ips = list(dict.fromkeys(finding.ips))
                if finding.cname:
                    sub.cname = finding.cname
                self._cache[host] = sub
                if run_id is not None:
                    self._new_this_run.add(host)
                self._conn.execute(
                    "INSERT OR IGNORE INTO subdomains(hostname, root, first_seen_run, last_seen_run,"  # noqa: E501
                    " first_seen, last_seen, cname, ips_json, depth, in_scope)"
                    " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        host,
                        root,
                        run_id,
                        run_id,
                        _iso(now),
                        _iso(now),
                        sub.cname,
                        json.dumps(sub.ips),
                        depth,
                        int(in_scope),
                    ),
                )
            else:
                sub.last_seen = now
                if finding.ips:
                    for ip in finding.ips:
                        if ip not in sub.ips:
                            sub.ips.append(ip)
                if finding.cname and not sub.cname:
                    sub.cname = finding.cname
                self._conn.execute(
                    "UPDATE subdomains SET last_seen=?, last_seen_run=?, cname=COALESCE(cname, ?), ips_json=?"  # noqa: E501
                    " WHERE hostname=?",
                    (_iso(now), run_id, sub.cname, json.dumps(sub.ips), host),
                )
            sub.sources.add(finding.source)
            if run_id is not None:
                self._run_sources.setdefault(host, set()).add(finding.source)
                self._conn.execute(
                    "INSERT OR IGNORE INTO findings(run_id, hostname, source, ts) VALUES (?, ?, ?, ?)",  # noqa: E501
                    (run_id, host, finding.source, _iso(now)),
                )
            self._maybe_commit()
        return is_new

    def seen_this_run(self, hostname: str) -> bool:
        with self._lock:
            return hostname in self._run_sources

    def update_resolution(self, res: Resolution, *, keep_wildcards: bool = False) -> None:
        with self._lock:
            sub = self._cache.get(res.hostname)
            if sub is None:
                return
            self._begin()
            if res.error and not res.resolved:
                # transient DNS error/timeout must not erase a previously confirmed resolution
                low_err = res.error.lower()
                is_timeout = "timed out" in low_err or "timeout" in low_err
                sub.dns_status = "timeout" if is_timeout else "error"
                sub.dns_error = res.error[:300]
                self._conn.execute(
                    "UPDATE subdomains SET dns_status=?, dns_error=? WHERE hostname=?",
                    (sub.dns_status, sub.dns_error, sub.hostname),
                )
                self._maybe_commit()
                return
            sub.ips = list(dict.fromkeys(res.ips))
            sub.cname = res.cname[0] if res.cname else sub.cname
            sub.wildcard = res.wildcard
            sub.resolved = res.resolved and (keep_wildcards or not res.wildcard)
            if sub.resolved:
                sub.dns_status = "resolved"
            elif sub.wildcard:
                sub.dns_status = "wildcard"
            else:
                sub.dns_status = "inactive"
            sub.dns_error = res.error[:300] if res.error else None
            self._conn.execute(
                "UPDATE subdomains SET resolved=?, wildcard=?, cname=?, ips_json=?,"
                " dns_status=?, dns_error=? WHERE hostname=?",
                (
                    int(sub.resolved),
                    int(sub.wildcard),
                    sub.cname,
                    json.dumps(sub.ips),
                    sub.dns_status,
                    sub.dns_error,
                    sub.hostname,
                ),
            )
            self._maybe_commit()

    def update_http(self, hostname: str, info: HttpInfo | None) -> None:
        with self._lock:
            sub = self._cache.get(hostname)
            if sub is None:
                return
            self._begin()
            sub.http = info
            if info is not None and info.status is not None and 100 <= info.status <= 599:
                sub.probe_status = "alive"
                sub.probe_error = None
            elif info is None:
                sub.probe_status = "unknown"
                sub.probe_error = None
            self._conn.execute(
                "UPDATE subdomains SET http_json=?, probe_status=?, probe_error=? WHERE hostname=?",
                (
                    json.dumps(info.to_dict()) if info else None,
                    sub.probe_status,
                    sub.probe_error,
                    hostname,
                ),
            )
            self._maybe_commit()

    def update_probe_status(
        self, hostname: str, status: str, error: str | None = None
    ) -> None:
        """Record a non-alive HTTP probe outcome (inactive / timeout / error / processing_error)."""
        with self._lock:
            sub = self._cache.get(hostname)
            if sub is None:
                return
            self._begin()
            sub.probe_status = status
            sub.probe_error = error[:300] if error else None
            self._conn.execute(
                "UPDATE subdomains SET probe_status=?, probe_error=? WHERE hostname=?",
                (sub.probe_status, sub.probe_error, hostname),
            )
            self._maybe_commit()

    def update_takeover(self, hostname: str, data: dict[str, Any] | None) -> None:
        with self._lock:
            sub = self._cache.get(hostname)
            if sub is None:
                return
            self._begin()
            sub.takeover = data
            self._conn.execute(
                "UPDATE subdomains SET takeover_json=? WHERE hostname=?",
                (json.dumps(data) if data else None, hostname),
            )
            self._maybe_commit()

    def update_asn(self, hostname: str, asn: str | None, org: str | None) -> None:
        with self._lock:
            sub = self._cache.get(hostname)
            if sub is None:
                return
            self._begin()
            sub.asn, sub.org = asn, org
            self._conn.execute(
                "UPDATE subdomains SET asn=?, org=? WHERE hostname=?", (asn, org, hostname)
            )
            self._maybe_commit()

    # ------------------------------------------------------------------ reads
    def subdomains(
        self,
        roots: Iterable[str] | None = None,
        *,
        in_scope: bool | None = True,
        resolved: bool | None = None,
        this_run_only: bool = False,
    ) -> list[Subdomain]:
        root_set = set(roots) if roots is not None else None
        out: list[Subdomain] = []
        with self._lock:
            for sub in self._cache.values():
                if root_set is not None and sub.root not in root_set:
                    continue
                if in_scope is not None and sub.in_scope != in_scope:
                    continue
                if resolved is not None and sub.resolved != resolved:
                    continue
                if this_run_only and sub.hostname not in self._run_sources:
                    continue
                out.append(sub)
        out.sort(key=lambda s: s.hostname)
        return out

    def hostnames(self, roots: Iterable[str] | None = None, **kw: Any) -> list[str]:
        return [s.hostname for s in self.subdomains(roots, **kw)]

    def related_domains(self, roots: Iterable[str] | None = None) -> list[str]:
        return [s.hostname for s in self.subdomains(roots, in_scope=False)]

    def new_since(self, run_id: str, roots: Iterable[str] | None = None) -> list[str]:
        """Hostnames first seen *after* the run *run_id* started."""
        baseline = self.get_run(run_id)
        if baseline is None:
            raise KeyError(run_id)
        since = baseline.started_at
        in_baseline = self._first_seen_in(run_id, roots)
        out = [
            s.hostname
            for s in self.subdomains(roots)
            if s.first_seen > since and s.hostname not in in_baseline
        ]
        return sorted(out)

    def _first_seen_in(self, run_id: str, roots: Iterable[str] | None = None) -> set[str]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT hostname, root FROM subdomains WHERE first_seen_run=? AND in_scope=1",
                (run_id,),
            ).fetchall()
        root_set = set(roots) if roots is not None else None
        return {r["hostname"] for r in rows if root_set is None or r["root"] in root_set}

    def first_seen_in_run(self, run_id: str, roots: Iterable[str] | None = None) -> list[str]:
        return sorted(self._first_seen_in(run_id, roots))

    # ------------------------------------------------------------------ stats
    def save_stats(self, stats: SourceStats, run_id: str | None = None) -> None:
        rid = run_id or (self.run.id if self.run else None)
        if rid is None:
            return
        with self._lock:
            self._begin()
            self._conn.execute(
                "INSERT OR REPLACE INTO source_stats(run_id, source, status, found, unique_count, duration, error)"  # noqa: E501
                " VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    rid,
                    stats.source,
                    stats.status.value,
                    stats.found,
                    stats.unique,
                    stats.duration,
                    stats.error,
                ),
            )
            self._maybe_commit()

    def stats(self, run_id: str | None = None) -> list[SourceStats]:
        rid = run_id or (self.run.id if self.run else None)
        if rid is None:
            return []
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM source_stats WHERE run_id=? ORDER BY source", (rid,)
            ).fetchall()
        return [
            SourceStats(
                source=r["source"],
                status=SourceStatus(r["status"]),
                found=r["found"],
                unique=r["unique_count"],
                duration=r["duration"],
                error=r["error"],
            )
            for r in rows
        ]

    def counts(self, roots: Iterable[str] | None = None) -> dict[str, int]:
        subs = self.subdomains(roots)
        with self._lock:
            seen_ids = set(self._run_sources)
            new_ids = set(self._new_this_run)
        return {
            "total": len(subs),
            "resolved": sum(1 for s in subs if s.resolved),
            "wildcard": sum(1 for s in subs if s.wildcard),
            "alive": sum(1 for s in subs if s.alive),
            "related": len(self.related_domains(roots)),
            "new_this_run": sum(1 for s in subs if self.run and s.hostname in new_ids),
            "seen_this_run": sum(1 for s in subs if self.run and s.hostname in seen_ids),
            "dns_resolved": sum(1 for s in subs if s.dns_status == "resolved"),
            "dns_wildcard": sum(1 for s in subs if s.dns_status == "wildcard"),
            "dns_inactive": sum(1 for s in subs if s.dns_status == "inactive"),
            "dns_timeout": sum(1 for s in subs if s.dns_status == "timeout"),
            "dns_error": sum(1 for s in subs if s.dns_status == "error"),
            "dns_unknown": sum(1 for s in subs if s.dns_status == "unknown"),
            "probe_inactive": sum(1 for s in subs if s.probe_status == "inactive"),
            "probe_timeout": sum(1 for s in subs if s.probe_status == "timeout"),
            "probe_error": sum(1 for s in subs if s.probe_status == "error"),
            "probe_processing_error": sum(
                1 for s in subs if s.probe_status == "processing_error"
            ),
            "probe_unknown": sum(
                1 for s in subs if s.probe_status == "unknown" and not s.alive
            ),
        }
