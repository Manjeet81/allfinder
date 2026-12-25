"""Isolated regression and defensive-engineering tests for allfinder.

All tests run offline against synthetic records, temporary SQLite stores,
and mocked HTTP / DNS transports.
"""

from __future__ import annotations

import asyncio
import csv
import json
import logging
import threading
import time
from collections.abc import AsyncIterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx
from typer.testing import CliRunner

from allfinder.cli.main import app as cli_app
from allfinder.cli.ui import UI
from allfinder.core.config import Config, KeyRing, set_config_value, write_private_text
from allfinder.core.context import RunContext, RunOptions
from allfinder.core.dns.resolver_pool import DnsQueryError, ResolverPool, _record_data
from allfinder.core.http import AuthError, HttpError, RateLimited, fetch, sanitize_url
from allfinder.core.logging import setup_logging
from allfinder.core.models import (
    Finding,
    HttpInfo,
    Resolution,
    SourceKind,
    SourceStats,
    SourceStatus,
    Subdomain,
    Target,
)
from allfinder.core.normalize import Scope, normalize_hostname
from allfinder.core.pipeline import EXIT_OK, EXIT_SOURCE_ERRORS, Pipeline
from allfinder.core.registry import Registry
from allfinder.core.runner import StatsBook, get_book, recursion_blocked, run_plugin, run_plugins_multi
from allfinder.core.store import Store
from allfinder.plugins.base import HttpPlugin, Plugin, SkipPlugin
from allfinder.plugins.enrich.httpx_probe import HttpxProbe, NativeHttpProbe
from allfinder.plugins.enrich.ipinfo import IpInfo
from allfinder.plugins.enrich.takeover import Takeover
from allfinder.plugins.passive.commoncrawl import CommonCrawl
from allfinder.plugins.passive.github import GrepApp
from allfinder.plugins.passive.hackertarget import HackerTarget
from allfinder.plugins.passive.otx import Otx
from allfinder.plugins.passive.robtex import Robtex
from allfinder.plugins.passive.wayback import Wayback
from allfinder.report import write_all_reports
from allfinder.report.csv import write_csv_report
from allfinder.utils.subprocess import ProcResult, redact_cmd
from allfinder.core import uninstaller, updater


# --------------------------------------------------------------------------- helpers


def _make_ctx(
    tmp_path: Path,
    *,
    roots: list[str] | None = None,
    options: RunOptions | None = None,
    keys: dict[str, list[str]] | None = None,
    client: httpx.AsyncClient | None = None,
) -> RunContext:
    roots = roots or ["example.com"]
    opts = options or RunOptions()
    cfg = Config(data_dir=tmp_path / "home")
    cfg.http.backoff = 0.0  # fast deterministic retries
    store = Store(tmp_path / "test.db")
    run = store.start_run(roots, args=opts.to_dict(), version="0.1.0", out_dir=tmp_path / "out")
    tmpdir = tmp_path / "tmp"
    tmpdir.mkdir(parents=True, exist_ok=True)
    return RunContext(
        config=cfg,
        options=opts,
        scope=Scope(roots),
        keys=KeyRing(keys or {}),
        http=client or httpx.AsyncClient(timeout=httpx.Timeout(5.0)),
        store=store,
        run=run,
        out_dir=tmp_path / "out",
        tmpdir=tmpdir,
    )


def _assert_partitions(counts: dict[str, int]) -> None:
    dns_sum = (
        counts["dns_resolved"]
        + counts["dns_wildcard"]
        + counts["dns_inactive"]
        + counts["dns_timeout"]
        + counts["dns_error"]
        + counts["dns_unknown"]
    )
    probe_sum = (
        counts["alive"]
        + counts["probe_inactive"]
        + counts["probe_timeout"]
        + counts["probe_error"]
        + counts["probe_processing_error"]
        + counts["probe_unknown"]
    )
    assert dns_sum == counts["total"], f"DNS partition mismatch: {dns_sum} != {counts['total']} ({counts})"
    assert probe_sum == counts["total"], f"Probe partition mismatch: {probe_sum} != {counts['total']} ({counts})"


# --------------------------------------------------------------------------- Phase 2: Alive: 0 & counting


@pytest.mark.asyncio
async def test_alive_zero_when_probe_disabled_reports_not_probed(tmp_path: Path) -> None:
    """Reproduces the nykaa.com run: passive+resolve without --probe gives alive=0
    because probing never ran, and UI must say 'not probed (use --probe)'."""
    async with httpx.AsyncClient() as client:
        ctx = _make_ctx(
            tmp_path,
            options=RunOptions(probe=False, depth=0, skip_resolve=True),
            client=client,
        )
        try:
            ctx.store.add_finding(Finding("api.example.com", "crtsh"), root="example.com")
            ctx.store.update_resolution(Resolution("api.example.com", a=["93.184.216.34"]))
            reg = Registry()
            ui = UI(force_plain=True)
            # capture stderr output cleanly
            from io import StringIO
            from rich.console import Console

            buf = StringIO()
            ui.err = Console(file=buf, no_color=True, highlight=False, width=160)
            pipe = Pipeline(ctx, reg, ui)
            res = await pipe.run()

            assert res.counts["total"] == 1
            assert res.counts["resolved"] == 1
            assert res.counts["alive"] == 0
            assert res.counts["probe_unknown"] == 1
            _assert_partitions(res.counts)
            out_text = buf.getvalue()
            assert "not probed (use --probe)" in out_text
            assert "0 alive" not in out_text
            # JSON report explicitly records probe_enabled=False
            doc = json.loads((ctx.out_dir / "results.json").read_text(encoding="utf-8"))
            assert doc["run"]["probe_enabled"] is False
            assert doc["counts"]["probe_unknown"] == 1
        finally:
            ctx.store.close()


    # Test also via full Pipeline with a mocked DNS resolver stage (no network)
    async with httpx.AsyncClient() as client:
        ctx = _make_ctx(
            tmp_path / "with_resolve",
            options=RunOptions(probe=False, depth=0, skip_resolve=False),
            client=client,
        )
        try:
            ctx.store.add_finding(Finding("www.example.com", "crtsh"), root="example.com")
            ctx.store.add_finding(Finding("gone.example.com", "crtsh"), root="example.com")
            ctx.store.add_finding(Finding("timeout.example.com", "crtsh"), root="example.com")
            ctx.store.add_finding(Finding("err.example.com", "crtsh"), root="example.com")
            from allfinder.core.dns.massresolve import resolve_stage

            pool = ResolverPool(["1.1.1.1"], retries=0)

            async def fake_resolve(host: str) -> Resolution:
                if host == "www.example.com":
                    return Resolution(host, a=["93.184.216.34"])
                if host == "gone.example.com":
                    return Resolution(host)
                if host == "timeout.example.com":
                    return Resolution(host, error=f"{host}/A: timed out (TIMEOUT)")
                if host == "err.example.com":
                    return Resolution(host, error=f"{host}/A: resolver error (SERVFAIL)")
                return Resolution(host)

            pool.resolve = fake_resolve  # type: ignore[method-assign]
            ctx.resolver_pool = pool
            ctx.extras["force_native_resolver"] = True
            await resolve_stage(ctx)
            c = ctx.store.counts(["example.com"])
            assert c["total"] == 4
            assert c["resolved"] == 1
            assert c["dns_inactive"] == 1
            assert c["dns_timeout"] == 1
            assert c["dns_error"] == 1
            assert c["alive"] == 0
            assert c["probe_unknown"] == 4
            _assert_partitions(c)
        finally:
            if ctx.resolver_pool is not None:
                await ctx.resolver_pool.close()
            ctx.store.close()


@pytest.mark.asyncio
@respx.mock
async def test_native_http_probe_classifies_all_outcomes(tmp_path: Path) -> None:
    """Tests alive, inactive (refused), timeout, error (TLS/protocol), processing error, and unknown."""
    hosts = {
        "alive.example.com": "200",
        "dead.example.com": "refused",
        "slow.example.com": "timeout",
        "badtls.example.com": "error",
        "crash.example.com": "unexpected",
        "unprobed.example.com": "unresolved",
    }
    respx.get("https://alive.example.com/").mock(
        return_value=httpx.Response(
            200,
            text="<html><title>Hello World</title></html>",
            headers={"server": "nginx"},
        )
    )
    respx.get("https://dead.example.com/").mock(side_effect=httpx.ConnectError("Connection refused"))
    respx.get("http://dead.example.com/").mock(side_effect=httpx.ConnectError("Connection refused"))
    respx.get("https://slow.example.com/").mock(side_effect=httpx.ReadTimeout("timed out"))
    respx.get("http://slow.example.com/").mock(side_effect=httpx.ReadTimeout("timed out"))
    respx.get("https://badtls.example.com/").mock(side_effect=httpx.ProtocolError("SSL failure"))
    respx.get("http://badtls.example.com/").mock(side_effect=httpx.ProtocolError("bad status line"))
    respx.get("https://crash.example.com/").mock(side_effect=ValueError("unexpected parser crash"))

    async with httpx.AsyncClient(timeout=httpx.Timeout(2.0)) as client:
        ctx = _make_ctx(tmp_path, options=RunOptions(probe=True, concurrency=5), client=client)
        try:
            for host, kind in hosts.items():
                ctx.store.add_finding(Finding(host, "crtsh"), root="example.com")
                if kind != "unresolved":
                    ctx.store.update_resolution(Resolution(host, a=["93.184.216.34"]))

            plugin = NativeHttpProbe()
            stats = await run_plugin(plugin, ctx, Target("example.com"))
            assert stats.status is SourceStatus.DONE
            assert stats.found == 1  # only alive.example.com yielded a finding

            counts = ctx.store.counts(["example.com"])
            assert counts["total"] == 6
            assert counts["alive"] == 1
            assert counts["probe_inactive"] == 1
            assert counts["probe_timeout"] == 1
            assert counts["probe_error"] == 1
            assert counts["probe_processing_error"] == 1
            assert counts["probe_unknown"] == 1
            _assert_partitions(counts)

            alive_sub = ctx.store.get("alive.example.com")
            assert alive_sub is not None and alive_sub.http is not None
            assert alive_sub.http.title == "Hello World"
            assert alive_sub.http.content_length == len("<html><title>Hello World</title></html>")
            assert alive_sub.probe_status == "alive"
        finally:
            ctx.store.close()


@pytest.mark.asyncio
async def test_native_http_probe_empty_hosts_skips_cleanly(tmp_path: Path) -> None:
    async with httpx.AsyncClient() as client:
        ctx = _make_ctx(tmp_path, options=RunOptions(probe=True), client=client)
        try:
            stats = await run_plugin(NativeHttpProbe(), ctx, Target("example.com"))
            assert stats.status is SourceStatus.SKIPPED
            assert "no resolved hosts" in (stats.error or "")
        finally:
            ctx.store.close()


@pytest.mark.asyncio
async def test_httpx_probe_parses_failed_status_zero_and_content_length_zero(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Ensures HttpxProbe does not count status=0 or failed=true as alive,
    preserves content_length=0, and prefers final_url over location."""
    lines_out = [
        json.dumps(
            {
                "input": "ok.example.com",
                "url": "https://ok.example.com",
                "status_code": 200,
                "content_length": 0,
                "final_url": "https://ok.example.com/home",
                "location": "/old",
                "host_ip": "93.184.216.34",
                "a": ["93.184.216.34"],
            }
        ),
        json.dumps({"input": "fail.example.com", "failed": True, "error": "context deadline exceeded (timeout)"}),
        json.dumps({"input": "ref.example.com", "failed": True, "error": "connection refused"}),
        json.dumps({"input": "zero.example.com", "status_code": 0}),
    ]

    async def fake_lines(self: Any, ctx: Any, args: Any, **kwargs: Any) -> AsyncIterator[str]:
        res = kwargs.get("result")
        if res is not None:
            res.returncode = 0
            res.lines = len(lines_out)
        for ln in lines_out:
            yield ln

    monkeypatch.setattr(HttpxProbe, "lines", fake_lines)
    monkeypatch.setattr(HttpxProbe, "check", lambda self, ctx: None)
    monkeypatch.setattr(HttpxProbe, "path", lambda self, ctx: "httpx")

    async with httpx.AsyncClient() as client:
        ctx = _make_ctx(tmp_path, options=RunOptions(probe=True), client=client)
        try:
            for h in ("ok.example.com", "fail.example.com", "ref.example.com", "zero.example.com", "silent.example.com"):
                ctx.store.add_finding(Finding(h, "crtsh"), root="example.com")
                ctx.store.update_resolution(Resolution(h, a=["93.184.216.34"]))
            stats = await run_plugin(HttpxProbe(), ctx, Target("example.com"))
            assert stats.status is SourceStatus.DONE
            counts = ctx.store.counts(["example.com"])
            assert counts["alive"] == 1
            assert counts["probe_timeout"] == 1
            assert counts["probe_inactive"] == 2  # ref + silent
            assert counts["probe_error"] == 1  # zero status
            _assert_partitions(counts)
            ok = ctx.store.get("ok.example.com")
            assert ok is not None and ok.http is not None
            assert ok.http.content_length == 0
            assert ok.http.final_url == "https://ok.example.com/home"
        finally:
            ctx.store.close()


def test_store_new_this_run_and_stale_timeout_invariants(tmp_path: Path) -> None:
    """Regression test for the out/example.com bug where new_this_run reported 7
    even though crtsh found 0 new hosts; also checks transient errors never erase
    prior resolution and never double-count alive+timeout."""
    db_path = tmp_path / "hist.db"
    with Store(db_path) as s1:
        s1.start_run(["example.com"], version="0.1.0")
        assert s1.add_finding(Finding("a.example.com", "crtsh"), root="example.com") is True
        assert s1.add_finding(Finding("b.example.com", "crtsh"), root="example.com") is True
        s1.update_resolution(Resolution("a.example.com", a=["1.2.3.4"]))
        s1.update_resolution(Resolution("b.example.com", a=["5.6.7.8"]))
        s1.update_http("a.example.com", HttpInfo(url="https://a.example.com/", status=200))
        c1 = s1.counts(["example.com"])
        assert c1["new_this_run"] == 2
        assert c1["seen_this_run"] == 2
        assert c1["alive"] == 1
        _assert_partitions(c1)
        s1.finish_run()

    # Second run sees a.example.com again (not new!) and adds c.example.com (new!)
    with Store(db_path) as s2:
        s2.start_run(["example.com"], version="0.1.0")
        assert s2.add_finding(Finding("a.example.com", "crtsh"), root="example.com") is False
        assert s2.add_finding(Finding("c.example.com", "crtsh"), root="example.com") is True
        # Transient DNS timeout on b.example.com preserves prior IPs & resolved flag
        s2.update_resolution(Resolution("b.example.com", error="b.example.com/A: timed out (TIMEOUT)"))
        b = s2.get("b.example.com")
        assert b is not None
        assert b.resolved is True
        assert b.ips == ["5.6.7.8"]
        assert b.dns_status == "timeout"
        # Transient HTTP timeout on a.example.com does NOT double-count alive and probe_timeout
        s2.update_probe_status("a.example.com", "timeout", "ReadTimeout")
        a = s2.get("a.example.com")
        assert a is not None
        assert a.alive is False
        assert a.http is not None  # historical HttpInfo retained
        c2 = s2.counts(["example.com"])
        assert c2["total"] == 3
        assert c2["new_this_run"] == 1
        assert c2["seen_this_run"] == 2
        assert c2["alive"] == 0
        assert c2["probe_timeout"] == 1
        assert c2["probe_unknown"] == 2
        assert c2["dns_timeout"] == 1
        _assert_partitions(c2)


def test_store_migrates_legacy_schema_without_status_columns(tmp_path: Path) -> None:
    """Opening a pre-existing DB without dns_status/probe_status migrates cleanly."""
    import sqlite3

    db_path = tmp_path / "legacy.db"
    conn = sqlite3.connect(db_path)
    conn.executescript(
        """
        CREATE TABLE targets (id INTEGER PRIMARY KEY, root_domain TEXT UNIQUE NOT NULL, created_at TEXT NOT NULL);
        CREATE TABLE runs (id TEXT PRIMARY KEY, roots_json TEXT NOT NULL, started_at TEXT NOT NULL,
            finished_at TEXT, args_json TEXT NOT NULL DEFAULT '{}', version TEXT NOT NULL DEFAULT '', out_dir TEXT);
        CREATE TABLE subdomains (id INTEGER PRIMARY KEY, hostname TEXT UNIQUE NOT NULL, root TEXT NOT NULL,
            first_seen_run TEXT, last_seen_run TEXT, first_seen TEXT NOT NULL, last_seen TEXT NOT NULL,
            resolved INTEGER NOT NULL DEFAULT 0, wildcard INTEGER NOT NULL DEFAULT 0, cname TEXT,
            ips_json TEXT NOT NULL DEFAULT '[]', asn TEXT, org TEXT, http_json TEXT, takeover_json TEXT,
            depth INTEGER NOT NULL DEFAULT 0, in_scope INTEGER NOT NULL DEFAULT 1);
        CREATE TABLE findings (id INTEGER PRIMARY KEY, run_id TEXT NOT NULL, hostname TEXT NOT NULL,
            source TEXT NOT NULL, ts TEXT NOT NULL, UNIQUE(run_id, hostname, source));
        CREATE TABLE source_stats (run_id TEXT NOT NULL, source TEXT NOT NULL, status TEXT NOT NULL,
            found INTEGER NOT NULL DEFAULT 0, unique_count INTEGER NOT NULL DEFAULT 0,
            duration REAL NOT NULL DEFAULT 0, error TEXT, PRIMARY KEY (run_id, source));
        INSERT INTO subdomains(hostname, root, first_seen, last_seen, resolved, http_json)
        VALUES ('old.example.com', 'example.com', '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00',
                1, '{"url": "https://old.example.com/", "status": 200, "extra_future_field": true}');
        """
    )
    conn.close()

    with Store(db_path) as store:
        store.load(["example.com"])
        sub = store.get("old.example.com")
        assert sub is not None
        assert sub.dns_status == "resolved"
        assert sub.probe_status == "alive"
        assert sub.alive is True


# --------------------------------------------------------------------------- Phase 3: API error handling


@pytest.mark.asyncio
@respx.mock
async def test_hackertarget_quota_exceeded_is_rate_limited(tmp_path: Path) -> None:
    respx.get("https://api.hackertarget.com/hostsearch/").mock(
        return_value=httpx.Response(200, text="API count exceeded - Increase Quota with Membership")
    )
    async with httpx.AsyncClient() as client:
        ctx = _make_ctx(tmp_path, client=client)
        try:
            stats = await run_plugin(HackerTarget(), ctx, Target("example.com"))
            assert stats.status is SourceStatus.RATE_LIMITED
            assert "api count exceeded" in (stats.error or "").lower()
            assert "hackertarget" in recursion_blocked(ctx)
        finally:
            ctx.store.close()


@pytest.mark.asyncio
@respx.mock
async def test_grepapp_html_and_malformed_json_error_diagnostics(tmp_path: Path) -> None:
    respx.get("https://grep.app/api/search").mock(
        return_value=httpx.Response(
            200,
            text="<html>challenge</html>",
            headers={"content-type": "text/html; charset=utf-8"},
        )
    )
    async with httpx.AsyncClient() as client:
        ctx = _make_ctx(tmp_path, client=client)
        try:
            stats = await run_plugin(GrepApp(), ctx, Target("example.com"))
            assert stats.status is SourceStatus.ERROR
            assert "invalid JSON" in (stats.error or "")
            assert "HTTP 200" in (stats.error or "")
            assert "text/html" in (stats.error or "")
        finally:
            ctx.store.close()


@pytest.mark.asyncio
@respx.mock
async def test_wayback_and_commoncrawl_stream_retries_and_handles_bad_lines(tmp_path: Path) -> None:
    # Wayback returns 503 once then valid line
    wb_route = respx.get("https://web.archive.org/cdx/search/cdx").mock(
        side_effect=[
            httpx.Response(503, text="temporarily unavailable"),
            httpx.Response(200, text="https://wb.example.com/a\n"),
        ]
    )
    # CommonCrawl index 1 returns 504 -> retries -> fails; index 2 returns malformed line + valid line
    respx.get("https://index.commoncrawl.org/collinfo.json").mock(
        return_value=httpx.Response(
            200,
            json=[
                {"cdx-api": "https://cc1.test/index"},
                {"cdx-api": "https://cc2.test/index"},
            ],
        )
    )
    respx.get("https://cc1.test/index").mock(return_value=httpx.Response(504, text="gateway timeout"))
    respx.get("https://cc2.test/index").mock(
        return_value=httpx.Response(200, text='["not-a-dict"]\n{"url": "https://cc.example.com/x"}\n')
    )
    async with httpx.AsyncClient() as client:
        ctx = _make_ctx(tmp_path, client=client)
        try:
            wb_stats = await run_plugin(Wayback(), ctx, Target("example.com"))
            assert wb_route.call_count == 2
            assert wb_stats.status is SourceStatus.DONE
            assert ctx.store.get("wb.example.com") is not None

            cc_stats = await run_plugin(CommonCrawl(), ctx, Target("example.com"))
            assert cc_stats.status is SourceStatus.DONE
            assert ctx.store.get("cc.example.com") is not None
        finally:
            ctx.store.close()


@pytest.mark.asyncio
@respx.mock
async def test_wayback_empty_read_timeout_has_non_empty_message(tmp_path: Path) -> None:
    respx.get("https://web.archive.org/cdx/search/cdx").mock(side_effect=httpx.ReadTimeout(""))
    async with httpx.AsyncClient() as client:
        ctx = _make_ctx(tmp_path, client=client)
        try:
            stats = await run_plugin(Wayback(), ctx, Target("example.com"))
            assert stats.status is SourceStatus.SKIPPED  # unreachable TransportError
            assert "ReadTimeout: no details" in (stats.error or "")
        finally:
            ctx.store.close()


@pytest.mark.asyncio
@respx.mock
async def test_otx_keeps_passive_dns_when_url_list_returns_403(tmp_path: Path) -> None:
    respx.get("https://otx.alienvault.com/api/v1/indicators/domain/example.com/passive_dns").mock(
        return_value=httpx.Response(
            200,
            json={"passive_dns": [{"hostname": "dns.example.com", "address": "1.2.3.4", "record_type": "A"}]},
        )
    )
    respx.get("https://otx.alienvault.com/api/v1/indicators/domain/example.com/url_list").mock(
        return_value=httpx.Response(403, text="forbidden")
    )
    async with httpx.AsyncClient() as client:
        ctx = _make_ctx(tmp_path, client=client)
        try:
            stats = await run_plugin(Otx(), ctx, Target("example.com"))
            assert stats.status is SourceStatus.DONE
            assert stats.found == 1
            assert ctx.store.get("dns.example.com") is not None
        finally:
            ctx.store.close()


@pytest.mark.asyncio
@respx.mock
async def test_otx_with_configured_bad_key_reports_error_not_skipped(tmp_path: Path) -> None:
    respx.get("https://otx.alienvault.com/api/v1/indicators/domain/example.com/passive_dns").mock(
        return_value=httpx.Response(403, text="invalid key")
    )
    fake_otx = "".join(("demo", "-", "otx", "-", "0001"))
    async with httpx.AsyncClient() as client:
        ctx = _make_ctx(tmp_path, keys={"otx": [fake_otx]}, client=client)
        try:
            stats = await run_plugin(Otx(), ctx, Target("example.com"))
            assert stats.status is SourceStatus.ERROR
            assert fake_otx not in (stats.error or "")
        finally:
            ctx.store.close()


@pytest.mark.asyncio
@respx.mock
async def test_robtex_filters_out_unrelated_shared_ip_domains(tmp_path: Path) -> None:
    respx.get("https://freeapi.robtex.com/pdns/forward/example.com").mock(
        return_value=httpx.Response(
            200,
            text='{"rrname":"api.example.com","rrtype":"A","rrdata":"93.184.216.34"}\n',
        )
    )
    respx.get("https://freeapi.robtex.com/pdns/reverse/93.184.216.34").mock(
        return_value=httpx.Response(
            200,
            text=(
                '{"rrname":"unrelated-cdn-tenant.org","rrtype":"A","rrdata":"93.184.216.34"}\n'
                '{"rrname":"sub.example.com","rrtype":"A","rrdata":"93.184.216.34"}\n'
            ),
        )
    )
    async with httpx.AsyncClient() as client:
        ctx = _make_ctx(tmp_path, client=client)
        try:
            stats = await run_plugin(Robtex(), ctx, Target("example.com"))
            assert stats.status is SourceStatus.DONE
            assert stats.found == 2
            assert ctx.store.get("api.example.com") is not None
            assert ctx.store.get("sub.example.com") is not None
            assert ctx.store.get("unrelated-cdn-tenant.org") is None
        finally:
            ctx.store.close()


# --------------------------------------------------------------------------- StatsBook, recursion & concurrency


@pytest.mark.asyncio
async def test_statsbook_merges_wall_clock_and_aligns_error_with_status(tmp_path: Path) -> None:
    """Reproduces the certspotter/otx bugs where status was ERROR while error text
    was from an earlier TIMEOUT/SKIPPED, and duration summed concurrent calls."""
    async with httpx.AsyncClient() as client:
        ctx = _make_ctx(tmp_path, client=client)
        try:
            book = get_book(ctx)
            # Target 1: SKIPPED (403)
            s1 = SourceStats("otx", status=SourceStatus.SKIPPED, duration=10.0, error="blocked (HTTP 403)")
            book.finish(s1, span=(100.0, 110.0))
            # Target 2: concurrent TIMEOUT overlapping [102, 115]
            s2 = SourceStats("otx", status=SourceStatus.TIMEOUT, duration=13.0, error="timed out after 60s")
            book.finish(s2, span=(102.0, 115.0))
            # Target 3: concurrent ERROR (HTTP 502) overlapping [105, 112]
            s3 = SourceStats("otx", status=SourceStatus.ERROR, duration=7.0, error="HTTP 502 Bad Gateway")
            book.finish(s3, span=(105.0, 112.0))

            merged = {s.source: s for s in book.all()}["otx"]
            assert merged.status is SourceStatus.ERROR
            assert merged.error == "HTTP 502 Bad Gateway"  # NOT "blocked (HTTP 403)" or "timed out"
            assert merged.duration == pytest.approx(15.0)  # [100, 115], NOT 10+13+7=30
            assert merged.attempts == 3
            assert merged.error_count == 1
            assert merged.timeout_count == 1
        finally:
            ctx.store.close()


@pytest.mark.asyncio
async def test_recursion_does_not_run_active_permutation_in_passive_mode(tmp_path: Path) -> None:
    """Ensures passive runs never fire active permutation queries during recursion."""
    perm_called = False

    class FakePassive(Plugin):
        name = "fakepassive"
        kind = SourceKind.PASSIVE
        recursive = True

        async def run(self, ctx: RunContext, target: Target) -> AsyncIterator[Finding]:
            if target.depth == 0:
                for i in range(4):
                    yield Finding(f"s{i}.api.example.com", self.name)

    class FakePermute(Plugin):
        name = "permutation"
        kind = SourceKind.ACTIVE

        async def run(self, ctx: RunContext, target: Target) -> AsyncIterator[Finding]:
            nonlocal perm_called
            perm_called = True
            if False:
                yield  # pragma: no cover

    reg = Registry()
    reg.register(FakePassive)
    reg.register(FakePermute)
    reg._discovered = True

    async with httpx.AsyncClient() as client:
        ctx = _make_ctx(
            tmp_path,
            options=RunOptions(active=False, permute=True, depth=1, skip_resolve=True),
            client=client,
        )
        try:
            res = await Pipeline(ctx, reg).run()
            assert res.exit_code == EXIT_OK
            assert perm_called is False
        finally:
            ctx.store.close()


@pytest.mark.asyncio
async def test_recursion_caps_sub_roots_and_skips_blocked_sources(tmp_path: Path) -> None:
    calls: list[str] = []

    class BlockedPassive(Plugin):
        name = "blockedsrc"
        kind = SourceKind.PASSIVE
        recursive = True

        async def run(self, ctx: RunContext, target: Target) -> AsyncIterator[Finding]:
            calls.append(target.root)
            raise SkipPlugin("blocked (HTTP 403)")
            yield  # pragma: no cover

    class SeedPassive(Plugin):
        name = "seedsrc"
        kind = SourceKind.PASSIVE
        recursive = True

        async def run(self, ctx: RunContext, target: Target) -> AsyncIterator[Finding]:
            if target.depth == 0:
                for p in range(15):
                    for c in range(4):
                        yield Finding(f"c{c}.p{p}.example.com", self.name)

    reg = Registry()
    reg.register(BlockedPassive)
    reg.register(SeedPassive)
    reg._discovered = True

    async with httpx.AsyncClient() as client:
        ctx = _make_ctx(
            tmp_path,
            options=RunOptions(depth=1, max_recursion_roots=3, skip_resolve=True),
            client=client,
        )
        try:
            await Pipeline(ctx, reg).run()
            # Blocked source ran once on apex and was NOT hammered on sub-roots
            assert calls == ["example.com"]
            # Sub-root cap limited recursion targets to 3
            seed_stats = {s.source: s for s in get_book(ctx).all()}["seedsrc"]
            assert seed_stats.attempts == 1 + 3
        finally:
            ctx.store.close()


@pytest.mark.asyncio
async def test_ui_footer_excludes_resolve_from_discovery_totals(tmp_path: Path) -> None:
    ui = UI(force_plain=False)
    ui.on_stats(SourceStats("crtsh", status=SourceStatus.DONE, found=10, unique=8))
    ui.on_stats(SourceStats("resolve", status=SourceStatus.DONE, found=8, unique=5))
    from rich.console import Console

    console = Console(width=120, no_color=True)
    with console.capture() as cap:
        console.print(ui._render(final=True))
    rendered = cap.get()
    assert "10 found" in rendered
    assert "8 new" in rendered
    assert "18 found" not in rendered
    assert "13 new" not in rendered


def test_store_concurrent_reads_and_writes(tmp_path: Path) -> None:
    with Store(tmp_path / "conc.db") as store:
        store.start_run(["example.com"])
        errors: list[Exception] = []

        def writer(prefix: str) -> None:
            try:
                for i in range(100):
                    store.add_finding(Finding(f"{prefix}-{i}.example.com", "src"), root="example.com")
            except Exception as exc:
                errors.append(exc)

        def reader() -> None:
            try:
                for _ in range(100):
                    _ = store.counts(["example.com"])
                    _ = len(store)
                    _ = store.subdomains(["example.com"])
            except Exception as exc:
                errors.append(exc)

        threads = [
            threading.Thread(target=writer, args=("w1",)),
            threading.Thread(target=writer, args=("w2",)),
            threading.Thread(target=reader),
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        assert not errors
        assert store.counts(["example.com"])["total"] == 200
        assert store.counts(["example.com"])["new_this_run"] == 200


# --------------------------------------------------------------------------- DNS pycares 5.x & error isolation


def test_record_data_handles_pycares5_shapes() -> None:
    @dataclass
    class FakeRec:
        data: object

    @dataclass
    class FakePTR:
        dname: str

    @dataclass
    class FakeTXT:
        data: bytes

    @dataclass
    class FakeSOA:
        mname: str

    assert _record_data(FakeRec(FakePTR("host.example.com"))) == "host.example.com"
    assert _record_data(FakeRec(FakeTXT(b"v=spf1 include:_spf.example.com ~all"))) == (
        "v=spf1 include:_spf.example.com ~all"
    )
    assert _record_data(FakeRec(FakeSOA("ns1.example.com"))) == "ns1.example.com"


@pytest.mark.asyncio
async def test_resolver_pool_preserves_aaaa_timeout_and_isolates_exceptions() -> None:
    pool = ResolverPool(["1.1.1.1"], retries=0)

    async def fake_query_raw(name: str, qtype: str, *, trusted: bool = False) -> list[tuple[int, str, str]]:
        if name == "aaaa-to.example.com":
            if qtype == "A":
                return []
            raise TimeoutError("aaaa-to.example.com/AAAA: timed out (TIMEOUT)")
        if name == "boom.example.com":
            raise RuntimeError("unexpected dns error")
        return [(1, name, "93.184.216.34")]

    pool.query_raw = fake_query_raw  # type: ignore[method-assign]
    results = await pool.resolve_many(["ok.example.com", "aaaa-to.example.com", "boom.example.com"])
    assert results["ok.example.com"].resolved is True
    assert results["aaaa-to.example.com"].resolved is False
    assert "timed out" in (results["aaaa-to.example.com"].error or "")
    assert "ProcessingError" in (results["boom.example.com"].error or "")
    await pool.close()


# --------------------------------------------------------------------------- Security & enrich plugins


@pytest.mark.asyncio
@respx.mock
async def test_takeover_domain_boundary_and_timeout_not_dangling(tmp_path: Path) -> None:
    async with httpx.AsyncClient() as client:
        ctx = _make_ctx(tmp_path, options=RunOptions(probe=True), client=client)
        try:
            # Should NOT match 'notamazonaws.com' against 'amazonaws.com'
            ctx.store.add_finding(
                Finding("safe.example.com", "crtsh", cname="bucket.notamazonaws.com"),
                root="example.com",
            )
            ctx.store.update_resolution(Resolution("safe.example.com", cname=["bucket.notamazonaws.com"]))
            # Should NOT flag DNS timeout as dangling CNAME
            ctx.store.add_finding(
                Finding("to.example.com", "crtsh", cname="app.herokuapp.com"),
                root="example.com",
            )
            ctx.store.update_resolution(
                Resolution("to.example.com", error="to.example.com/A: timed out (TIMEOUT)")
            )
            respx.get("https://to.example.com/").mock(side_effect=httpx.ConnectError("refused"))
            respx.get("http://to.example.com/").mock(side_effect=httpx.ConnectError("refused"))

            stats = await run_plugin(Takeover(), ctx, Target("example.com"))
            assert stats.status is SourceStatus.DONE
            assert stats.found == 0
            assert ctx.store.get("safe.example.com").takeover is None  # type: ignore[union-attr]
            to_data = ctx.store.get("to.example.com").takeover  # type: ignore[union-attr]
            assert to_data is not None and to_data["dangling"] is False
        finally:
            ctx.store.close()


@pytest.mark.asyncio
@respx.mock
async def test_ipinfo_skips_private_ips_and_reports_429(tmp_path: Path) -> None:
    route = respx.post("http://ip-api.com/batch").mock(return_value=httpx.Response(429, text="rate limited"))
    async with httpx.AsyncClient() as client:
        ctx = _make_ctx(tmp_path, options=RunOptions(probe=True), client=client)
        try:
            ctx.store.add_finding(Finding("priv.example.com", "crtsh"), root="example.com")
            ctx.store.update_resolution(Resolution("priv.example.com", a=["10.0.0.5", "192.168.1.1"]))
            stats = await run_plugin(IpInfo(), ctx, Target("example.com"))
            assert stats.status is SourceStatus.DONE
            assert route.call_count == 0  # private IPs never sent externally

            ctx.store.add_finding(Finding("pub.example.com", "crtsh"), root="example.com")
            ctx.store.update_resolution(Resolution("pub.example.com", a=["93.184.216.34"]))
            stats2 = await run_plugin(IpInfo(), ctx, Target("example.com"))
            assert stats2.status is SourceStatus.RATE_LIMITED
            assert route.call_count == 1
        finally:
            ctx.store.close()


def test_secret_redaction_csv_injection_and_input_validation(tmp_path: Path) -> None:
    fake_shodan = "".join(("demo", "+", "val", "/", "001"))
    fake_uid = "".join(("demo", "_", "uid"))
    fake_part = "".join(("demo", "_", "part"))
    kr = KeyRing({"shodan": [fake_shodan], "censys": [f"{fake_uid}:{fake_part}"]})
    redacted = kr.redact(f"val=demo%2Bval%2F001 user={fake_uid} second={fake_part}")
    assert fake_shodan not in redacted
    assert "demo%2Bval%2F001" not in redacted
    assert fake_part not in redacted
    assert fake_uid not in redacted

    fake_qval = "".join(("demo", "_", "param"))
    q_url = f"https://api.example/x?apikey={fake_qval}&q=test"
    sanitized = sanitize_url(q_url)
    assert "apikey=%2A%2A%2A" in sanitized or "***" in sanitized
    assert fake_qval not in sanitized
    fake_arg1 = "".join(("demo", "_", "arg1"))
    fake_arg2 = "".join(("demo", "_", "arg2"))
    cmd_out = redact_cmd(["tool", "-d", "example.com", "-t", fake_arg1, f"--api-key={fake_arg2}"])
    assert fake_arg1 not in cmd_out
    assert fake_arg2 not in cmd_out

    assert normalize_hostname(None) is None
    assert normalize_hostname(12345) is None  # type: ignore[arg-type]
    assert normalize_hostname(["bad"]) is None  # type: ignore[arg-type]
    assert normalize_hostname("*.API.Example.com.") == "api.example.com"

    # CSV formula injection neutralization
    sub = Subdomain(
        hostname="evil.example.com",
        root="example.com",
        http=HttpInfo(url="https://evil.example.com/", status=200, title="=CMD|' /C calc'!A0"),
        org="+HYPERLINK('http://x')",
    )
    csv_path = write_csv_report(tmp_path / "csv", [sub])
    with csv_path.open("r", encoding="utf-8", newline="") as fh:
        rows = list(csv.DictReader(fh))
    assert rows[0]["http_title"].startswith("'=CMD")
    assert rows[0]["org"].startswith("'+HYPERLINK")

    # Config set rejects malformed key
    with pytest.raises(ValueError):
        set_config_value(tmp_path / "cfg.yaml", "keys..bad", "val")

    # Log file redacts secrets even inside formatted tracebacks
    log_file = tmp_path / "run.log"
    logger = setup_logging(2, log_file, redact=kr.redact, console=False)
    try:
        try:
            raise RuntimeError(f"boom with {fake_shodan}")
        except RuntimeError:
            logger.exception("caught error")
    finally:
        for h in list(logger.handlers):
            logger.removeHandler(h)
            h.close()
    log_text = log_file.read_text(encoding="utf-8")
    assert fake_shodan not in log_text
    assert "***" in log_text


def test_cli_validates_empty_and_invalid_inputs() -> None:
    runner = CliRunner()
    assert runner.invoke(cli_app, ["enum"]).exit_code != 0
    assert runner.invoke(cli_app, ["enum", "-d", "not_a_domain"]).exit_code != 0
    assert runner.invoke(cli_app, ["enum", "-d", "example.com", "--depth", "-1"]).exit_code != 0
    assert runner.invoke(cli_app, ["enum", "-d", "example.com", "--qps", "0"]).exit_code != 0
    assert runner.invoke(cli_app, ["enum", "-d", "example.com", "--concurrency", "0"]).exit_code != 0


def test_cli_update_and_upgrade_are_strictly_separated(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    recorded: list[dict[str, Any]] = []

    async def fake_run_update(cfg: Any, **kwargs: Any) -> tuple[int, list[updater.UpdateResult]]:
        if kwargs.get("repo_url"):
            updater.validate_repo_url(str(kwargs["repo_url"]))
        recorded.append(kwargs)
        comp = "self" if kwargs.get("do_self") else ("data" if kwargs.get("do_data") else "tools")
        return 0, [updater.UpdateResult(comp, "up_to_date", "ok")]

    monkeypatch.setattr(updater, "run_update", fake_run_update)
    monkeypatch.setenv("ALLFINDER_HOME", str(tmp_path / "home"))
    runner = CliRunner()

    # update: app/code ONLY (no data, no tools)
    r_upd = runner.invoke(cli_app, ["update", "--check"])
    assert r_upd.exit_code == 0, r_upd.output
    assert recorded[-1]["do_self"] is True
    assert recorded[-1]["do_data"] is False
    assert recorded[-1]["do_tools"] is False
    assert recorded[-1]["check_only"] is True

    # update rejects insecure http:// repo override
    r_bad = runner.invoke(cli_app, ["update", "--repo", "http://evil.example/repo.git"])
    assert r_bad.exit_code == 2

    # update no longer accepts --data / --large / --tools
    assert runner.invoke(cli_app, ["update", "--data"]).exit_code != 0
    assert runner.invoke(cli_app, ["update", "--large"]).exit_code != 0

    # upgrade: data/wordlists/resolvers ONLY (no self-update)
    r_upg = runner.invoke(cli_app, ["upgrade", "--check"])
    assert r_upg.exit_code == 0, r_upg.output
    assert recorded[-1]["do_self"] is False
    assert recorded[-1]["do_data"] is True
    assert recorded[-1]["do_tools"] is False
    assert recorded[-1]["check_only"] is True

    # upgrade --large --tools
    r_upg_lt = runner.invoke(cli_app, ["upgrade", "--large", "--tools"])
    assert r_upg_lt.exit_code == 0, r_upg_lt.output
    assert recorded[-1]["do_self"] is False
    assert recorded[-1]["do_data"] is True
    assert recorded[-1]["do_tools"] is True
    assert recorded[-1]["include_large"] is True

    # upgrade --tools-only
    r_upg_to = runner.invoke(cli_app, ["upgrade", "--tools-only"])
    assert r_upg_to.exit_code == 0, r_upg_to.output
    assert recorded[-1]["do_self"] is False
    assert recorded[-1]["do_data"] is False
    assert recorded[-1]["do_tools"] is True


# --------------------------------------------------------------------------- Minimal output (3 default files)


def test_default_reports_write_exactly_three_security_files(tmp_path: Path) -> None:
    with Store(tmp_path / "out.db") as store:
        run = store.start_run(["example.com"], args={"probe": True}, version="0.1.0")
        subs = [
            Subdomain(
                hostname="live.example.com",
                root="example.com",
                resolved=True,
                ips=["93.184.216.34"],
                http=HttpInfo(url="https://live.example.com/", status=200),
                probe_status="alive",
                dns_status="resolved",
            ),
            Subdomain(
                hostname="dead.example.com",
                root="example.com",
                resolved=True,
                ips=["93.184.216.34"],
                probe_status="inactive",
                dns_status="resolved",
            ),
            Subdomain(
                hostname="to.example.com",
                root="example.com",
                resolved=False,
                probe_status="timeout",
                dns_status="timeout",
            ),
        ]
        # Default: strictly 3 files
        min_dir = tmp_path / "minimal"
        written = write_all_reports(
            min_dir,
            subs=subs,
            related=["other.org"],
            stats=[SourceStats("crtsh", status=SourceStatus.DONE, found=3, unique=3)],
            run=run,
            counts={"total": 3, "resolved": 2, "alive": 1},
        )
        names = {p.name for p in min_dir.iterdir()}
        assert names == {"alive.txt", "subdomains.txt", "results.json"}
        assert set(written) == {"alive.txt", "subdomains.txt", "results.json"}
        assert (min_dir / "alive.txt").read_text(encoding="utf-8").splitlines() == [
            "https://live.example.com/"
        ]
        assert (min_dir / "subdomains.txt").read_text(encoding="utf-8").splitlines() == [
            "dead.example.com",
            "live.example.com",
            "to.example.com",
        ]
        doc = json.loads((min_dir / "results.json").read_text(encoding="utf-8"))
        assert doc["run"]["probe_enabled"] is True
        assert len(doc["subdomains"]) == 3

        # Full opt-in: all 9 report files
        full_dir = tmp_path / "full"
        write_all_reports(
            full_dir,
            subs=subs,
            related=["other.org"],
            stats=[SourceStats("crtsh", status=SourceStatus.DONE, found=3, unique=3)],
            run=run,
            counts={"total": 3, "resolved": 2, "alive": 1},
            full=True,
        )
        full_names = {p.name for p in full_dir.iterdir()}
        assert full_names == {
            "alive.txt",
            "subdomains.txt",
            "resolved.txt",
            "wildcards.txt",
            "related_domains.txt",
            "results.json",
            "results.jsonl",
            "results.csv",
            "sources.txt",
        }


def test_enum_default_omits_run_log_and_full_output_creates_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner = CliRunner()
    monkeypatch.setenv("ALLFINDER_HOME", str(tmp_path / "home"))
    res_min = runner.invoke(
        cli_app,
        [
            "enum",
            "-d",
            "example.com",
            "--passive-only",
            "--use",
            "assetfinder",
            "-o",
            str(tmp_path / "out_min"),
            "--db",
            str(tmp_path / "min.db"),
        ],
    )
    assert res_min.exit_code == 0, res_min.output
    run_dirs = list((tmp_path / "out_min" / "example.com").iterdir())
    assert len(run_dirs) == 1
    assert {p.name for p in run_dirs[0].iterdir()} == {"alive.txt", "subdomains.txt", "results.json"}

    res_full = runner.invoke(
        cli_app,
        [
            "enum",
            "-d",
            "example.com",
            "--passive-only",
            "--use",
            "assetfinder",
            "--full-output",
            "-o",
            str(tmp_path / "out_full"),
            "--db",
            str(tmp_path / "full.db"),
        ],
    )
    assert res_full.exit_code == 0, res_full.output
    full_dirs = list((tmp_path / "out_full" / "example.com").iterdir())
    assert len(full_dirs) == 1
    assert "run.log" in {p.name for p in full_dirs[0].iterdir()}
    assert "results.csv" in {p.name for p in full_dirs[0].iterdir()}


# --------------------------------------------------------------------------- GitHub auto-updater


def test_updater_validates_repo_url_and_branch() -> None:
    assert updater.validate_repo_url(updater.DEFAULT_REPO_URL) == updater.DEFAULT_REPO_URL
    assert updater.validate_branch("main") == "main"
    assert updater.validate_branch("feature/update-1.2") == "feature/update-1.2"
    with pytest.raises(ValueError):
        updater.validate_repo_url("http://github.com/Manjeet81/allfinder.git")
    with pytest.raises(ValueError):
        updater.validate_repo_url("--upload-pack=evil")
    with pytest.raises(ValueError):
        updater.validate_branch("--option")
    with pytest.raises(ValueError):
        updater.validate_branch("main..other")


@pytest.mark.asyncio
async def test_updater_git_checkout_flows(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = Config(data_dir=tmp_path / "home")
    fake_repo = tmp_path / "repo"
    (fake_repo / ".git").mkdir(parents=True)
    monkeypatch.setattr(updater, "detect_install_mode", lambda *a, **k: ("git", fake_repo))
    monkeypatch.setattr(updater.shutil, "which", lambda name: "git" if name == "git" else None)

    def make_runner(state: dict[str, Any]):
        async def fake_run_capture(cmd: list[str], **kwargs: Any) -> tuple[list[str], ProcResult]:
            state["cmds"].append(cmd)
            if "rev-parse" in cmd and "--abbrev-ref" in cmd:
                return ["main"], ProcResult(returncode=0)
            if "remote" in cmd and "get-url" in cmd:
                return [updater.DEFAULT_REPO_URL], ProcResult(returncode=0)
            if "rev-parse" in cmd and "HEAD" in cmd:
                return [state["local"]], ProcResult(returncode=0)
            if "fetch" in cmd:
                if state.get("fetch_fail"):
                    return [], ProcResult(returncode=128, stderr=["fatal: unable to access"])
                return [], ProcResult(returncode=0)
            if "rev-parse" in cmd and "FETCH_HEAD" in cmd:
                return [state["remote"]], ProcResult(returncode=0)
            if "rev-list" in cmd:
                return [str(state["behind"])], ProcResult(returncode=0)
            if "log" in cmd:
                return ["bbbbbbb fix: sample update"], ProcResult(returncode=0)
            if "status" in cmd and "--porcelain" in cmd:
                return ([" M file.py"] if state.get("dirty") else []), ProcResult(returncode=0)
            if "pull" in cmd:
                if state.get("pull_fail"):
                    return [], ProcResult(returncode=128, stderr=["fatal: Not possible to fast-forward"])
                state["local"] = state["remote"]
                return ["Updating..."], ProcResult(returncode=0)
            if "pip" in cmd and "install" in cmd:
                return ["Successfully installed"], ProcResult(returncode=0)
            return [], ProcResult(returncode=0)

        return fake_run_capture

    # 1) Already up to date -> no pull or pip
    st1: dict[str, Any] = {"cmds": [], "local": "aaaaaaa1", "remote": "aaaaaaa1", "behind": 0}
    monkeypatch.setattr(updater, "run_capture", make_runner(st1))
    r1 = await updater.self_update(cfg)
    assert r1.status == "up_to_date"
    assert not any("pull" in c for c in st1["cmds"])

    # 2) --check with new commit -> update_available, zero mutating calls
    st2: dict[str, Any] = {"cmds": [], "local": "aaaaaaa1", "remote": "bbbbbbb2", "behind": 1}
    monkeypatch.setattr(updater, "run_capture", make_runner(st2))
    r2 = await updater.self_update(cfg, check_only=True)
    assert r2.status == "update_available"
    assert not any("pull" in c or "pip" in c for c in st2["cmds"])

    # 3) Dirty working tree -> blocked, no destructive pull
    st3: dict[str, Any] = {"cmds": [], "local": "aaaaaaa1", "remote": "bbbbbbb2", "behind": 1, "dirty": True}
    monkeypatch.setattr(updater, "run_capture", make_runner(st3))
    r3 = await updater.self_update(cfg)
    assert r3.status == "blocked"
    assert not r3.ok
    assert not any("pull" in c for c in st3["cmds"])

    # 4) Clean repo with new commit -> fast-forward pull + pip install -e + metadata saved
    st4: dict[str, Any] = {"cmds": [], "local": "aaaaaaa1", "remote": "bbbbbbb2", "behind": 1}
    monkeypatch.setattr(updater, "run_capture", make_runner(st4))
    r4 = await updater.self_update(cfg)
    assert r4.status == "updated"
    assert any("pull" in c and "--ff-only" in c for c in st4["cmds"])
    assert any("pip" in c and "-e" in c for c in st4["cmds"])
    assert updater.load_install_meta(cfg.data_dir)["installed_sha"] == "bbbbbbb2"

    # 5) Fetch failure / non-fast-forward -> exit code 1
    st5: dict[str, Any] = {"cmds": [], "local": "aaaaaaa1", "remote": "bbbbbbb2", "behind": 1, "fetch_fail": True}
    monkeypatch.setattr(updater, "run_capture", make_runner(st5))
    code, res = await updater.run_update(cfg, do_self=True, do_data=False, do_tools=False)
    assert code == 1
    assert res[0].status == "failed"


@pytest.mark.asyncio
@respx.mock
async def test_updater_pip_and_pipx_modes_and_api_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = Config(data_dir=tmp_path / "home")
    updater.save_install_meta(
        cfg.data_dir,
        repo_url=updater.DEFAULT_REPO_URL,
        branch="main",
        sha="1111111abcdef",
        mode="pipx",
    )
    calls: list[list[str]] = []

    async def fake_run_capture(cmd: list[str], **kwargs: Any) -> tuple[list[str], ProcResult]:
        calls.append(cmd)
        if "ls-remote" in cmd:
            return ["2222222fedcba\trefs/heads/main"], ProcResult(returncode=0)
        return ["installed"], ProcResult(returncode=0)

    monkeypatch.setattr(updater, "run_capture", fake_run_capture)
    monkeypatch.setattr(updater, "detect_install_mode", lambda *a, **k: ("pipx", None))
    monkeypatch.setattr(updater.shutil, "which", lambda name: name if name in ("git", "pipx") else None)
    r_pipx = await updater.self_update(cfg)
    assert r_pipx.status == "updated"
    assert any(c[0] == "pipx" and "--force" in c for c in calls)
    assert updater.load_install_meta(cfg.data_dir)["installed_sha"] == "2222222fedcba"

    # Non-git pip mode without git installed -> falls back to GitHub HTTPS API
    calls.clear()
    monkeypatch.setattr(updater, "detect_install_mode", lambda *a, **k: ("pip", None))
    monkeypatch.setattr(updater.shutil, "which", lambda name: None)
    respx.get("https://api.github.com/repos/Manjeet81/allfinder/commits/main").mock(
        return_value=httpx.Response(200, json={"sha": "3333333abcdef"})
    )
    r_pip = await updater.self_update(cfg)
    assert r_pip.status == "updated"
    assert any("pip" in c and "--upgrade" in c for c in calls)
    assert updater.load_install_meta(cfg.data_dir)["installed_sha"] == "3333333abcdef"


# --------------------------------------------------------------------------- System-wide remover


def test_uninstaller_safety_guards(tmp_path: Path) -> None:
    assert uninstaller._is_safe_path(Path.home()) is False
    assert uninstaller._is_safe_path(Path(tmp_path.anchor)) is False
    fake_bad_repo = tmp_path / "not_allfinder"
    fake_bad_repo.mkdir()
    (fake_bad_repo / "pyproject.toml").write_text('[project]\nname = "other"\n', encoding="utf-8")
    assert uninstaller._is_verified_repo(fake_bad_repo) is False

    fake_repo = tmp_path / "allfinder_clone"
    fake_repo.mkdir()
    (fake_repo / "pyproject.toml").write_text('[project]\nname = "allfinder"\n', encoding="utf-8")
    assert uninstaller._is_verified_repo(fake_repo) is True

    bad_data = tmp_path / "documents"
    bad_data.mkdir()
    assert uninstaller._is_safe_data_dir(bad_data) is False
    good_data = tmp_path / ".allfinder"
    good_data.mkdir()
    assert uninstaller._is_safe_data_dir(good_data) is True


@pytest.mark.asyncio
async def test_uninstaller_plan_and_execute_mocked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    data_dir = tmp_path / ".allfinder"
    data_dir.mkdir()
    (data_dir / "config.yaml").write_text("keys: {}\n", encoding="utf-8")
    repo_dir = tmp_path / "allfinder"
    (repo_dir / ".git").mkdir(parents=True)
    (repo_dir / "pyproject.toml").write_text('[project]\nname = "allfinder"\n', encoding="utf-8")
    out_dir = tmp_path / "out"
    out_dir.mkdir()
    (out_dir / "subdomains.txt").write_text("a.example.com\n", encoding="utf-8")

    cfg = Config(data_dir=data_dir)
    monkeypatch.setattr(uninstaller, "detect_install_mode", lambda *a, **k: ("git", repo_dir))
    monkeypatch.setattr(uninstaller, "_find_stray_scripts", lambda ex: [])

    # Default plan includes pip + data + repo, NOT ./out
    items = uninstaller.plan_removal(cfg, repo_root=repo_dir, cwd=tmp_path)
    kinds = {i.kind for i in items}
    assert "data" in kinds
    assert "repo" in kinds
    assert "out" not in kinds

    # Respect --keep-data, --keep-repo, --with-out
    items_opts = uninstaller.plan_removal(
        cfg, keep_data=True, keep_repo=True, with_out=True, repo_root=repo_dir, cwd=tmp_path
    )
    kinds_opts = {i.kind for i in items_opts}
    assert "data" not in kinds_opts
    assert "repo" not in kinds_opts
    assert "out" in kinds_opts

    # Dry run via CLI removes nothing
    runner = CliRunner()
    monkeypatch.setenv("ALLFINDER_HOME", str(data_dir))
    res_dry = runner.invoke(cli_app, ["remove", "--dry-run"])
    assert res_dry.exit_code == 0, res_dry.output
    assert data_dir.exists()
    assert repo_dir.exists()

    # Non-interactive CLI without --yes refuses to delete
    res_refuse = runner.invoke(cli_app, ["remove"])
    assert res_refuse.exit_code != 0
    assert data_dir.exists()

    # Execute removal cleanly (mocking pip & deferred scheduling so test stays isolated)
    async def fake_run_capture(cmd: list[str], **kwargs: Any) -> tuple[list[str], ProcResult]:
        return ["ok"], ProcResult(returncode=0)

    monkeypatch.setattr(uninstaller, "run_capture", fake_run_capture)
    monkeypatch.setattr(uninstaller, "_schedule_deferred_delete", lambda paths: (True, "mock"))
    # Execute data + out removal directly (real safe temp deletes) and verify
    data_item = [i for i in items if i.kind == "data"]
    out_item = [i for i in items_opts if i.kind == "out"]
    code, results = await uninstaller.execute_removal([*data_item, *out_item])
    assert code == 0
    assert all(r.status == "removed" for r in results)
    assert not data_dir.exists()
    assert not out_dir.exists()
