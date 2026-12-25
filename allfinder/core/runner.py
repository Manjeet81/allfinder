"""Run a set of plugins concurrently with per-plugin timeouts and error capture.

Each finding is stored the moment it arrives.  Errors never abort the run:
they land in ``SourceStats.error`` and are shown at the end.
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Iterable
from dataclasses import replace

from allfinder.core.context import RunContext
from allfinder.core.http import AuthError, HttpError, RateLimited
from allfinder.core.models import Finding, SourceStats, SourceStatus, Target, utcnow
from allfinder.plugins.base import Plugin, SkipPlugin

log = logging.getLogger("allfinder.runner")

_STATUS_RANK = {
    SourceStatus.PENDING: 0,
    SourceStatus.SKIPPED: 1,
    SourceStatus.DONE: 2,
    SourceStatus.RUNNING: 3,
    SourceStatus.RATE_LIMITED: 4,
    SourceStatus.TIMEOUT: 5,
    SourceStatus.ERROR: 6,
}


def _merged_span(intervals: list[tuple[float, float]]) -> float:
    """Compute non-overlapping wall-clock duration from ``(start, end)`` pairs."""
    if not intervals:
        return 0.0
    ordered = sorted(intervals)
    cur_s, cur_e = ordered[0]
    total = 0.0
    for s, e in ordered[1:]:
        if s <= cur_e:
            if e > cur_e:
                cur_e = e
        else:
            total += max(0.0, cur_e - cur_s)
            cur_s, cur_e = s, e
    total += max(0.0, cur_e - cur_s)
    return total


class StatsBook:
    """Aggregates per-source stats across rounds/targets and persists them."""

    def __init__(self, ctx: RunContext) -> None:
        self.ctx = ctx
        self._totals: dict[str, SourceStats] = {}
        self._live: dict[str, SourceStats] = {}
        self._intervals: dict[str, list[tuple[float, float]]] = {}

    def begin(self, stats: SourceStats) -> None:
        """Called when a plugin starts (or is skipped) for one target."""
        self._live[stats.source] = stats
        self._emit(stats.source)

    def progress(self, stats: SourceStats) -> None:
        self._emit(stats.source)

    def finish(self, stats: SourceStats, *, span: tuple[float, float] | None = None) -> None:
        self._live.pop(stats.source, None)
        if span is not None and span[1] >= span[0]:
            self._intervals.setdefault(stats.source, []).append(span)
        total = self._totals.get(stats.source)
        if total is None:
            total = replace(stats)
            total.attempts = 1
            total.error_count = 1 if stats.status is SourceStatus.ERROR else 0
            total.timeout_count = 1 if stats.status is SourceStatus.TIMEOUT else 0
            total.rate_limited_count = 1 if stats.status is SourceStatus.RATE_LIMITED else 0
            if span is not None:
                total.duration = _merged_span(self._intervals[stats.source])
            self._totals[stats.source] = total
        else:
            total.found += stats.found
            total.unique += stats.unique
            total.attempts += 1
            if stats.status is SourceStatus.ERROR:
                total.error_count += 1
            elif stats.status is SourceStatus.TIMEOUT:
                total.timeout_count += 1
            elif stats.status is SourceStatus.RATE_LIMITED:
                total.rate_limited_count += 1
            if span is not None:
                total.duration = _merged_span(self._intervals[stats.source])
            else:
                total.duration += stats.duration
            prev_status = total.status
            if _STATUS_RANK[stats.status] > _STATUS_RANK[prev_status]:
                total.status = stats.status
                total.error = stats.error
            elif stats.status == prev_status and stats.error and not total.error:
                total.error = stats.error
            if prev_status is SourceStatus.SKIPPED and total.status is SourceStatus.DONE:
                total.error = None
            if total.started_at is None or (
                stats.started_at is not None and stats.started_at < total.started_at
            ):
                total.started_at = stats.started_at
            total.finished_at = stats.finished_at
        self.ctx.store.save_stats(total)
        self._emit(stats.source)

    def _merged(self, source: str) -> SourceStats:
        total = self._totals.get(source)
        live = self._live.get(source)
        if total is None and live is None:
            return SourceStats(source)
        if total is None:
            assert live is not None
            return replace(live)
        if live is None:
            return replace(total)
        merged = replace(total)
        merged.found += live.found
        merged.unique += live.unique
        merged.duration = max(total.duration, live.duration)
        merged.status = live.status
        return merged

    def _emit(self, source: str) -> None:
        if self.ctx.on_stats is not None:
            self.ctx.on_stats(self._merged(source))

    def all(self) -> list[SourceStats]:
        names = set(self._totals) | set(self._live)
        return [self._merged(n) for n in sorted(names)]

    def errors(self) -> list[SourceStats]:
        return [
            s
            for s in self.all()
            if s.status in (SourceStatus.ERROR, SourceStatus.TIMEOUT, SourceStatus.RATE_LIMITED)
        ]


def get_book(ctx: RunContext) -> StatsBook:
    book = ctx.extras.get("stats_book")
    if book is None:
        book = ctx.extras["stats_book"] = StatsBook(ctx)
    return book


def recursion_blocked(ctx: RunContext) -> dict[str, str]:
    """Sources that should not be re-run on recursion sub-roots this run."""
    blocked = ctx.extras.get("recursion_blocked")
    if blocked is None:
        blocked = ctx.extras["recursion_blocked"] = {}
    return blocked


def ingest(ctx: RunContext, finding: Finding, target: Target) -> bool:
    """Store one finding; returns ``True`` if the hostname was new."""
    matched = ctx.scope.root_for(finding.hostname)
    in_scope = matched is not None
    root = matched if matched is not None else target.apex
    is_new = ctx.store.add_finding(finding, root=root, depth=target.depth, in_scope=in_scope)
    if ctx.on_finding is not None and in_scope:
        ctx.on_finding(finding, is_new)
    return is_new


async def run_plugin(
    plugin: Plugin,
    ctx: RunContext,
    target: Target,
    *,
    semaphore: asyncio.Semaphore | None = None,
    book: StatsBook | None = None,
) -> SourceStats:
    book = book or get_book(ctx)
    stats = SourceStats(plugin.name)

    reason = plugin.check(ctx)
    if reason:
        stats.status = SourceStatus.SKIPPED
        stats.error = reason
        book.begin(stats)
        book.finish(stats)
        return stats
    if ctx.out_of_time():
        stats.status = SourceStatus.SKIPPED
        stats.error = "time budget exhausted"
        book.begin(stats)
        book.finish(stats)
        return stats

    sem = semaphore or asyncio.Semaphore(1)
    async with sem:
        stats.status = SourceStatus.RUNNING
        stats.started_at = utcnow()
        t0 = time.monotonic()
        t_end = t0
        book.begin(stats)
        timeout = ctx.timeout_for(plugin.name, plugin.default_timeout)
        last_emit = t0
        blocked = recursion_blocked(ctx)
        try:
            async with asyncio.timeout(timeout):
                async for finding in plugin.run(ctx, target):
                    if finding is None:
                        continue
                    stats.found += 1
                    if ingest(ctx, finding, target):
                        stats.unique += 1
                    now = time.monotonic()
                    if stats.found % 50 == 0 or now - last_emit > 0.5:
                        stats.duration = now - t0
                        last_emit = now
                        book.progress(stats)
            stats.status = SourceStatus.DONE
        except SkipPlugin as exc:
            stats.status = SourceStatus.SKIPPED
            stats.error = ctx.redact(str(exc))[:300]
            blocked.setdefault(plugin.name, stats.error)
        except TimeoutError:
            stats.status = SourceStatus.TIMEOUT
            stats.error = f"timed out after {int(timeout)}s"
        except RateLimited as exc:
            stats.status = SourceStatus.RATE_LIMITED
            stats.error = ctx.redact(str(exc))[:300]
            blocked.setdefault(plugin.name, "rate limited")
        except AuthError as exc:
            key_provider = getattr(plugin, "key_provider", None)
            has_key = bool(key_provider and ctx.keys.has(key_provider))
            keyless = not (plugin.requires or {}).get("api_keys") and not has_key
            if keyless:
                stats.status = SourceStatus.SKIPPED
                stats.error = f"blocked (HTTP {exc.status})"
                blocked.setdefault(plugin.name, stats.error)
            else:
                stats.status = SourceStatus.ERROR
                stats.error = ctx.redact(f"{type(exc).__name__}: {exc}")[:300]
                blocked.setdefault(plugin.name, "auth error")
        except HttpError as exc:
            # a third-party service that is unreachable or refuses anonymous clients is
            # "unavailable", not a failure of this run
            key_provider = getattr(plugin, "key_provider", None)
            has_key = bool(key_provider and ctx.keys.has(key_provider))
            keyless = not (plugin.requires or {}).get("api_keys") and not has_key
            if exc.status is None:
                stats.status = SourceStatus.SKIPPED
                stats.error = ctx.redact(f"unreachable: {exc}")[:200]
                blocked.setdefault(plugin.name, stats.error)
            elif exc.status in (401, 403) and keyless:
                stats.status = SourceStatus.SKIPPED
                stats.error = f"blocked (HTTP {exc.status})"
                blocked.setdefault(plugin.name, stats.error)
            else:
                stats.status = SourceStatus.ERROR
                stats.error = ctx.redact(f"{type(exc).__name__}: {exc}")[:300]
        except asyncio.CancelledError:
            stats.status = SourceStatus.SKIPPED
            stats.error = "cancelled"
            raise
        except Exception as exc:  # noqa: BLE001 - every error is captured per source
            stats.status = SourceStatus.ERROR
            stats.error = ctx.redact(f"{type(exc).__name__}: {exc}")[:300]
            log.debug("plugin %s failed", plugin.name, exc_info=True)
        finally:
            t_end = time.monotonic()
            stats.duration = t_end - t0
            stats.finished_at = utcnow()
            book.finish(stats, span=(t0, t_end))
    return stats


async def run_plugins(
    plugins: Iterable[Plugin],
    ctx: RunContext,
    target: Target,
    *,
    concurrency: int | None = None,
) -> list[SourceStats]:
    """Run *plugins* for *target* concurrently; never raises for plugin errors."""
    plugin_list = sorted(plugins, key=lambda p: (-p.weight, p.name))
    if not plugin_list:
        return []
    sem = asyncio.Semaphore(max(1, concurrency or ctx.options.concurrency))
    book = get_book(ctx)
    results: list[SourceStats] = []
    async with asyncio.TaskGroup() as tg:
        tasks = [
            tg.create_task(
                run_plugin(p, ctx, target, semaphore=sem, book=book), name=f"plugin:{p.name}"
            )
            for p in plugin_list
        ]
    for t in tasks:
        results.append(t.result())
    return results


async def run_plugins_multi(
    plugins: Iterable[Plugin],
    ctx: RunContext,
    targets: Iterable[Target],
    *,
    concurrency: int | None = None,
) -> list[SourceStats]:
    """Run every plugin against every target (used for multi-root and recursion)."""
    plugin_list = list(plugins)
    target_list = list(targets)
    sem = asyncio.Semaphore(max(1, concurrency or ctx.options.concurrency))
    book = get_book(ctx)
    results: list[SourceStats] = []
    async with asyncio.TaskGroup() as tg:
        tasks = [
            tg.create_task(
                run_plugin(p, ctx, t, semaphore=sem, book=book), name=f"plugin:{p.name}:{t.root}"
            )
            for t in target_list
            for p in plugin_list
        ]
    for task in tasks:
        results.append(task.result())
    return results
