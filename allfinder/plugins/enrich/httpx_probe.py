"""HTTP probe: status, title, tech, server, redirect, IP.  httpx binary or native."""

from __future__ import annotations

import asyncio
import json
import re
from collections.abc import AsyncIterator, Sequence

import httpx

from allfinder.core.context import RunContext
from allfinder.core.http import HttpError
from allfinder.core.models import Finding, HttpInfo, SourceKind, Target
from allfinder.plugins.base import BinaryPlugin, HttpPlugin, SkipPlugin
from allfinder.utils.subprocess import BinaryError, ProcResult

_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)


def _probe_targets(ctx: RunContext, target: Target) -> list[str]:
    hosts = []
    for s in ctx.store.subdomains([target.apex]):
        if (s.resolved or ctx.options.keep_wildcards) and (
            s.hostname == target.root or s.hostname.endswith("." + target.root)
        ):
            hosts.append(s.hostname)
    return hosts


class HttpxProbe(BinaryPlugin):
    name = "httpx"
    kind = SourceKind.ENRICH
    description = "httpx probe: status/title/tech/cname/ip (binary)"
    binary = "httpx"
    default_timeout = 1800
    weight = 9
    needs_resolved = True
    tags = ("enrich", "binaries", "http")

    def args(self, ctx: RunContext, target: Target) -> Sequence[str]:
        return [
            "-json",
            "-silent",
            "-no-color",
            "-title",
            "-status-code",
            "-tech-detect",
            "-web-server",
            "-content-length",
            "-location",
            "-cname",
            "-ip",
            "-follow-redirects",
            "-timeout",
            "10",
            "-retries",
            "1",
            "-rate-limit",
            str(max(10, ctx.options.qps // 2)),
        ]

    async def run(self, ctx: RunContext, target: Target) -> AsyncIterator[Finding]:
        hosts = _probe_targets(ctx, target)
        if not hosts:
            raise SkipPlugin("no resolved hosts to probe")
        res = ProcResult()
        probed: set[str] = set()
        cmd = [self.path(ctx), *self.args(ctx, target)]
        async for line in self.lines(
            ctx, self.args(ctx, target), stdin_data="\n".join(hosts) + "\n", result=res, check=False
        ):
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                obj = json.loads(line)
            except ValueError:
                continue
            if not isinstance(obj, dict):
                continue
            host = self._host(obj)
            if host is None:
                continue
            if obj.get("failed"):
                err_msg = str(obj.get("error") or "httpx probe failed")
                is_to = "timeout" in err_msg.lower() or "timed out" in err_msg.lower()
                is_ref = "connection refused" in err_msg.lower() or "reset" in err_msg.lower()
                status_label = "timeout" if is_to else ("inactive" if is_ref else "error")
                ctx.store.update_probe_status(host, status_label, err_msg)
                probed.add(host)
                continue
            raw_status = obj.get("status_code")
            if raw_status is None:
                raw_status = obj.get("status-code")
            status_code = (
                int(raw_status)
                if isinstance(raw_status, int) and 100 <= raw_status <= 599
                else None
            )
            if status_code is None:
                ctx.store.update_probe_status(host, "error", "missing or invalid HTTP status")
                probed.add(host)
                continue
            raw_cl = obj.get("content_length")
            if raw_cl is None:
                raw_cl = obj.get("content-length")
            content_length = int(raw_cl) if isinstance(raw_cl, int) and raw_cl >= 0 else None
            raw_a = obj.get("a")
            ip = obj.get("host_ip") or (
                raw_a[0] if isinstance(raw_a, list) and raw_a else obj.get("host")
            )
            info = HttpInfo(
                url=str(obj.get("url") or f"https://{host}"),
                status=status_code,
                title=obj.get("title"),
                tech=obj.get("tech") or obj.get("technologies") or [],
                content_length=content_length,
                final_url=obj.get("final_url") or obj.get("location"),
                server=obj.get("webserver") or obj.get("web-server"),
                ip=str(ip) if ip else None,
                cdn=obj.get("cdn_name") or obj.get("cdn"),
            )
            ctx.store.update_http(host, info)
            probed.add(host)
            cname = obj.get("cname")
            if isinstance(cname, list):
                cname = cname[0] if cname else None
            yield Finding(
                host,
                self.name,
                ips=[str(x) for x in raw_a if isinstance(x, str)] if isinstance(raw_a, list) else [],
                cname=cname if isinstance(cname, str) else None,
            )
        if res.returncode not in (0, None) and not probed:
            raise BinaryError(cmd, res.returncode, res.stderr_text)
        for host in hosts:
            if host not in probed:
                ctx.store.update_probe_status(host, "inactive", "no HTTP response")

    def _host(self, obj: dict[str, object]) -> str | None:
        raw = obj.get("input") or obj.get("host") or obj.get("url")
        f = self.finding(str(raw)) if raw else None
        return f.hostname if f else None


def _classify_probe_error(exc: HttpError) -> tuple[str, str]:
    msg = str(exc)
    low = msg.lower()
    if isinstance(exc.__cause__, httpx.TimeoutException) or "timeout" in low or "timed out" in low:
        return "timeout", msg
    if any(m in low for m in ("connection refused", "connecterror", "connection reset", "winerror 10061")):
        return "inactive", msg
    return "error", msg


class NativeHttpProbe(HttpPlugin):
    name = "httpx-native"
    kind = SourceKind.ENRICH
    description = "native HTTP probe fallback (status/title/server)"
    default_timeout = 1200
    rate_limit = None
    retries = 1
    weight = 1
    needs_resolved = True
    tags = ("enrich", "http")

    def check(self, ctx: RunContext) -> str | None:
        # only runs when the httpx binary is absent (avoids double-probing)
        if ctx.binary("httpx") is not None:
            return "httpx binary present (native probe not needed)"
        return super().check(ctx)

    async def run(self, ctx: RunContext, target: Target) -> AsyncIterator[Finding]:
        hosts = _probe_targets(ctx, target)
        if not hosts:
            raise SkipPlugin("no resolved hosts to probe")
        sem = asyncio.Semaphore(min(50, max(5, ctx.options.concurrency)))

        async def probe(host: str) -> Finding | None:
            async with sem:
                last_status = "inactive"
                last_err: str | None = None
                for scheme in ("https", "http"):
                    try:
                        resp = await self.get(
                            ctx,
                            f"{scheme}://{host}/",
                            ok=list(range(100, 600)),
                            retries=0 if scheme == "https" else self.retries,
                            timeout=httpx.Timeout(10.0, connect=5.0),
                        )
                    except HttpError as exc:
                        st, msg = _classify_probe_error(exc)
                        # prefer more informative status across https/http attempts
                        if last_status != "timeout" or st == "timeout":
                            last_status = st
                        last_err = msg
                        continue
                    except asyncio.CancelledError:
                        raise
                    except Exception as exc:
                        ctx.store.update_probe_status(
                            host, "processing_error", f"{type(exc).__name__}: {exc}"
                        )
                        return None
                    if not (100 <= resp.status_code <= 599):
                        last_status = "error"
                        last_err = f"invalid HTTP status: {resp.status_code}"
                        continue
                    m = _TITLE_RE.search(resp.text[:65536])
                    cl_header = resp.headers.get("content-length", "")
                    content_length = (
                        int(cl_header) if cl_header.isdigit() else len(resp.content)
                    )
                    info = HttpInfo(
                        url=str(resp.url),
                        status=resp.status_code,
                        title=(m.group(1).strip()[:200] if m else None),
                        server=resp.headers.get("server"),
                        content_length=content_length,
                        final_url=str(resp.url),
                    )
                    ctx.store.update_http(host, info)
                    return Finding(host, self.name)
                ctx.store.update_probe_status(host, last_status, last_err)
            return None

        tasks = [asyncio.create_task(probe(h)) for h in hosts]
        try:
            for coro in asyncio.as_completed(tasks):
                finding = await coro
                if finding is not None:
                    yield finding
        finally:
            for t in tasks:
                if not t.done():
                    t.cancel()
