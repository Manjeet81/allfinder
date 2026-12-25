"""HackerTarget hostsearch (free, ~50 queries/day per IP)."""

from __future__ import annotations

from collections.abc import AsyncIterator

from allfinder.core.context import RunContext
from allfinder.core.models import Finding, SourceKind, Target
from allfinder.plugins.base import HttpError, HttpPlugin, RateLimited

API = "https://api.hackertarget.com/hostsearch/"


class HackerTarget(HttpPlugin):
    name = "hackertarget"
    kind = SourceKind.PASSIVE
    description = "HackerTarget hostsearch API"
    key_provider = "hackertarget"
    rate_limit = 1.0
    recursive = True
    weight = 7
    tags = ("free", "dns", "quick")

    async def run(self, ctx: RunContext, target: Target) -> AsyncIterator[Finding]:
        params = {"q": target.root}
        key = self.key(ctx)
        if key:
            params["apikey"] = key
        text = await self.get_text(ctx, API, params=params, key=key)
        stripped = text.strip()
        low = stripped.lower()
        if "api count exceeded" in low or "rate limit" in low:
            if key and self.key_provider:
                ctx.keys.mark_bad(self.key_provider, key)
            raise RateLimited(stripped[:160], status=429, url=API)
        if "no records found" in low:
            return
        if low.startswith("error"):
            raise HttpError(stripped[:160], status=400, url=API)
        for line in text.splitlines():
            parts = line.split(",")
            host = parts[0].strip()
            ips = [p.strip() for p in parts[1:] if p.strip()]
            f = self.finding(host, ips=ips)
            if f:
                yield f
