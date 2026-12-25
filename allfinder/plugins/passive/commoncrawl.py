"""Common Crawl URL index (free).  Queries the newest few indices."""

from __future__ import annotations

import json
from collections.abc import AsyncIterator

from allfinder.core.context import RunContext
from allfinder.core.models import Finding, SourceKind, Target
from allfinder.plugins.base import HttpPlugin

COLLINFO = "https://index.commoncrawl.org/collinfo.json"
INDICES = 3
MAX_LINES = 500_000


class CommonCrawl(HttpPlugin):
    name = "commoncrawl"
    kind = SourceKind.PASSIVE
    description = "Common Crawl index (archived URLs)"
    default_timeout = 300
    rate_limit = 1.0
    weight = 4
    tags = ("free", "archives")

    async def run(self, ctx: RunContext, target: Target) -> AsyncIterator[Finding]:
        info = await self.get_json(ctx, COLLINFO)
        if not isinstance(info, list):
            return
        apis = [str(a) for a in (i.get("cdx-api") for i in info if isinstance(i, dict)) if a]
        if not apis:
            return
        req_timeout = min(90.0, ctx.timeout_for(self.name, self.default_timeout))
        selected = apis[:INDICES]
        seen: set[str] = set()
        for api in selected:
            params = {"url": f"*.{target.root}", "output": "json", "fl": "url"}
            try:
                async for line in self.stream_lines(
                    ctx, api, params=params, max_lines=MAX_LINES, ok=[404], timeout=req_timeout
                ):
                    url = line
                    if line.startswith("{"):
                        try:
                            obj = json.loads(line)
                        except ValueError:
                            continue
                        if not isinstance(obj, dict):
                            continue
                        url = str(obj.get("url") or "")
                    for f in self.findings_from_values([url], target):
                        if f.hostname not in seen:
                            seen.add(f.hostname)
                            yield f
            except Exception as exc:  # one broken index must not kill the others
                self.log.debug("commoncrawl index %s failed: %s", api, exc)
                if not seen and api == selected[-1]:
                    raise
