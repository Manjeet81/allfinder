"""Logging setup: ``run.log`` in the output directory + optional stderr echo."""

from __future__ import annotations

import logging
import os
import stat
import sys
from collections.abc import Callable
from pathlib import Path

_FMT_FILE = "%(asctime)s %(levelname)-7s %(name)s: %(message)s"
_FMT_CONSOLE = "%(levelname)s %(name)s: %(message)s"


class _RedactingFormatter(logging.Formatter):
    """Formatter that scrubs secrets from both messages and formatted tracebacks."""

    def __init__(self, fmt: str, redact: Callable[[str], str] | None = None) -> None:
        super().__init__(fmt)
        self._redact = redact

    def format(self, record: logging.LogRecord) -> str:
        text = super().format(record)
        return self._redact(text) if self._redact else text


class RedactFilter(logging.Filter):
    """Scrub API keys from every record before it reaches a handler."""

    def __init__(self, redact: Callable[[str], str]) -> None:
        super().__init__()
        self._redact = redact

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            msg = record.getMessage()
        except Exception:
            return True
        clean = self._redact(msg)
        if clean != msg:
            record.msg = clean
            record.args = ()
        return True


def setup_logging(
    verbosity: int = 0,
    log_file: Path | None = None,
    *,
    redact: Callable[[str], str] | None = None,
    console: bool | None = None,
) -> logging.Logger:
    """Configure the ``allfinder`` logger tree.

    * file: always DEBUG (if *log_file* given)
    * stderr: WARNING by default, INFO with ``-v``, DEBUG with ``-vv``;
      disabled when *console* is False (the rich UI shows the same information).
    """
    root = logging.getLogger("allfinder")
    root.setLevel(logging.DEBUG)
    for h in list(root.handlers):
        root.removeHandler(h)
        h.close()
    root.propagate = False
    flt = RedactFilter(redact) if redact else None

    if log_file is not None:
        log_file.parent.mkdir(parents=True, exist_ok=True)
        if os.name != "nt" and not log_file.exists():
            try:
                fd = os.open(log_file, os.O_CREAT | os.O_WRONLY, stat.S_IRUSR | stat.S_IWUSR)
                os.close(fd)
            except OSError:
                pass
        fh = logging.FileHandler(log_file, encoding="utf-8")
        fh.setLevel(logging.DEBUG)
        fh.setFormatter(_RedactingFormatter(_FMT_FILE, redact=redact))
        if flt:
            fh.addFilter(flt)
        root.addHandler(fh)
        if os.name != "nt":
            try:
                os.chmod(log_file, stat.S_IRUSR | stat.S_IWUSR)
            except OSError:
                pass

    if console is None:
        console = verbosity > 0
    if console:
        sh = logging.StreamHandler(sys.stderr)
        sh.setLevel(
            logging.DEBUG if verbosity >= 2 else logging.INFO if verbosity == 1 else logging.WARNING
        )
        sh.setFormatter(_RedactingFormatter(_FMT_CONSOLE, redact=redact))
        if flt:
            sh.addFilter(flt)
        root.addHandler(sh)

    # quieten chatty libraries unless -vv
    for noisy in ("httpx", "httpcore", "hpack", "h2"):
        logging.getLogger(noisy).setLevel(logging.DEBUG if verbosity >= 3 else logging.WARNING)
    return root
