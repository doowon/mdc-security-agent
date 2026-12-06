"""Collector interface and a rotation-aware JSON-lines tailer."""

from __future__ import annotations

import json
import os
import threading
from abc import ABC, abstractmethod
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

from ...common.log import get_logger
from ..rawevent import RawEvent

log = get_logger("agent.collectors")
Sink = Callable[[RawEvent], None]


class Collector(ABC):
    name = "collector"

    def __init__(self) -> None:
        self.status = "stopped"

    @abstractmethod
    def poll(self) -> list[RawEvent]:
        """Return new observations since the last call (non-blocking)."""

    def run(self, sink: Sink, stop: threading.Event, interval_s: float = 1.0) -> None:
        self.status = "running"
        while not stop.is_set():
            try:
                for ev in self.poll():
                    sink(ev)
                self.status = "running"
            except Exception as exc:  # collector errors are reported, never fatal
                self.status = f"error: {exc}"
                log.warning("collector %s failed: %s", self.name, exc)
            stop.wait(interval_s)
        self.status = "stopped"


class JsonLinesTail:
    """Follow a JSON-lines file across rotation/truncation; yields parsed objects."""

    def __init__(self, path: str | Path, from_start: bool = False) -> None:
        self.path = Path(path)
        self._inode: int | None = None
        self._pos = 0
        self._from_start = from_start
        self._partial = ""

    def read(self, max_lines: int = 10000) -> Iterator[dict[str, Any]]:
        try:
            st = os.stat(self.path)
        except FileNotFoundError:
            return
        if self._inode != st.st_ino:
            first_open = self._inode is None
            # First open: start at the end unless asked to replay; after rotation: read the new file fully.
            self._pos = st.st_size if (first_open and not self._from_start) else 0
            self._inode = st.st_ino
            self._partial = ""
        if st.st_size < self._pos:  # truncated
            self._pos = 0
        with open(self.path, encoding="utf-8", errors="replace") as fh:
            fh.seek(self._pos)
            data = fh.read()
            self._pos = fh.tell()
        lines = (self._partial + data).split("\n")
        self._partial = lines.pop()  # incomplete last line
        for n, line in enumerate(lines):
            if n >= max_lines:
                break
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(obj, dict):
                yield obj
