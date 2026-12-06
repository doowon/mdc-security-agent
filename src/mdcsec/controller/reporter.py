"""Forwarding loop: outbox -> upstream, with acknowledgement-based deletion and backoff."""

from __future__ import annotations

import random
import threading
import time
from dataclasses import dataclass, field

from ..common.log import get_logger
from .buffer import Outbox
from .client import ManagerClient, UpstreamError

log = get_logger("controller.reporter")


@dataclass
class FlushStats:
    sent: int = 0
    acked: int = 0
    duplicates: int = 0
    rejected: int = 0
    gaps: list[tuple[str, int, int]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


class Reporter:
    def __init__(self, outbox: Outbox, client: ManagerClient, batch_size: int = 200,
                 base_backoff: float = 1.0, max_backoff: float = 300.0) -> None:
        self.outbox = outbox
        self.client = client
        self.batch_size = batch_size
        self.base_backoff = base_backoff
        self.max_backoff = max_backoff
        self.failures = 0
        self.last_success: float | None = None

    def flush_once(self, max_batches_per_agent: int = 50) -> FlushStats:
        stats = FlushStats()
        for agent_id in self.outbox.agents():
            for _ in range(max_batches_per_agent):
                batch = self.outbox.batch(agent_id, self.batch_size)
                if not batch:
                    break
                try:
                    result = self.client.post_batch(agent_id, batch)
                except UpstreamError as exc:
                    self.outbox.mark_attempt(agent_id, [e["seq"] for e in batch])
                    stats.errors.append(f"{agent_id}: {exc}")
                    if exc.retryable:
                        raise
                    # A non-retryable rejection of the whole batch (e.g. schema) must not block the queue
                    # forever; park it by acking past it and surfacing the problem.
                    log.error("upstream rejected batch for %s permanently: %s", agent_id, exc)
                    self.outbox.ack(agent_id, batch[-1]["seq"])
                    break
                stats.sent += len(batch)
                stats.duplicates += int(result.get("duplicates", 0))
                stats.rejected += int(result.get("rejected", 0))
                stats.gaps += [(agent_id, a, b) for a, b in result.get("gaps", [])]
                ack = int(result.get("ack_seq", 0))
                stats.acked += self.outbox.ack(agent_id, ack)
                if ack < batch[-1]["seq"]:
                    break  # upstream did not take everything; retry later
        self.failures = 0
        self.last_success = time.time()
        return stats

    def next_delay(self) -> float:
        if self.failures == 0:
            return 0.0
        delay = min(self.max_backoff, self.base_backoff * (2 ** (self.failures - 1)))
        return delay * (0.5 + random.random() / 2)

    def run(self, stop: threading.Event, interval: float = 2.0) -> None:
        while not stop.is_set():
            try:
                stats = self.flush_once()
                if stats.sent:
                    log.info("forwarded %d events (acked %d, dup %d, rejected %d)",
                             stats.sent, stats.acked, stats.duplicates, stats.rejected)
                wait = interval
            except UpstreamError as exc:
                self.failures += 1
                wait = self.next_delay()
                log.warning("upstream unavailable (%s); retry in %.1fs, %d events buffered",
                            exc, wait, self.outbox.depth())
            stop.wait(wait)
