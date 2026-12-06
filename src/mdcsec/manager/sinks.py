"""Event sinks feeding the Year-1 monitoring data module (Kafka -> TSDB -> SIEM)."""

from __future__ import annotations

import json
import threading
from pathlib import Path
from typing import Any, Protocol

import httpx

from ..common.log import get_logger

log = get_logger("manager.sinks")


class Sink(Protocol):
    def emit(self, events: list[dict[str, Any]]) -> None: ...
    def close(self) -> None: ...


class NullSink:
    def emit(self, events: list[dict[str, Any]]) -> None:
        return None

    def close(self) -> None:
        return None


class MemorySink:
    def __init__(self) -> None:
        self.events: list[dict[str, Any]] = []

    def emit(self, events: list[dict[str, Any]]) -> None:
        self.events.extend(events)

    def close(self) -> None:
        return None


class NdjsonSink:
    """Append-only JSON lines file (tailed by Fluent Bit/Vector into the SIEM)."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    def emit(self, events: list[dict[str, Any]]) -> None:
        if not events:
            return
        lines = "".join(json.dumps(e, ensure_ascii=False, separators=(",", ":")) + "\n" for e in events)
        with self._lock, open(self.path, "a", encoding="utf-8") as fh:
            fh.write(lines)

    def close(self) -> None:
        return None


class KafkaSink:
    """Publishes events keyed by agent id (requires the ``kafka`` extra)."""

    def __init__(self, bootstrap: str, topic: str = "mdcsec.events", **kwargs: Any) -> None:
        from kafka import KafkaProducer  # type: ignore[import-not-found]

        self.topic = topic
        self.producer = KafkaProducer(
            bootstrap_servers=bootstrap,
            value_serializer=lambda v: json.dumps(v).encode(),
            key_serializer=lambda k: k.encode(),
            acks="all",
            **kwargs,
        )

    def emit(self, events: list[dict[str, Any]]) -> None:
        for e in events:
            self.producer.send(self.topic, key=e.get("agent_id", ""), value=e)
        self.producer.flush()

    def close(self) -> None:
        self.producer.close()


class WebhookSink:
    """POSTs high-severity events to a SOAR/alerting webhook."""

    def __init__(self, url: str, min_severity: str = "high", client: httpx.Client | None = None) -> None:
        self.url = url
        order = ["info", "low", "medium", "high", "critical"]
        self.allowed = set(order[order.index(min_severity):])
        self.client = client or httpx.Client(timeout=10.0)

    def emit(self, events: list[dict[str, Any]]) -> None:
        alerts = [e for e in events if e.get("severity") in self.allowed]
        if not alerts:
            return
        try:
            self.client.post(self.url, json={"alerts": alerts}).raise_for_status()
        except httpx.HTTPError as exc:
            log.warning("webhook delivery failed: %s", exc)

    def close(self) -> None:
        self.client.close()


class FanoutSink:
    def __init__(self, *sinks: Sink) -> None:
        self.sinks = sinks

    def emit(self, events: list[dict[str, Any]]) -> None:
        for s in self.sinks:
            try:
                s.emit(events)
            except Exception as exc:  # one broken sink must not drop ingest
                log.warning("sink %s failed: %s", type(s).__name__, exc)

    def close(self) -> None:
        for s in self.sinks:
            s.close()


def sink_from_config(cfg: dict[str, Any]) -> Sink:
    kind = (cfg or {}).get("type", "null")
    if kind == "ndjson":
        return NdjsonSink(cfg["path"])
    if kind == "kafka":
        return KafkaSink(cfg["bootstrap"], cfg.get("topic", "mdcsec.events"))
    if kind == "webhook":
        return WebhookSink(cfg["url"], cfg.get("min_severity", "high"))
    return NullSink()
