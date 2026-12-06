"""gRPC ``StreamEvents`` endpoint of the Security Manager (requires the ``grpc`` extra)."""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from concurrent import futures
from typing import Any

import grpc

from ..proto import agent_pb2, agent_pb2_grpc
from ..proto.convert import event_to_pb, pb_to_event
from .models import EventModel
from .sinks import NullSink, Sink
from .store import ManagerStore


class SecurityManagerServicer(agent_pb2_grpc.SecurityManagerServicer):
    def __init__(self, store: ManagerStore, sink: Sink | None = None) -> None:
        self.store = store
        self.sink = sink or NullSink()

    def StreamEvents(self, request_iterator: Iterable[agent_pb2.EventBatch], context) -> Iterator[agent_pb2.BatchAck]:  # noqa: N802
        for batch in request_iterator:
            try:
                events = [EventModel.model_validate(pb_to_event(e)) for e in batch.events]
            except Exception as exc:  # malformed batch: report, keep the stream open
                yield agent_pb2.BatchAck(rejected=len(batch.events), problems=[f"invalid batch: {exc}"])
                continue
            if any(e.agent_id != batch.agent_id for e in events):
                yield agent_pb2.BatchAck(rejected=len(events), problems=["mixed agent ids in batch"])
                continue
            res = self.store.ingest(batch.agent_id, events)
            accepted = set(res.accepted_seqs)
            if accepted:
                self.sink.emit([e.model_dump(mode="json") for e in events if e.seq in accepted])
            yield agent_pb2.BatchAck(accepted=res.accepted, duplicates=res.duplicates, rejected=res.rejected,
                                     ack_seq=res.ack_seq, chain_ok=res.chain_ok, problems=res.problems)


def serve(store: ManagerStore, address: str = "[::]:9444", sink: Sink | None = None,
          credentials: grpc.ServerCredentials | None = None, workers: int = 16) -> tuple[grpc.Server, int]:
    """Start the gRPC server; returns (server, bound port). Use port 0 to pick a free port."""
    server = grpc.server(futures.ThreadPoolExecutor(max_workers=workers))
    agent_pb2_grpc.add_SecurityManagerServicer_to_server(SecurityManagerServicer(store, sink), server)
    if credentials is not None:
        port = server.add_secure_port(address, credentials)
    else:
        port = server.add_insecure_port(address)
    server.start()
    return server, port


def mtls_credentials(cert: str, key: str, ca: str) -> grpc.ServerCredentials:
    with open(key, "rb") as k, open(cert, "rb") as c, open(ca, "rb") as a:
        return grpc.ssl_server_credentials([(k.read(), c.read())], root_certificates=a.read(),
                                           require_client_auth=True)


def stream_batches(channel: grpc.Channel, batches: Iterable[tuple[str, list[dict[str, Any]]]]) -> list[dict[str, Any]]:
    """Client helper: send (agent_id, events) batches, return the acknowledgements."""
    stub = agent_pb2_grpc.SecurityManagerStub(channel)
    reqs = (agent_pb2.EventBatch(agent_id=a, events=[event_to_pb(e) for e in evs]) for a, evs in batches)
    return [{"accepted": ack.accepted, "duplicates": ack.duplicates, "rejected": ack.rejected,
             "ack_seq": ack.ack_seq, "chain_ok": ack.chain_ok, "problems": list(ack.problems)}
            for ack in stub.StreamEvents(reqs)]
