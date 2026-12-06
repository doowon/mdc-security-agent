"""Central Security Manager: event/heartbeat/attestation/policy API and storage."""

from .health import HealthPolicy, classify
from .store import ManagerStore

__all__ = ["HealthPolicy", "ManagerStore", "classify", "create_app"]


def create_app(*args, **kwargs):  # lazy import keeps FastAPI optional for agents
    from .app import create_app as _create

    return _create(*args, **kwargs)
