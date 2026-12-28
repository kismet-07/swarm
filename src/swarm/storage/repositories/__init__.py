"""Storage repository operations owned by the SWARM Core."""

from swarm.storage.repositories.discovery import (
    DiscoveryPersistenceResult,
    persist_discovery_inventory,
)

__all__ = ["DiscoveryPersistenceResult", "persist_discovery_inventory"]
