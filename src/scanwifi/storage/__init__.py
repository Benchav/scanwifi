"""Persistence backends for device inventory and scan history."""

from scanwifi.storage.sqlite_repo import SqliteTrustRepository

__all__ = ["SqliteTrustRepository"]
