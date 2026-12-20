"""Updater client.

Verifies chain, revocation, publisher + approver signatures, SHA-256, version and
freshness before it installs.
"""

from releaseguard.client.sources import DirectorySource, HttpSource, Offer, SourceError
from releaseguard.client.updater import Check, InstallState, Status, Updater, UpdateResult

__all__ = [
    "Check",
    "DirectorySource",
    "HttpSource",
    "InstallState",
    "Offer",
    "SourceError",
    "Status",
    "UpdateResult",
    "Updater",
]
