"""Router integration contracts and provider implementations."""

from scanwifi.router.base import (
    RouterActionError,
    RouterClient,
    RouterCredentials,
    RouterInfo,
    RouterWifiNetwork,
)
from scanwifi.router.hitron import HitronProvider
from scanwifi.router.manager import RouterManager
from scanwifi.router.tr064 import Tr064Provider

__all__ = [
    "HitronProvider",
    "RouterActionError",
    "RouterClient",
    "RouterCredentials",
    "RouterInfo",
    "RouterManager",
    "RouterWifiNetwork",
    "Tr064Provider",
]
