"""Router integration contracts and provider implementations."""

from scanwifi.router.base import RouterClient, RouterCredentials, RouterInfo
from scanwifi.router.hitron import HitronProvider
from scanwifi.router.manager import RouterManager
from scanwifi.router.tr064 import Tr064Provider

__all__ = [
    "HitronProvider",
    "RouterClient",
    "RouterCredentials",
    "RouterInfo",
    "RouterManager",
    "Tr064Provider",
]
