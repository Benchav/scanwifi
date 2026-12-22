"""Router integration contracts and provider implementations."""

from scanwifi.router.base import (
    RouterActionError,
    RouterClient,
    RouterCredentials,
    RouterInfo,
    RouterProvider,
    RouterSessionState,
    RouterWifiNetwork,
)
from scanwifi.router.generic import GenericRouterProvider
from scanwifi.router.hitron import HitronProvider
from scanwifi.router.huawei import HuaweiProvider
from scanwifi.router.manager import RouterManager
from scanwifi.router.tr064 import Tr064Provider

__all__ = [
    "GenericRouterProvider",
    "HitronProvider",
    "HuaweiProvider",
    "RouterActionError",
    "RouterClient",
    "RouterCredentials",
    "RouterInfo",
    "RouterManager",
    "RouterProvider",
    "RouterSessionState",
    "RouterWifiNetwork",
    "Tr064Provider",
]
