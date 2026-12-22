"""Tests for generic router discovery, login sessions, and hardened adapters."""

from __future__ import annotations

import asyncio
import base64
from urllib.parse import parse_qs

import httpx
import pytest
from fastapi.testclient import TestClient

from scanwifi.domain.models import NetworkContext
from scanwifi.router import (
    GenericRouterProvider,
    HitronProvider,
    HuaweiProvider,
    RouterActionError,
    RouterClient,
    RouterCredentials,
    RouterInfo,
    RouterManager,
    RouterSessionState,
    Tr064Provider,
)
from scanwifi.router.generic import parse_login_page
from scanwifi.web.app import NetworkContextCache, create_app

LOGIN_PAGE = """<!doctype html>
<html>
  <head>
    <title>TP-Link Archer C6 - Login</title>
    <meta name="generator" content="TP-Link">
  </head>
  <body>
    <form action="/login" method="post">
      <input type="hidden" name="csrf" value="tok123">
      <input type="text" name="user">
      <input type="password" name="pass">
      <button type="submit">Login</button>
    </form>
  </body>
</html>
"""
ADMIN_PAGE = """<!doctype html>
<html><head><title>TP-Link Archer C6</title></head><body>Admin dashboard</body></html>
"""
TR064_DESC = """<?xml version="1.0"?>
<root xmlns="urn:dslforum-org:device-1-0">
  <device>
    <deviceType>urn:dslforum-org:device:InternetGatewayDevice:1</deviceType>
    <manufacturer>AVM</manufacturer>
    <modelName>FRITZ!Box 7590</modelName>
    <firmwareVersion>7.90</firmwareVersion>
    <serviceList>
      <service>
        <serviceType>urn:dslforum-org:service:Hosts:1</serviceType>
        <controlURL>/upnp/control/hosts</controlURL>
      </service>
    </serviceList>
  </device>
</root>
"""
TR064_COUNT = """<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/">
  <s:Body><u:GetHostNumberOfEntriesResponse xmlns:u="urn:dslforum-org:service:Hosts:1">
    <NewHostNumberOfEntries>1</NewHostNumberOfEntries>
  </u:GetHostNumberOfEntriesResponse></s:Body>
</s:Envelope>"""
TR064_HOST = """<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/">
  <s:Body><u:GetGenericHostEntryResponse xmlns:u="urn:dslforum-org:service:Hosts:1">
    <NewIPAddress>192.168.1.20</NewIPAddress>
    <NewMACAddress>AA:BB:CC:DD:EE:20</NewMACAddress>
    <NewHostName>Sala TV</NewHostName>
    <NewActive>1</NewActive>
  </u:GetGenericHostEntryResponse></s:Body>
</s:Envelope>"""


def test_parse_login_page_detects_form_fields_and_hidden_tokens() -> None:
    page = parse_login_page(LOGIN_PAGE)
    assert page.title == "TP-Link Archer C6 - Login"
    assert page.generator == "TP-Link"
    assert page.login_form is not None
    form = page.login_form
    assert form.action == "/login"
    assert form.method == "post"
    assert form.username_field == "user"
    assert form.password_field == "pass"
    assert form.hidden_fields == {"csrf": "tok123"}


class _FakeGenericRouter:
    def __init__(self) -> None:
        self.logged_in = False
        self.login_attempts = 0
        self.form_action = "/login"
        self.form_method = "post"
        self.username_field: str | None = "user"

    def login_html(self) -> str:
        username_input = (
            f'<input type="text" name="{self.username_field}">'
            if self.username_field is not None
            else ""
        )
        return (
            "<!doctype html><html><head><title>TP-Link Archer C6 - Login</title></head>"
            f'<body><form action="{self.form_action}" method="{self.form_method}">'
            '<input type="hidden" name="csrf" value="tok123">'
            f"{username_input}"
            '<input type="password" name="pass">'
            "</form></body></html>"
        )

    def handler(self, request: httpx.Request) -> httpx.Response:
        if request.url.scheme != "http":
            return httpx.Response(404)
        path = request.url.path
        html_headers = {"content-type": "text/html"}
        if path == "/" and request.method == "GET":
            if self.logged_in:
                return httpx.Response(200, text=ADMIN_PAGE, headers=html_headers)
            return httpx.Response(200, text=self.login_html(), headers=html_headers)
        if path == "/login" and request.method == "POST":
            self.login_attempts += 1
            form = parse_qs(request.content.decode("utf-8"))
            valid_user = (
                form.get(self.username_field) == ["admin"]
                if self.username_field is not None
                else True
            )
            valid = (
                form.get("csrf") == ["tok123"]
                and valid_user
                and form.get("pass") == ["secret"]
            )
            if valid:
                self.logged_in = True
                return httpx.Response(
                    302,
                    headers={"Location": "/admin", "Set-Cookie": "sid=ok; Path=/"},
                )
            return httpx.Response(200, text=self.login_html(), headers=html_headers)
        if path == "/admin":
            if self.logged_in:
                return httpx.Response(200, text=ADMIN_PAGE, headers=html_headers)
            return httpx.Response(200, text=self.login_html(), headers=html_headers)
        return httpx.Response(404)


def _generic_provider(fake: _FakeGenericRouter) -> GenericRouterProvider:
    provider = GenericRouterProvider("192.168.1.1")
    provider._client = httpx.AsyncClient(  # noqa: SLF001 - deterministic test transport
        transport=httpx.MockTransport(fake.handler),
    )
    return provider


def test_generic_provider_detects_form_and_manages_session() -> None:
    async def scenario() -> None:
        fake = _FakeGenericRouter()
        provider = _generic_provider(fake)
        info = await provider.detect()
        assert info is not None
        assert info.provider == "generic"
        assert info.manufacturer == "TP-Link"
        assert info.admin_title == "TP-Link Archer C6 - Login"
        assert info.session.active is False
        assert info.error is None

        assert await provider.authenticate(
            RouterCredentials(username="admin", password="secret")
        )
        assert provider.info is not None
        assert provider.info.session.active is True
        assert provider.info.session.method == "form"
        assert provider.info.error is None
        assert fake.login_attempts == 1

        clients = await provider.get_clients()
        assert clients == []
        assert provider.info.supports_client_list is False
        assert provider.info.error is not None
        assert "no expone una lista de clientes" in provider.info.error

        fake.logged_in = False
        clients = await provider.get_clients()
        assert clients == []
        assert fake.login_attempts == 2
        assert provider.info.session.active is True

        await provider.logout()
        assert provider.info.session.active is False
        assert provider._client is None  # noqa: SLF001

    asyncio.run(scenario())


def test_generic_provider_rejects_wrong_credentials() -> None:
    async def scenario() -> None:
        fake = _FakeGenericRouter()
        provider = _generic_provider(fake)
        assert await provider.detect() is not None
        assert (
            await provider.authenticate(RouterCredentials(username="admin", password="bad"))
            is False
        )
        assert provider.info is not None
        assert provider.info.session.active is False
        assert provider.auth_error is not None
        assert "no confirmó" in provider.auth_error
        await provider.close()

    asyncio.run(scenario())


def test_generic_provider_supports_password_only_login() -> None:
    async def scenario() -> None:
        fake = _FakeGenericRouter()
        fake.username_field = None
        provider = _generic_provider(fake)
        assert await provider.detect() is not None
        assert await provider.authenticate(RouterCredentials(password="secret")) is True
        assert provider.info is not None
        assert provider.info.session.active is True
        await provider.close()

    asyncio.run(scenario())


def test_generic_provider_never_posts_to_external_or_get_forms() -> None:
    async def scenario() -> None:
        external = _FakeGenericRouter()
        external.form_action = "http://evil.example/collect"
        provider = _generic_provider(external)
        assert await provider.detect() is not None
        assert (
            await provider.authenticate(
                RouterCredentials(username="admin", password="secret")
            )
            is False
        )
        assert external.login_attempts == 0
        assert provider.auth_error is not None
        assert "host externo" in provider.auth_error
        await provider.close()

        get_form = _FakeGenericRouter()
        get_form.form_method = "get"
        provider = _generic_provider(get_form)
        assert await provider.detect() is not None
        assert (
            await provider.authenticate(
                RouterCredentials(username="admin", password="secret")
            )
            is False
        )
        assert get_form.login_attempts == 0
        assert provider.auth_error is not None
        assert "POST" in provider.auth_error
        await provider.close()

    asyncio.run(scenario())


def test_generic_provider_ignores_public_targets() -> None:
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        return httpx.Response(200, text=LOGIN_PAGE, headers={"content-type": "text/html"})

    async def scenario() -> None:
        provider = GenericRouterProvider(
            "8.8.8.8",
            RouterCredentials(base_url="http://8.8.8.8"),
        )
        provider._client = httpx.AsyncClient(  # noqa: SLF001 - deterministic test transport
            transport=httpx.MockTransport(handler),
        )
        assert await provider.detect() is None
        assert (
            await provider.authenticate(
                RouterCredentials(username="admin", password="secret", base_url="http://8.8.8.8")
            )
            is False
        )
        assert calls == []
        assert provider.auth_error is not None
        await provider.close()

    asyncio.run(scenario())


def test_generic_provider_rejects_external_redirect_after_login() -> None:
    external_calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.scheme != "http" or request.url.host != "192.168.1.1":
            external_calls.append(str(request.url))
            return httpx.Response(200, text="external")
        path = request.url.path
        if path == "/":
            return httpx.Response(200, text=LOGIN_PAGE, headers={"content-type": "text/html"})
        if path == "/login" and request.method == "POST":
            return httpx.Response(302, headers={"Location": "http://evil.example/collect"})
        return httpx.Response(404)

    async def scenario() -> None:
        provider = GenericRouterProvider("192.168.1.1")
        provider._client = httpx.AsyncClient(  # noqa: SLF001 - deterministic test transport
            transport=httpx.MockTransport(handler),
        )
        assert await provider.detect() is not None
        assert (
            await provider.authenticate(
                RouterCredentials(username="admin", password="secret")
            )
            is False
        )
        assert external_calls == []
        assert provider.auth_error is not None
        assert "no se pudo enviar" in provider.auth_error.lower()
        await provider.close()

    asyncio.run(scenario())


def test_generic_provider_supports_http_basic_auth() -> None:
    expected = "Basic " + base64.b64encode(b"admin:secret").decode("ascii")

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.scheme != "http" or request.url.path != "/":
            return httpx.Response(404)
        if request.headers.get("authorization") != expected:
            return httpx.Response(401, headers={"WWW-Authenticate": 'Basic realm="router"'})
        return httpx.Response(
            200,
            text="<html><head><title>RouterOS</title></head><body>Admin</body></html>",
            headers={"content-type": "text/html"},
        )

    async def scenario() -> None:
        provider = GenericRouterProvider("192.168.1.1")
        provider._client = httpx.AsyncClient(  # noqa: SLF001 - deterministic test transport
            transport=httpx.MockTransport(handler),
        )
        info = await provider.detect()
        assert info is not None
        assert info.provider == "generic"
        assert (
            await provider.authenticate(
                RouterCredentials(username="admin", password="wrong")
            )
            is False
        )
        assert provider.auth_error is not None
        assert "401" in provider.auth_error
        assert (
            await provider.authenticate(
                RouterCredentials(username="admin", password="secret")
            )
            is True
        )
        assert provider.info is not None
        assert provider.info.session.method == "basic"
        assert provider.info.manufacturer == "MikroTik"
        await provider.close()

    asyncio.run(scenario())


class _ExpiringHitron:
    def __init__(self) -> None:
        self.authenticated = False
        self.valid = True
        self.login_attempts = 0

    def handler(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/":
            return httpx.Response(200, text="<html>HitronEXT CHITA3.1</html>")
        if path == "/1/Device/CM/Version":
            return httpx.Response(
                200,
                json={"Model": "CHITA3.1", "SoftwareVersion": "7.3.5.3.1b2"},
            )
        if path == "/1/Device/Users/Login" and request.method == "POST":
            self.login_attempts += 1
            if not self.valid:
                return httpx.Response(200, json={"result": "fail"})
            self.authenticated = True
            return httpx.Response(200, json={"result": "success"})
        if path == "/1/Device/Hosts":
            if not self.authenticated:
                return httpx.Response(
                    200,
                    text="<html><form><input type='password' name='pw'></form></html>",
                    headers={"content-type": "text/html"},
                )
            return httpx.Response(
                200,
                json={
                    "Hosts_List": [
                        {
                            "hostName": "PC%20Casa",
                            "ip": "192.168.1.20",
                            "macAddr": "AA:BB:CC:DD:EE:20",
                            "status": "1",
                        }
                    ]
                },
            )
        if path == "/1/Device/WiFi/Client":
            if not self.authenticated:
                return httpx.Response(401)
            return httpx.Response(200, json={"Client_List": []})
        if path.startswith("/1/Device/WiFi/AccessControl"):
            return httpx.Response(404)
        return httpx.Response(404)


def test_hitron_rejects_ambiguous_login_without_verified_session() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/":
            return httpx.Response(200, text="<html>HitronEXT CHITA3.1</html>")
        if path == "/1/Device/CM/Version":
            return httpx.Response(200, json={"Model": "CHITA3.1"})
        if path == "/1/Device/Users/Login":
            return httpx.Response(200, text="<html>processing</html>")
        if path == "/1/Device/Hosts":
            return httpx.Response(
                200,
                text="<html><form><input type='password' name='pw'></form></html>",
                headers={"content-type": "text/html"},
            )
        return httpx.Response(404)

    async def scenario() -> None:
        provider = HitronProvider("192.168.1.1")
        provider._client = httpx.AsyncClient(  # noqa: SLF001 - deterministic test transport
            base_url="http://192.168.1.1",
            transport=httpx.MockTransport(handler),
        )
        assert await provider.detect() is not None
        assert (
            await provider.authenticate(
                RouterCredentials(username="admin", password="secret")
            )
            is False
        )
        assert provider.info is not None
        assert provider.info.session.active is False
        assert provider.auth_error is not None
        assert "no confirmó" in provider.auth_error
        await provider.close()

    asyncio.run(scenario())


def test_hitron_reauthenticates_once_after_session_expiry() -> None:
    async def scenario() -> None:
        fake = _ExpiringHitron()
        provider = HitronProvider("192.168.1.1")
        provider._client = httpx.AsyncClient(  # noqa: SLF001 - deterministic test transport
            base_url="http://192.168.1.1",
            transport=httpx.MockTransport(fake.handler),
        )
        assert await provider.detect() is not None
        assert await provider.authenticate(
            RouterCredentials(username="admin", password="secret")
        )
        assert fake.login_attempts == 1
        clients = await provider.get_clients()
        assert len(clients) == 1
        assert clients[0].hostname == "PC Casa"
        assert provider.info is not None
        assert provider.info.session.active is True

        fake.authenticated = False
        clients = await provider.get_clients()
        assert len(clients) == 1
        assert fake.login_attempts == 2
        assert provider.info.session.active is True
        assert provider.info.error is None

        fake.authenticated = False
        fake.valid = False
        clients = await provider.get_clients()
        assert clients == []
        assert fake.login_attempts == 3
        assert provider.info.session.active is False
        assert provider.info.error is not None
        assert "caducó" in provider.info.error
        await provider.close()

    asyncio.run(scenario())


def test_tr064_validates_credentials_and_session(monkeypatch: pytest.MonkeyPatch) -> None:
    expected = "Basic " + base64.b64encode(b"admin:secret").decode("ascii")

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/tr64desc.xml" and request.method == "GET":
            return httpx.Response(200, text=TR064_DESC)
        if request.url.path == "/upnp/control/hosts" and request.method == "POST":
            if request.headers.get("authorization") != expected:
                return httpx.Response(
                    401,
                    headers={"WWW-Authenticate": 'Basic realm="router"'},
                )
            body = request.content.decode("utf-8")
            if "GetHostNumberOfEntries" in body:
                return httpx.Response(200, text=TR064_COUNT)
            if "GetGenericHostEntry" in body:
                return httpx.Response(200, text=TR064_HOST)
        return httpx.Response(404)

    def fake_client(
        timeout: float = 6.0,
        *,
        auth: httpx.Auth | None = None,
    ) -> httpx.AsyncClient:
        del timeout
        return httpx.AsyncClient(
            transport=httpx.MockTransport(handler),
            auth=auth,
            follow_redirects=True,
        )

    async def scenario() -> None:
        provider = Tr064Provider("192.168.1.1")
        monkeypatch.setattr(provider, "_client", fake_client)
        assert await provider.detect() is not None
        assert (
            await provider.authenticate(
                RouterCredentials(username="admin", password="wrong")
            )
            is False
        )
        assert provider.auth_error is not None
        assert "401" in provider.auth_error
        assert provider.info is not None
        assert provider.info.session.active is False

        assert await provider.authenticate(
            RouterCredentials(username="admin", password="secret")
        )
        assert provider.info.session.active is True
        assert provider.info.session.method == "basic"
        clients = await provider.get_clients()
        assert len(clients) == 1
        assert clients[0].hostname == "Sala TV"
        assert clients[0].source == "tr064"

        await provider.logout()
        assert provider.info.session.active is False

    asyncio.run(scenario())


def test_tr064_requires_credentials_when_router_challenges(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/tr64desc.xml" and request.method == "GET":
            return httpx.Response(200, text=TR064_DESC)
        if request.url.path == "/upnp/control/hosts" and request.method == "POST":
            return httpx.Response(
                401,
                headers={"WWW-Authenticate": 'Basic realm="router"'},
            )
        return httpx.Response(404)

    def fake_client(
        timeout: float = 6.0,
        *,
        auth: httpx.Auth | None = None,
    ) -> httpx.AsyncClient:
        del timeout
        return httpx.AsyncClient(
            transport=httpx.MockTransport(handler),
            auth=auth,
            follow_redirects=True,
        )

    async def scenario() -> None:
        provider = Tr064Provider("192.168.1.1")
        monkeypatch.setattr(provider, "_client", fake_client)
        assert await provider.detect() is not None
        assert await provider.authenticate(RouterCredentials()) is False
        assert provider.auth_error is not None
        assert "requiere usuario" in provider.auth_error
        assert provider.info is not None
        assert provider.info.session.active is False
        with pytest.raises(RouterActionError):
            await provider.get_clients()

    asyncio.run(scenario())


def test_tr064_falls_back_to_digest_auth(monkeypatch: pytest.MonkeyPatch) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/tr64desc.xml" and request.method == "GET":
            return httpx.Response(200, text=TR064_DESC)
        if request.url.path == "/upnp/control/hosts" and request.method == "POST":
            authorization = request.headers.get("authorization", "")
            if not authorization.startswith("Digest "):
                return httpx.Response(
                    401,
                    headers={
                        "WWW-Authenticate": (
                            'Digest realm="router", nonce="abc123", qop="auth"'
                        )
                    },
                )
            body = request.content.decode("utf-8")
            if "GetHostNumberOfEntries" in body:
                return httpx.Response(200, text=TR064_COUNT)
            if "GetGenericHostEntry" in body:
                return httpx.Response(200, text=TR064_HOST)
        return httpx.Response(404)

    def fake_client(
        timeout: float = 6.0,
        *,
        auth: httpx.Auth | None = None,
    ) -> httpx.AsyncClient:
        del timeout
        return httpx.AsyncClient(
            transport=httpx.MockTransport(handler),
            auth=auth,
            follow_redirects=True,
        )

    async def scenario() -> None:
        provider = Tr064Provider("192.168.1.1")
        monkeypatch.setattr(provider, "_client", fake_client)
        assert await provider.detect() is not None
        assert await provider.authenticate(
            RouterCredentials(username="admin", password="secret")
        )
        assert provider.info is not None
        assert provider.info.session.method == "digest"
        clients = await provider.get_clients()
        assert len(clients) == 1

    asyncio.run(scenario())


class _FakeProvider:
    name = "generic"
    auth_error: str | None = None
    info: RouterInfo | None = None

    def __init__(self) -> None:
        self.logged_out = False
        self.closed = False

    async def detect(self) -> RouterInfo | None:
        return None

    async def authenticate(self, credentials: RouterCredentials) -> bool:
        del credentials
        return False

    async def get_clients(self) -> list[RouterClient]:
        return []

    async def get_wifi_networks(self) -> list:
        return []

    async def block_client(self, mac: str) -> bool:
        del mac
        return False

    async def unblock_client(self, mac: str) -> bool:
        del mac
        return False

    async def logout(self) -> None:
        self.logged_out = True

    async def close(self) -> None:
        self.closed = True


def test_router_manager_logout_clears_credentials_and_session() -> None:
    async def scenario() -> None:
        manager = RouterManager()
        provider = _FakeProvider()
        manager._provider = provider  # type: ignore[assignment]  # noqa: SLF001
        info = RouterInfo(
            provider="generic",
            base_url="http://192.168.1.1",
            supports_block=True,
            supports_unblock=True,
            session=RouterSessionState(),
        )
        info.session.start("form")
        manager.info = info
        manager.clients = [RouterClient(mac="AA:BB:CC:DD:EE:20", ip="192.168.1.20")]
        manager.credentials = RouterCredentials(username="admin", password="secret")

        await manager.logout()
        assert provider.logged_out is True
        assert manager._provider is None  # noqa: SLF001
        assert info.session.active is False
        assert manager.clients == []
        assert manager.credentials.password == ""
        assert manager.credentials.username == ""
        assert info.supports_block is False
        assert info.supports_unblock is False
        assert manager.authenticated is False

    asyncio.run(scenario())


def test_router_manager_detects_and_configures_generic_panel(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake = _FakeGenericRouter()

    async def no_hitron(self: HitronProvider) -> RouterInfo | None:
        del self
        return None

    async def no_huawei(self: HuaweiProvider) -> RouterInfo | None:
        del self
        return None

    async def no_tr064(self: Tr064Provider) -> RouterInfo | None:
        del self
        return None

    async def fake_client(self: GenericRouterProvider) -> httpx.AsyncClient:
        if self._client is None:  # noqa: SLF001 - persistent test transport
            self._client = httpx.AsyncClient(  # noqa: SLF001
                transport=httpx.MockTransport(fake.handler)
            )
        return self._client  # noqa: SLF001

    monkeypatch.setattr(HitronProvider, "detect", no_hitron)
    monkeypatch.setattr(HuaweiProvider, "detect", no_huawei)
    monkeypatch.setattr(Tr064Provider, "detect", no_tr064)
    monkeypatch.setattr(GenericRouterProvider, "_get_client", fake_client)

    async def scenario() -> None:
        manager = RouterManager()
        info = await manager.detect("192.168.1.1")
        assert info is not None
        assert info.provider == "generic"
        assert manager.info is not None
        assert manager.info.session.active is False
        assert manager.authenticated is False

        configured = await manager.configure(
            RouterCredentials(username="admin", password="secret")
        )
        assert configured is not None
        assert configured.provider == "generic"
        assert manager.authenticated is True
        assert configured.session.method == "form"
        assert configured.error is not None
        assert "no expone una lista de clientes" in configured.error

        await manager.logout()
        assert manager.authenticated is False
        assert manager.credentials.password == ""
        assert manager._provider is None  # noqa: SLF001
        assert manager.clients == []

    asyncio.run(scenario())


def test_router_logout_endpoint_clears_session(
    tmp_path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def fake_context(self: NetworkContextCache) -> NetworkContext:
        del self
        return NetworkContext(
            interface_name="Wi-Fi",
            local_ip="192.168.1.10",
            local_mac="AA:BB:CC:DD:EE:10",
            subnet_cidr="192.168.1.0/24",
            gateway_ip="192.168.1.1",
        )

    monkeypatch.setattr(NetworkContextCache, "get", fake_context)
    app = create_app(db_path=tmp_path / "router-logout.db", static_dir=tmp_path / "no-static")
    manager: RouterManager = app.state.router_manager
    info = RouterInfo(
        provider="generic",
        base_url="http://192.168.1.1",
        admin_title="TP-Link Archer C6",
        session=RouterSessionState(),
    )
    info.session.start("form")
    manager.info = info
    manager.clients = [RouterClient(mac="AA:BB:CC:DD:EE:20", ip="192.168.1.20")]
    manager.credentials = RouterCredentials(username="admin", password="secret")

    with TestClient(app) as client:
        response = client.post("/api/router/logout")
        assert response.status_code == 200
        payload = response.json()
        assert payload["detected"] is True
        assert payload["authenticated"] is False
        assert payload["session_active"] is False
        assert payload["login_method"] is None
        assert payload["clients"] == []
        assert payload["admin_title"] == "TP-Link Archer C6"
    assert manager.credentials.password == ""


def test_router_status_serializes_session_metadata(
    tmp_path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def fake_context(self: NetworkContextCache) -> NetworkContext:
        del self
        return NetworkContext(
            interface_name="Wi-Fi",
            local_ip="192.168.1.10",
            local_mac="AA:BB:CC:DD:EE:10",
            subnet_cidr="192.168.1.0/24",
            gateway_ip="192.168.1.1",
        )

    monkeypatch.setattr(NetworkContextCache, "get", fake_context)
    app = create_app(db_path=tmp_path / "router-status.db", static_dir=tmp_path / "no-static")
    manager: RouterManager = app.state.router_manager
    info = RouterInfo(
        provider="generic",
        base_url="http://192.168.1.1",
        admin_url="http://192.168.1.1",
        admin_title="Panel",
        session=RouterSessionState(),
    )
    info.session.start("form")
    manager.info = info
    manager._checked_at = None  # noqa: SLF001
    manager._gateway = "192.168.1.1"  # noqa: SLF001

    async def fake_detect(gateway: str | None, force: bool = False) -> RouterInfo | None:
        del gateway, force
        return info

    monkeypatch.setattr(manager, "detect", fake_detect)
    with TestClient(app) as client:
        response = client.get("/api/router")
        assert response.status_code == 200
        payload = response.json()
        assert payload["authenticated"] is True
        assert payload["session_active"] is True
        assert payload["login_method"] == "form"
        assert payload["session_started_at"] is not None
        assert payload["session_last_used_at"] is not None
        assert payload["admin_url"] == "http://192.168.1.1"
        assert payload["admin_title"] == "Panel"
