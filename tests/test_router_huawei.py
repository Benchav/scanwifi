"""Tests for the Huawei EchoLife ONT adapter."""

from __future__ import annotations

import asyncio
import base64
from urllib.parse import parse_qs

import httpx
import pytest

from scanwifi.router import (
    HitronProvider,
    HuaweiProvider,
    RouterCredentials,
    RouterInfo,
    RouterManager,
    Tr064Provider,
)
from scanwifi.router.huawei import (
    is_huawei_login_page,
    parse_huawei_login_page,
)

HUAWEI_LOGIN_HTML = r"""<!doctype html>
<html>
  <head><title></title></head>
  <body>
    <script>
      var ProductName = 'HG8145X6\x2d10';
      var Var_DefaultLang = 'english';
      var CfgMode = 'AMCLARO';
      function loginWithSha256() {
        $.ajax({ type: "POST", url: '/asp/GetRandInfo.asp?&1=1' });
      }
      function LoginSubmit() {
        $.ajax({ type: "POST", url: '/asp/GetRandCount.asp' });
        Form.setAction('/login.cgi');
        Form.addParameter('x.X_HW_Token', cnt);
      }
    </script>
    <input type="text" id="txt_Username" name="txt_Username" />
    <input type="password" id="txt_Password" name="txt_Password" />
    <input type="button" id="loginbutton" onClick="LoginSubmit(this.id);" />
  </body>
</html>
"""
HUAWEI_ADMIN_HTML = """<!doctype html>
<html><body><h1>Huawei Admin</h1><a href="/logout.cgi">Logout</a></body></html>
"""


class _FakeHuawei:
    def __init__(self) -> None:
        self.valid = True
        self.session_valid = False
        self.cfg_mode = "AMCLARO"
        self.login_attempts = 0
        self.last_form: dict[str, list[str]] | None = None
        self.last_login_cookie = ""
        self.external_calls: list[str] = []

    def login_html(self) -> str:
        return HUAWEI_LOGIN_HTML.replace(
            "var CfgMode = 'AMCLARO';",
            f"var CfgMode = '{self.cfg_mode}';",
        )

    def handler(self, request: httpx.Request) -> httpx.Response:
        if request.url.host != "192.168.1.1":
            self.external_calls.append(str(request.url))
            return httpx.Response(404)
        path = request.url.path
        cookie_header = request.headers.get("cookie", "")
        if path == "/" and request.method == "GET":
            if self.session_valid and "SessionID=ok" in cookie_header:
                return httpx.Response(
                    200,
                    text=HUAWEI_ADMIN_HTML,
                    headers={"content-type": "text/html"},
                )
            return httpx.Response(
                200,
                text=self.login_html(),
                headers={"content-type": "text/html"},
            )
        if path == "/asp/GetRandCount.asp" and request.method == "POST":
            return httpx.Response(
                200,
                text="\ufefftoken123",
                headers={"content-type": "text/html"},
            )
        if path == "/login.cgi" and request.method == "POST":
            self.login_attempts += 1
            form = parse_qs(request.content.decode("utf-8"))
            self.last_form = form
            self.last_login_cookie = cookie_header
            expected_password = base64.b64encode(b"secret").decode("ascii")
            valid = (
                self.valid
                and form.get("UserName") == ["admin"]
                and form.get("PassWord") == [expected_password]
                and form.get("Language") == ["english"]
                and form.get("x.X_HW_Token") == ["token123"]
                and "Cookie=body:Language:english:id=-1" in cookie_header
            )
            if valid:
                self.session_valid = True
                return httpx.Response(
                    302,
                    headers={
                        "Location": "/",
                        "Set-Cookie": "SessionID=ok; Path=/",
                    },
                )
            self.session_valid = False
            return httpx.Response(
                200,
                text=self.login_html(),
                headers={"content-type": "text/html"},
            )
        return httpx.Response(404)


def _huawei_provider(fake: _FakeHuawei) -> HuaweiProvider:
    provider = HuaweiProvider("192.168.1.1")
    provider._client = httpx.AsyncClient(  # noqa: SLF001 - deterministic test transport
        base_url="http://192.168.1.1",
        transport=httpx.MockTransport(fake.handler),
    )
    return provider


def test_parse_huawei_login_page_metadata() -> None:
    parsed = parse_huawei_login_page(HUAWEI_LOGIN_HTML)
    assert parsed["product"] == "HG8145X6-10"
    assert parsed["cfg_mode"] == "AMCLARO"
    assert parsed["language"] == "english"
    assert is_huawei_login_page(HUAWEI_LOGIN_HTML) is True


def test_huawei_provider_detects_and_logs_in_with_classic_flow() -> None:
    async def scenario() -> None:
        fake = _FakeHuawei()
        provider = _huawei_provider(fake)
        info = await provider.detect()
        assert info is not None
        assert info.provider == "huawei"
        assert info.manufacturer == "Huawei"
        assert info.model == "HG8145X6-10"
        assert info.admin_title == "Huawei HG8145X6-10"
        assert info.session.active is False
        assert info.error is None

        assert await provider.authenticate(
            RouterCredentials(username="admin", password="secret")
        )
        assert provider.info is not None
        assert provider.info.session.active is True
        assert provider.info.session.method == "huawei"
        assert provider.info.error is None
        assert fake.login_attempts == 1
        assert fake.last_form is not None
        assert fake.last_form["UserName"] == ["admin"]
        assert fake.last_form["PassWord"] == [
            base64.b64encode(b"secret").decode("ascii")
        ]
        assert fake.last_form["x.X_HW_Token"] == ["token123"]
        assert "Cookie=body:Language:english:id=-1" in fake.last_login_cookie

        clients = await provider.get_clients()
        assert clients == []
        assert provider.info.supports_client_list is False
        assert provider.info.error is not None
        assert "no expone una lista de clientes" in provider.info.error

        await provider.logout()
        assert provider.info.session.active is False
        assert provider._client is None  # noqa: SLF001

    asyncio.run(scenario())


def test_huawei_provider_rejects_wrong_password_once() -> None:
    async def scenario() -> None:
        fake = _FakeHuawei()
        provider = _huawei_provider(fake)
        assert await provider.detect() is not None
        assert (
            await provider.authenticate(RouterCredentials(username="admin", password="bad"))
            is False
        )
        assert provider.info is not None
        assert provider.info.session.active is False
        assert provider.auth_error is not None
        assert "no confirmó" in provider.auth_error
        assert fake.login_attempts == 1

        clients = await provider.get_clients()
        assert clients == []
        assert fake.login_attempts == 1
        await provider.close()

    asyncio.run(scenario())


def test_huawei_provider_reauthenticates_once_after_session_expiry() -> None:
    async def scenario() -> None:
        fake = _FakeHuawei()
        provider = _huawei_provider(fake)
        assert await provider.detect() is not None
        assert await provider.authenticate(
            RouterCredentials(username="admin", password="secret")
        )
        assert fake.login_attempts == 1

        fake.session_valid = False
        clients = await provider.get_clients()
        assert clients == []
        assert fake.login_attempts == 2
        assert provider.info is not None
        assert provider.info.session.active is True
        assert provider.info.error is not None
        assert "no expone una lista de clientes" in provider.info.error

        fake.session_valid = False
        fake.valid = False
        clients = await provider.get_clients()
        assert clients == []
        assert fake.login_attempts == 3
        assert provider.info.session.active is False
        assert provider.info.error is not None
        assert "caducó" in provider.info.error

        clients = await provider.get_clients()
        assert clients == []
        assert fake.login_attempts == 3
        await provider.close()

    asyncio.run(scenario())


def test_huawei_provider_reports_unsupported_pbkdf2_mode() -> None:
    async def scenario() -> None:
        fake = _FakeHuawei()
        fake.cfg_mode = "DVODACOM2WIFI"
        provider = _huawei_provider(fake)
        assert await provider.detect() is not None
        assert (
            await provider.authenticate(RouterCredentials(username="admin", password="secret"))
            is False
        )
        assert provider.auth_error is not None
        assert "PBKDF2/SHA256" in provider.auth_error
        assert fake.login_attempts == 0
        await provider.close()

    asyncio.run(scenario())


def test_huawei_provider_rejects_external_redirect() -> None:
    external_calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host != "192.168.1.1":
            external_calls.append(str(request.url))
            return httpx.Response(200, text="external")
        if request.url.path == "/" and request.method == "GET":
            return httpx.Response(
                200,
                text=HUAWEI_LOGIN_HTML,
                headers={"content-type": "text/html"},
            )
        if request.url.path == "/asp/GetRandCount.asp":
            return httpx.Response(200, text="token123")
        if request.url.path == "/login.cgi":
            return httpx.Response(
                302,
                headers={"Location": "http://evil.example/collect"},
            )
        return httpx.Response(404)

    async def scenario() -> None:
        provider = HuaweiProvider("192.168.1.1")
        provider._client = httpx.AsyncClient(  # noqa: SLF001 - deterministic test transport
            transport=httpx.MockTransport(handler),
        )
        assert await provider.detect() is not None
        assert (
            await provider.authenticate(RouterCredentials(username="admin", password="secret"))
            is False
        )
        assert external_calls == []
        assert provider.auth_error is not None
        assert "no se pudo enviar" in provider.auth_error.lower()
        await provider.close()

    asyncio.run(scenario())


def test_router_manager_detects_and_configures_huawei_ont(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake = _FakeHuawei()

    async def no_hitron(self: HitronProvider) -> RouterInfo | None:
        del self
        return None

    async def no_tr064(self: Tr064Provider) -> RouterInfo | None:
        del self
        return None

    async def fake_client(self: HuaweiProvider) -> httpx.AsyncClient:
        if self._client is None:  # noqa: SLF001 - persistent test transport
            self._client = httpx.AsyncClient(  # noqa: SLF001
                transport=httpx.MockTransport(fake.handler)
            )
        return self._client  # noqa: SLF001

    monkeypatch.setattr(HitronProvider, "detect", no_hitron)
    monkeypatch.setattr(Tr064Provider, "detect", no_tr064)
    monkeypatch.setattr(HuaweiProvider, "_get_client", fake_client)

    async def scenario() -> None:
        manager = RouterManager()
        info = await manager.detect("192.168.1.1")
        assert info is not None
        assert info.provider == "huawei"
        assert info.model == "HG8145X6-10"
        assert manager.info is not None
        assert manager.info.session.active is False
        assert manager.info.error is not None
        assert "Huawei" in manager.info.error

        configured = await manager.configure(
            RouterCredentials(username="admin", password="secret")
        )
        assert configured is not None
        assert configured.provider == "huawei"
        assert manager.authenticated is True
        assert configured.session.method == "huawei"
        assert configured.error is not None
        assert "no expone una lista de clientes" in configured.error
        assert fake.login_attempts == 1

        await manager.logout()
        assert manager.authenticated is False
        assert manager.credentials.password == ""
        assert manager._provider is None  # noqa: SLF001

    asyncio.run(scenario())
