"""Huawei EchoLife ONT local web adapter for the classic login.cgi flow."""

from __future__ import annotations

import base64
import re
from urllib.parse import urljoin, urlparse

import httpx

from scanwifi.router.base import (
    RouterClient,
    RouterCredentials,
    RouterInfo,
    RouterSessionState,
    RouterWifiNetwork,
)
from scanwifi.router.http_local import (
    allowed_local_url,
    gateway_host,
    normalize_base_url,
)

MAX_PAGE_BYTES = 512_000
MAX_REDIRECTS = 4
HTML_ACCEPT = "text/html,application/xhtml+xml;q=0.9,*/*;q=0.5"
PRODUCT_RE = re.compile(r"var\s+ProductName\s*=\s*['\"]([^'\"]+)['\"]", re.IGNORECASE)
CFG_MODE_RE = re.compile(r"var\s+CfgMode\s*=\s*['\"]([^'\"]+)['\"]", re.IGNORECASE)
LANGUAGE_RE = re.compile(
    r"var\s+Var_DefaultLang\s*=\s*['\"]([^'\"]+)['\"]",
    re.IGNORECASE,
)
JS_HEX_ESCAPE_RE = re.compile(r"\\x([0-9a-fA-F]{2})")
JS_UNICODE_ESCAPE_RE = re.compile(r"\\u([0-9a-fA-F]{4})")


def decode_js_escapes(value: str) -> str:
    """Decode the ``\\xNN``/``\\uNNNN`` escapes used by Huawei firmware pages."""

    decoded = JS_HEX_ESCAPE_RE.sub(lambda match: chr(int(match.group(1), 16)), value)
    return JS_UNICODE_ESCAPE_RE.sub(lambda match: chr(int(match.group(1), 16)), decoded)


def parse_huawei_login_page(html_text: str) -> dict[str, str | None]:
    """Extract observable model/config metadata from a Huawei login page."""

    product = PRODUCT_RE.search(html_text)
    cfg_mode = CFG_MODE_RE.search(html_text)
    language = LANGUAGE_RE.search(html_text)
    return {
        "product": decode_js_escapes(product.group(1)).strip() if product else None,
        "cfg_mode": cfg_mode.group(1).strip() if cfg_mode else None,
        "language": language.group(1).strip() if language else None,
    }


def is_huawei_login_page(html_text: str) -> bool:
    """Return True for Huawei ONT login pages with the classic JS flow."""

    lowered = html_text.lower()
    return (
        "txt_username" in lowered
        and "txt_password" in lowered
        and (
            "login.cgi" in lowered
            or "x.x_hw_token" in lowered
            or "getrandcount.asp" in lowered
        )
    )


class HuaweiProvider:
    """Local adapter for Huawei EchoLife ONT web panels.

    Only the classic ``GetRandCount.asp`` + ``login.cgi`` flow (used by the
    AMCLARO firmware) is implemented. It makes a single login attempt per user
    action, never tries default passwords, and never retries a rejected
    password automatically.
    """

    name = "huawei"

    def __init__(
        self,
        gateway: str,
        credentials: RouterCredentials | None = None,
    ) -> None:
        self.gateway = gateway_host(gateway)
        self.credentials = credentials or RouterCredentials()
        normalized = (
            normalize_base_url(self.credentials.base_url)
            if self.credentials.base_url
            else None
        )
        self.base_url = normalized or f"http://{self.gateway}"
        self.info: RouterInfo | None = None
        self.auth_error: str | None = None
        self._client: httpx.AsyncClient | None = None
        self._session = RouterSessionState()
        self._authenticated = False
        self._reauth_blocked = False
        self._product_name: str | None = None
        self._cfg_mode: str | None = None
        self._language = "english"

    async def _get_client(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(
                timeout=httpx.Timeout(5.0, connect=1.5),
                follow_redirects=False,
                verify=False,
                headers={"User-Agent": "ScanWiFiJoshBen/0.7"},
            )
        return self._client

    async def close(self) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None
        self._authenticated = False
        self._session.expire()

    async def logout(self) -> None:
        if self._client is not None:
            self._client.cookies.clear()
        await self.close()

    def _mark_session_expired(self) -> None:
        self._authenticated = False
        self._session.expire()

    def _origin(self) -> str:
        parsed = urlparse(self.base_url)
        return f"{parsed.scheme}://{parsed.netloc}"

    def _root_url(self) -> str:
        return self.base_url.rstrip("/") + "/"

    async def _request(
        self,
        client: httpx.AsyncClient,
        method: str,
        url: str,
        *,
        data: dict[str, str] | None = None,
        headers: dict[str, str] | None = None,
    ) -> httpx.Response | None:
        current = url
        current_method = method
        current_data = data
        current_headers = dict(headers or {})
        origin_host = (urlparse(url).hostname or "").lower()
        for _ in range(MAX_REDIRECTS + 1):
            if not allowed_local_url(current):
                return None
            if (urlparse(current).hostname or "").lower() != origin_host:
                return None
            try:
                response = await client.request(
                    current_method,
                    current,
                    data=current_data,
                    headers=current_headers or None,
                    follow_redirects=False,
                )
            except httpx.HTTPError:
                return None
            if response.is_redirect:
                location = response.headers.get("location")
                if not location:
                    return response
                next_url = urljoin(str(response.url), location)
                if not allowed_local_url(next_url):
                    return None
                if (urlparse(next_url).hostname or "").lower() != origin_host:
                    return None
                if response.status_code in (301, 302, 303) and current_method != "GET":
                    current_method = "GET"
                    current_data = None
                    current_headers.pop("Content-Type", None)
                current = next_url
                continue
            return response
        return None

    @staticmethod
    def _is_login_page_html(html_text: str) -> bool:
        lowered = html_text.lower()
        if is_huawei_login_page(html_text):
            return True
        return "txt_password" in lowered and (
            "loginsubmit" in lowered or "loginbutton" in lowered
        )

    def _build_info(self) -> RouterInfo:
        title = f"Huawei {self._product_name}" if self._product_name else "Huawei ONT"
        return RouterInfo(
            provider="huawei",
            base_url=self.base_url,
            manufacturer="Huawei",
            model=self._product_name,
            admin_url=self.base_url,
            admin_title=title,
            session=self._session,
        )

    async def detect(self) -> RouterInfo | None:
        if self._session.active and self.info is not None:
            return self.info
        self.auth_error = None
        if not allowed_local_url(self.base_url):
            return None
        client = await self._get_client()
        response = await self._request(
            client,
            "GET",
            self._root_url(),
            headers={"Accept": HTML_ACCEPT},
        )
        if response is None or response.status_code != 200:
            return None
        if len(response.content) > MAX_PAGE_BYTES:
            return None
        html_text = response.text
        if not is_huawei_login_page(html_text):
            return None
        parsed = parse_huawei_login_page(html_text)
        self._product_name = parsed["product"]
        self._cfg_mode = parsed["cfg_mode"]
        self._language = parsed["language"] or "english"
        self.info = self._build_info()
        return self.info

    async def _verify_session(self, client: httpx.AsyncClient) -> bool:
        response = await self._request(
            client,
            "GET",
            self._root_url(),
            headers={"Accept": HTML_ACCEPT},
        )
        if response is None or response.status_code >= 400:
            return False
        if len(response.content) <= MAX_PAGE_BYTES and self._is_login_page_html(response.text):
            return False
        self._session.touch()
        return True

    async def _reauthenticate(self, client: httpx.AsyncClient) -> bool:
        del client
        if self._reauth_blocked:
            return False
        if not (self.credentials.username and self.credentials.password):
            return False
        if await self.authenticate(self.credentials):
            return True
        self._reauth_blocked = True
        return False

    async def authenticate(self, credentials: RouterCredentials) -> bool:
        self.auth_error = None
        self.credentials = credentials
        self._authenticated = False
        self._reauth_blocked = False
        self._session.expire()
        if credentials.base_url:
            normalized = normalize_base_url(credentials.base_url)
            if normalized:
                if self._client is not None and self.base_url.rstrip("/") != normalized:
                    await self.close()
                self.base_url = normalized
        if not credentials.username:
            self.auth_error = "Introduce el usuario del router Huawei."
            return False
        if not credentials.password:
            self.auth_error = "Introduce la contraseña del router Huawei."
            return False
        if self.info is None and await self.detect() is None:
            self.auth_error = "No se detectó un router Huawei compatible en la puerta de enlace."
            return False
        if (self._cfg_mode or "").upper() == "DVODACOM2WIFI":
            self.auth_error = (
                "Este router Huawei usa un flujo de inicio de sesión PBKDF2/SHA256 "
                "que el adaptador actual no soporta."
            )
            return False
        if not allowed_local_url(self.base_url):
            self.auth_error = "La dirección del router Huawei no es local o privada."
            return False
        client = await self._get_client()
        client.cookies.clear()
        root_url = self._root_url()
        page = await self._request(
            client,
            "GET",
            root_url,
            headers={"Accept": HTML_ACCEPT},
        )
        if page is None:
            self.auth_error = "No se pudo comunicar con el router Huawei."
            return False
        if page.status_code >= 400:
            self.auth_error = f"El router Huawei respondió HTTP {page.status_code}."
            return False
        token_response = await self._request(
            client,
            "POST",
            self.base_url.rstrip("/") + "/asp/GetRandCount.asp",
            headers={
                "Referer": root_url,
                "Origin": self._origin(),
                "X-Requested-With": "XMLHttpRequest",
            },
        )
        if token_response is None:
            self.auth_error = "No se pudo obtener el token de inicio de sesión del router Huawei."
            return False
        if token_response.status_code >= 400:
            self.auth_error = (
                "El router Huawei rechazó la preparación del inicio de sesión "
                f"(HTTP {token_response.status_code})."
            )
            return False
        token = (
            token_response.text.strip()
            .lstrip("\ufeff")
            .strip()
            .strip('"')
            .strip("'")
        )
        if not token:
            self.auth_error = "El router Huawei devolvió un token de inicio de sesión vacío."
            return False
        cookie_value = f"body:Language:{self._language}:id=-1"
        host = urlparse(self.base_url).hostname
        if host:
            client.cookies.set("Cookie", cookie_value, domain=host, path="/")
        else:
            client.cookies.set("Cookie", cookie_value, path="/")
        password_b64 = base64.b64encode(
            bytes((ord(char) & 0xFF) for char in credentials.password)
        ).decode("ascii")
        response = await self._request(
            client,
            "POST",
            self.base_url.rstrip("/") + "/login.cgi",
            data={
                "UserName": credentials.username,
                "PassWord": password_b64,
                "Language": self._language,
                "x.X_HW_Token": token,
            },
            headers={
                "Referer": root_url,
                "Origin": self._origin(),
                "X-Requested-With": "XMLHttpRequest",
                "Accept": HTML_ACCEPT,
            },
        )
        if response is None:
            self.auth_error = "No se pudo enviar el inicio de sesión al router Huawei."
            return False
        if response.status_code in (401, 403):
            self.auth_error = (
                f"El router Huawei rechazó las credenciales (HTTP {response.status_code})."
            )
            return False
        if response.status_code >= 400:
            self.auth_error = (
                f"El router Huawei respondió HTTP {response.status_code} al iniciar sesión."
            )
            return False
        if not await self._verify_session(client):
            self.auth_error = (
                "El router Huawei no confirmó el inicio de sesión "
                "(credenciales rechazadas o flujo no compatible)."
            )
            return False
        self._authenticated = True
        self._session.start("huawei")
        if self.info is not None:
            self.info.error = None
        return True

    async def get_clients(self) -> list[RouterClient]:
        if self.info is None or not self._session.active:
            return []
        client = await self._get_client()
        if not await self._verify_session(client):
            self._mark_session_expired()
            if not (self.credentials.username and self.credentials.password):
                self.info.error = "La sesión del router Huawei caducó; vuelve a conectar."
                return []
            if not await self._reauthenticate(client):
                self.info.error = (
                    "La sesión del router Huawei caducó y no se pudo volver a iniciar sesión."
                )
                return []
        self.info.supports_client_list = False
        self.info.error = (
            "Sesión iniciada en el router Huawei, pero este adaptador no expone una "
            "lista de clientes compatible. Usa la importación JSON/CSV o el modo presencia."
        )
        return []

    async def get_wifi_networks(self) -> list[RouterWifiNetwork]:
        return []

    async def block_client(self, mac: str) -> bool:
        del mac
        return False

    async def unblock_client(self, mac: str) -> bool:
        del mac
        return False
