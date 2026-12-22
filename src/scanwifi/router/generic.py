"""Generic local router admin-panel discovery and session login.

The adapter only talks to the local gateway (or an explicitly configured
private/local URL), never sends credentials in URLs, never follows redirects to
other hosts, and only uses credentials supplied by the user. It does not try
default passwords, brute force, or bypass authentication.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse

import httpx
from httpx import Auth, BasicAuth, DigestAuth

from scanwifi.router.base import (
    RouterClient,
    RouterCredentials,
    RouterInfo,
    RouterSessionState,
    RouterWifiNetwork,
)

MAX_PAGE_BYTES = 512_000
MAX_REDIRECTS = 4
GATEWAY_CANDIDATES = (
    "http://{gateway}",
    "https://{gateway}",
    "http://{gateway}:8080",
    "https://{gateway}:8443",
)
LOCAL_SUFFIXES = (".local", ".lan", ".home", ".internal", ".arpa")
HTML_ACCEPT = "text/html,application/xhtml+xml;q=0.9,*/*;q=0.5"
VENDOR_HINTS: tuple[tuple[tuple[str, ...], str], ...] = (
    (("tp-link", "tplink", "archer", "deco"), "TP-Link"),
    (("fritz!box", "avm"), "AVM"),
    (("netgear", "nighthawk", "orbi"), "NETGEAR"),
    (("d-link", "dlink"), "D-Link"),
    (("linksys", "velop"), "Linksys"),
    (("asus", "zenwifi"), "ASUS"),
    (("huawei", "echolife"), "Huawei"),
    (("zte", "zxhn"), "ZTE"),
    (("mikrotik", "routeros"), "MikroTik"),
    (("ubiquiti", "unifi", "edgerouter"), "Ubiquiti"),
    (("arris", "touchstone"), "ARRIS"),
    (("technicolor",), "Technicolor"),
    (("tenda",), "Tenda"),
    (("mercusys",), "Mercusys"),
    (("xiaomi", "miwifi", "mi router"), "Xiaomi"),
    (("hitron", "chita"), "Hitron"),
    (("comtrend",), "Comtrend"),
    (("cisco",), "Cisco"),
)
ROUTER_TITLE_HINTS = (
    "router",
    "gateway",
    "modem",
    "admin",
    "administración",
    "administracion",
    "configuración",
    "configuracion",
    "wifi",
    "wireless",
    "dhcp",
    "firmware",
    "panel de control",
)
USERNAME_HINTS = (
    "user",
    "login",
    "account",
    "email",
    "usuario",
    "cuenta",
    "operator",
    "admin",
    "name",
)
NON_TEXT_INPUT_TYPES = {
    "hidden",
    "password",
    "submit",
    "button",
    "reset",
    "checkbox",
    "radio",
    "file",
    "image",
}


@dataclass(slots=True)
class LoginForm:
    """Login form discovered in a router admin page."""

    action: str | None
    method: str
    username_field: str | None
    password_field: str
    hidden_fields: dict[str, str] = field(default_factory=dict)


@dataclass(slots=True)
class ParsedLoginPage:
    """Only the observable metadata needed to identify and submit a login form."""

    title: str | None
    generator: str | None
    login_form: LoginForm | None


_InputSpec = tuple[str, str, str | None, bool]
_FormSpec = tuple[str | None, str, list[_InputSpec]]


class _LoginPageParser(HTMLParser):
    """Small stdlib HTML parser for titles, generator meta tags and login forms."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._title_parts: list[str] = []
        self._in_title = False
        self._generator: str | None = None
        self._in_form = False
        self._form_action: str | None = None
        self._form_method = "get"
        self._inputs: list[_InputSpec] = []
        self._forms: list[_FormSpec] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attributes = {key.lower(): (value or "") for key, value in attrs}
        lowered = tag.lower()
        if lowered == "title":
            self._in_title = True
            return
        if lowered == "meta":
            if attributes.get("name", "").strip().lower() == "generator":
                content = attributes.get("content", "").strip()
                self._generator = content or None
            return
        if lowered == "form":
            self._in_form = True
            self._form_action = attributes.get("action", "").strip() or None
            self._form_method = (attributes.get("method", "get").strip().lower() or "get")
            self._inputs = []
            return
        if lowered == "input" and self._in_form:
            name = attributes.get("name", "").strip()
            input_type = (attributes.get("type", "text").strip().lower() or "text")
            value = attributes.get("value")
            disabled = "disabled" in attributes
            self._inputs.append((name, input_type, value, disabled))

    def handle_endtag(self, tag: str) -> None:
        lowered = tag.lower()
        if lowered == "title":
            self._in_title = False
        elif lowered == "form" and self._in_form:
            self._flush_form()

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self._title_parts.append(data)

    def close(self) -> None:
        super().close()
        if self._in_form:
            self._flush_form()

    def _flush_form(self) -> None:
        self._forms.append((self._form_action, self._form_method, self._inputs))
        self._in_form = False
        self._form_action = None
        self._form_method = "get"
        self._inputs = []

    def parsed(self) -> ParsedLoginPage:
        raw_title = " ".join("".join(self._title_parts).split())
        title = raw_title[:200] if raw_title else None
        generator = self._generator[:200] if self._generator else None
        login_form: LoginForm | None = None
        for action, method, inputs in self._forms:
            password_field = next(
                (
                    name
                    for name, input_type, _value, disabled in inputs
                    if input_type == "password" and name and not disabled
                ),
                None,
            )
            if password_field is None:
                continue
            username_field = self._pick_username_field(inputs, password_field)
            hidden_fields = {
                name: value or ""
                for name, input_type, value, disabled in inputs
                if name and input_type == "hidden" and not disabled
            }
            login_form = LoginForm(
                action=action,
                method=method,
                username_field=username_field,
                password_field=password_field,
                hidden_fields=hidden_fields,
            )
            break
        return ParsedLoginPage(title=title, generator=generator, login_form=login_form)

    @staticmethod
    def _pick_username_field(inputs: list[_InputSpec], password_field: str) -> str | None:
        candidates: list[tuple[str, str]] = []
        for name, input_type, _value, disabled in inputs:
            if disabled or not name or name == password_field:
                continue
            if input_type in NON_TEXT_INPUT_TYPES:
                continue
            candidates.append((name, input_type))
        for name, _input_type in candidates:
            lowered = name.lower()
            if any(hint in lowered for hint in USERNAME_HINTS):
                return name
        for name, input_type in candidates:
            if input_type in ("text", "email", "tel", "number"):
                return name
        return candidates[0][0] if candidates else None


def parse_login_page(html_text: str) -> ParsedLoginPage:
    """Parse title, generator and the first password form in an HTML page."""

    parser = _LoginPageParser()
    try:
        parser.feed(html_text)
        parser.close()
    except Exception:  # pragma: no cover - malformed router HTML must never crash a scan
        return ParsedLoginPage(title=None, generator=None, login_form=None)
    return parser.parsed()


def _read_html(response: httpx.Response) -> str | None:
    if len(response.content) > MAX_PAGE_BYTES:
        return None
    content_type = response.headers.get("content-type", "").lower()
    text = response.text
    if (
        "html" not in content_type
        and "xhtml" not in content_type
        and not text.lstrip().startswith("<")
    ):
        return None
    return text


def _response_has_login_form(response: httpx.Response) -> bool:
    html_text = _read_html(response)
    if html_text is None:
        return False
    return parse_login_page(html_text).login_form is not None


def _detect_vendor(*texts: str | None) -> str | None:
    combined = " ".join(text.lower() for text in texts if text)
    if not combined:
        return None
    for tokens, vendor in VENDOR_HINTS:
        if any(token in combined for token in tokens):
            return vendor
    return None


def _title_has_router_hint(title: str | None) -> bool:
    if not title:
        return False
    lowered = title.lower()
    return any(hint in lowered for hint in ROUTER_TITLE_HINTS)


def _gateway_host(value: str) -> str:
    if "://" in value:
        parsed = urlparse(value)
        return parsed.hostname or value
    return value.strip().strip("[]")


def _normalize_base_url(value: str) -> str | None:
    candidate = value.strip()
    if not candidate:
        return None
    if "://" not in candidate:
        candidate = "http://" + candidate
    parsed = urlparse(candidate)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return None
    if parsed.username or parsed.password:
        return None
    return candidate.rstrip("/")


def _is_private_host(host: str) -> bool:
    lowered = host.lower().strip("[]")
    if lowered == "localhost":
        return True
    try:
        address = ipaddress.ip_address(lowered)
    except ValueError:
        return lowered.endswith(LOCAL_SUFFIXES) or "." not in lowered
    return bool(address.is_private or address.is_loopback or address.is_link_local)


def _allowed_url(url: str) -> bool:
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return False
    if parsed.username or parsed.password:
        return False
    return _is_private_host(parsed.hostname)


class GenericRouterProvider:
    """Best-effort login adapter for local router admin panels.

    Supports HTTP Basic/Digest challenges and classic HTML POST login forms.
    JavaScript-encrypted or proprietary login flows are intentionally reported
    as unsupported instead of being guessed.
    """

    name = "generic"

    def __init__(
        self,
        gateway: str,
        credentials: RouterCredentials | None = None,
    ) -> None:
        self.gateway = _gateway_host(gateway)
        self.credentials = credentials or RouterCredentials()
        self.base_url: str | None = None
        self.info: RouterInfo | None = None
        self.auth_error: str | None = None
        self._client: httpx.AsyncClient | None = None
        self._session = RouterSessionState()
        self._base_url: str | None = None
        self._login_url: str | None = None
        self._auth_challenge: str | None = None
        self._httpx_auth: Auth | None = None

    async def _get_client(self) -> httpx.AsyncClient:
        if self._client is None:
            # Local routers commonly use self-signed HTTPS certificates and this
            # adapter only talks to private/local addresses.
            self._client = httpx.AsyncClient(
                timeout=httpx.Timeout(5.0, connect=2.0),
                follow_redirects=False,
                verify=False,
                headers={"User-Agent": "ScanWiFiJoshBen/0.7"},
            )
        return self._client

    async def close(self) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None
        self._expire_session()

    async def logout(self) -> None:
        self._httpx_auth = None
        if self._client is not None:
            self._client.cookies.clear()
        await self.close()

    def _expire_session(self) -> None:
        self._session.expire()

    def _candidate_bases(self) -> list[str]:
        candidates: list[str] = []
        if self.credentials.base_url:
            normalized = _normalize_base_url(self.credentials.base_url)
            if normalized:
                candidates.append(normalized)
        for template in GATEWAY_CANDIDATES:
            url = template.format(gateway=self.gateway)
            if url not in candidates:
                candidates.append(url)
        return candidates

    async def _request(
        self,
        client: httpx.AsyncClient,
        method: str,
        url: str,
        *,
        data: dict[str, str] | None = None,
        headers: dict[str, str] | None = None,
        auth: Auth | None = None,
    ) -> httpx.Response | None:
        current = url
        current_method = method
        current_data = data
        current_headers = dict(headers or {})
        origin_host = (urlparse(url).hostname or "").lower()
        for _ in range(MAX_REDIRECTS + 1):
            if not _allowed_url(current):
                return None
            if origin_host and (urlparse(current).hostname or "").lower() != origin_host:
                return None
            try:
                response = await client.request(
                    current_method,
                    current,
                    data=current_data,
                    headers=current_headers or None,
                    auth=auth,
                    follow_redirects=False,
                )
            except httpx.HTTPError:
                return None
            if response.is_redirect:
                location = response.headers.get("location")
                if not location:
                    return response
                next_url = urljoin(str(response.url), location)
                if not _allowed_url(next_url):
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

    def _build_info(
        self,
        base_url: str,
        *,
        title: str | None,
        manufacturer: str | None,
        error: str | None,
    ) -> RouterInfo:
        return RouterInfo(
            provider="generic",
            base_url=base_url,
            manufacturer=manufacturer,
            admin_url=base_url,
            admin_title=title,
            error=error,
            session=self._session,
        )

    async def detect(self) -> RouterInfo | None:
        if self._session.active and self.info is not None:
            return self.info
        self.auth_error = None
        client = await self._get_client()
        for base in self._candidate_bases():
            if not _allowed_url(base):
                continue
            response = await self._request(client, "GET", base, headers={"Accept": HTML_ACCEPT})
            if response is None:
                continue
            if response.status_code == 401:
                challenge = response.headers.get("www-authenticate", "").lower()
                scheme = (
                    "basic"
                    if "basic" in challenge
                    else "digest"
                    if "digest" in challenge
                    else None
                )
                if scheme is None:
                    continue
                self._base_url = base
                self._login_url = str(response.url)
                self._auth_challenge = scheme
                self.info = self._build_info(
                    base,
                    title=None,
                    manufacturer=None,
                    error=None,
                )
                return self.info
            if response.status_code != 200:
                continue
            html_text = _read_html(response)
            if html_text is None:
                continue
            page = parse_login_page(html_text)
            server = response.headers.get("server")
            manufacturer = _detect_vendor(page.title, page.generator, server)
            if page.login_form is not None:
                self._base_url = base
                self._login_url = str(response.url)
                self._auth_challenge = None
                self.info = self._build_info(
                    base,
                    title=page.title,
                    manufacturer=manufacturer,
                    error=None,
                )
                return self.info
            if manufacturer is not None or _title_has_router_hint(page.title):
                self._base_url = base
                self._login_url = str(response.url)
                self._auth_challenge = None
                self.info = self._build_info(
                    base,
                    title=page.title,
                    manufacturer=manufacturer,
                    error=(
                        "Panel de administración detectado sin un formulario de inicio de "
                        "sesión compatible."
                    ),
                )
                return self.info
        return None

    async def authenticate(self, credentials: RouterCredentials) -> bool:
        self.auth_error = None
        self.credentials = credentials
        if credentials.base_url:
            normalized = _normalize_base_url(credentials.base_url)
            if normalized:
                self.base_url = normalized
        if not credentials.username and not credentials.password:
            self.auth_error = "Introduce las credenciales del router."
            self._expire_session()
            return False
        if self.info is None and await self.detect() is None:
            self.auth_error = (
                "No se detectó un panel de administración compatible en la puerta de enlace."
            )
            self._expire_session()
            return False
        if self._base_url is None:
            self.auth_error = "No se detectó un panel de administración compatible."
            self._expire_session()
            return False
        client = await self._get_client()
        client.cookies.clear()
        self._httpx_auth = None
        self._expire_session()
        if self._auth_challenge is not None:
            return await self._authenticate_http(client, credentials)
        return await self._authenticate_form(client, credentials)

    async def _authenticate_http(
        self,
        client: httpx.AsyncClient,
        credentials: RouterCredentials,
    ) -> bool:
        if not credentials.username:
            self.auth_error = "El router pide autenticación HTTP; introduce el usuario."
            return False
        url = self._login_url or self._base_url
        if url is None:
            self.auth_error = "No se detectó el panel de administración."
            return False
        scheme = self._auth_challenge or "basic"
        auth: Auth = (
            BasicAuth(credentials.username, credentials.password)
            if scheme == "basic"
            else DigestAuth(credentials.username, credentials.password)
        )
        response = await self._request(
            client,
            "GET",
            url,
            auth=auth,
            headers={"Accept": HTML_ACCEPT},
        )
        if response is None:
            self.auth_error = "No se pudo comunicar con el router."
            return False
        if response.status_code in (401, 403):
            self.auth_error = f"El router rechazó las credenciales (HTTP {response.status_code})."
            return False
        if response.status_code >= 400:
            self.auth_error = f"El router respondió HTTP {response.status_code}."
            return False
        self._httpx_auth = auth
        self._session.start(scheme)
        if self.info is not None:
            self.info.error = None
            if self.info.manufacturer is None or self.info.admin_title is None:
                html_text = _read_html(response)
                if html_text is not None:
                    page = parse_login_page(html_text)
                    self.info.admin_title = self.info.admin_title or page.title
                    self.info.manufacturer = self.info.manufacturer or _detect_vendor(
                        page.title,
                        page.generator,
                        response.headers.get("server"),
                    )
        return True

    async def _authenticate_form(
        self,
        client: httpx.AsyncClient,
        credentials: RouterCredentials,
    ) -> bool:
        login_url = self._login_url or self._base_url
        if login_url is None:
            self.auth_error = "No se detectó el formulario de acceso del router."
            return False
        page_response = await self._request(
            client,
            "GET",
            login_url,
            headers={"Accept": HTML_ACCEPT},
        )
        if page_response is None:
            self.auth_error = "No se pudo cargar el formulario de acceso del router."
            return False
        if page_response.status_code in (401, 403):
            self.auth_error = (
                f"El router rechazó el acceso (HTTP {page_response.status_code})."
            )
            return False
        if page_response.status_code >= 400:
            self.auth_error = f"El router respondió HTTP {page_response.status_code}."
            return False
        html_text = _read_html(page_response)
        if html_text is None:
            self.auth_error = "La página de acceso del router no es HTML compatible."
            return False
        page = parse_login_page(html_text)
        form = page.login_form
        if form is None:
            self.auth_error = "No se encontró el formulario de acceso del router."
            return False
        if form.method.lower() != "post":
            self.auth_error = (
                "El formulario de acceso no usa POST; no se envían credenciales por URL."
            )
            return False
        login_final = str(page_response.url)
        action = urljoin(login_final, form.action or "")
        parsed_action = urlparse(action)
        parsed_login = urlparse(login_final)
        if parsed_action.scheme not in ("http", "https") or not parsed_action.hostname:
            self.auth_error = "El formulario de acceso tiene una acción inválida."
            return False
        if (
            parsed_login.hostname is None
            or parsed_action.hostname.lower() != parsed_login.hostname.lower()
        ):
            self.auth_error = (
                "El formulario de acceso apunta a un host externo; no se envían credenciales."
            )
            return False
        if not _allowed_url(action):
            self.auth_error = "El formulario de acceso apunta a una dirección no permitida."
            return False
        data = dict(form.hidden_fields)
        if form.username_field is not None:
            data[form.username_field] = credentials.username
        data[form.password_field] = credentials.password
        origin = f"{parsed_login.scheme}://{parsed_login.netloc}"
        headers = {"Referer": login_final, "Origin": origin}
        response = await self._request(client, "POST", action, data=data, headers=headers)
        if response is None:
            self.auth_error = "No se pudo enviar el formulario de acceso del router."
            return False
        if response.status_code in (401, 403):
            self.auth_error = f"El router rechazó las credenciales (HTTP {response.status_code})."
            return False
        if response.status_code >= 400:
            self.auth_error = (
                f"El router respondió HTTP {response.status_code} al iniciar sesión."
            )
            return False
        if not await self._verify_session(client):
            self.auth_error = (
                "El router no confirmó el inicio de sesión (credenciales rechazadas o "
                "formulario no compatible)."
            )
            return False
        self._session.start("form")
        if self.info is not None:
            self.info.error = None
        return True

    async def _verify_session(self, client: httpx.AsyncClient) -> bool:
        url = self._login_url or self._base_url
        if url is None:
            return False
        response = await self._request(
            client,
            "GET",
            url,
            auth=self._httpx_auth,
            headers={"Accept": HTML_ACCEPT},
        )
        if response is None or response.status_code >= 400:
            return False
        if _response_has_login_form(response):
            return False
        self._session.touch()
        return True

    async def get_clients(self) -> list[RouterClient]:
        if self.info is None or self._base_url is None or not self._session.active:
            return []
        client = await self._get_client()
        if not await self._verify_session(client):
            self._expire_session()
            if not self.credentials.username and not self.credentials.password:
                self.info.error = "La sesión del router caducó; vuelve a conectar."
                return []
            if not await self.authenticate(self.credentials):
                self.info.error = (
                    "La sesión del router caducó y no se pudo volver a iniciar sesión."
                )
                return []
        self.info.supports_client_list = False
        self.info.error = (
            "Sesión iniciada, pero este router no expone una lista de clientes compatible. "
            "Usa la importación JSON/CSV o el modo presencia."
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
