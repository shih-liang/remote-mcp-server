import asyncio
import base64
import binascii
import hashlib
import hmac
import html
import json
import re
import secrets
import sqlite3
import time
from collections import deque
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Callable
from urllib.parse import parse_qsl, unquote_plus, urlencode, urlsplit, urlunsplit

import httpx
from mcp.server.auth.provider import AccessToken
from starlette.requests import ClientDisconnect, Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response

from oauth_clients import CHATGPT_CALLBACK, CHATGPT_CLIENT_ID, ClientRegistry, OAuthClient, RedirectRule, parse_redirect
from oauth_store import OAuthTokenStore

SCOPE = "workspace"
COOKIE = "mcp_consent"
CHALLENGE = re.compile(r"[A-Za-z0-9_-]{43}")
VERIFIER = re.compile(r"[A-Za-z0-9._~-]{43,128}")
MAX_RECORDS = 256
CONSENT_TTL_SECONDS = 600
PRIVATE_HEADERS = {
    "Cache-Control": "no-store",
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
    "Content-Security-Policy": "default-src 'none'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
}


@dataclass(frozen=True)
class Consent:
    client_id: str
    binding: bytes
    redirect: str
    challenge: str
    state: str | None
    expires: float


def oauth_error(error: str, status: int = 400, *, description: str = "", **headers: str) -> JSONResponse:
    body = {"error": error}
    if description:
        body["error_description"] = description
    return JSONResponse(body, status, headers={**PRIVATE_HEADERS, **headers})


def unique_fields(items: list[tuple[str, str]]) -> dict[str, str]:
    fields = dict(items)
    if len(fields) != len(items):
        raise ValueError("duplicate OAuth parameter")
    return fields


async def form_fields(request: Request) -> dict[str, str]:
    content_type = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
    if content_type != "application/x-www-form-urlencoded":
        raise ValueError("invalid form type")
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > 8192:
            raise ValueError("oversized OAuth form")
        body.extend(chunk)
    return unique_fields(parse_qsl(body.decode("utf-8"), keep_blank_values=True, max_num_fields=20, errors="strict"))


def secret_matches(actual: str, expected: str) -> bool:
    return hmac.compare_digest(actual.encode(), expected.encode())


async def check_chatgpt_metadata() -> tuple[bool, int]:
    # Fetch only OpenAI's fixed document, never a URL from an unrecognized client.
    async with asyncio.timeout(6), httpx.AsyncClient(trust_env=False, follow_redirects=False) as client:
        async with client.stream("GET", CHATGPT_CLIENT_ID, headers={"Accept": "application/json"}) as response:
            response.raise_for_status()
            if response.headers.get("content-type", "").split(";", 1)[0].strip().lower() != "application/json":
                return False, 15
            body = bytearray()
            async for chunk in response.aiter_bytes(chunk_size=4096):
                if len(body) + len(chunk) > 16_384:
                    return False, 15
                body.extend(chunk)
            cache_control = response.headers.get("cache-control", "")
            max_age = re.search(r'(?:^|,)\s*max-age="?([0-9]{1,9})"?\s*(?:,|$)', cache_control, re.I)
            age = response.headers.get("age", "0")
    data = json.loads(body)
    if not isinstance(data, dict):
        return False, 15
    redirects = data.get("redirect_uris")
    methods = data.get("token_endpoint_auth_methods_supported", [data.get("token_endpoint_auth_method")])
    name = data.get("client_name")
    if (data.get("client_id") != CHATGPT_CLIENT_ID or not isinstance(name, str) or not name.strip()
            or not isinstance(redirects, list) or not all(isinstance(uri, str) for uri in redirects)
            or CHATGPT_CALLBACK not in redirects or not isinstance(methods, list) or "none" not in methods):
        return False, 15
    remaining = int(max_age[1]) if max_age else 60
    if age.isascii() and age.isdecimal() and len(age) <= 9:
        remaining -= int(age)
    if re.search(r"(?:^|,)\s*(?:no-cache|no-store)\b", cache_control, re.I):
        remaining = 0
    return True, max(0, min(300, remaining))


def registration_name(uri: str) -> str | None:
    if uri == "https://claude.ai/api/mcp/auth_callback":
        return "Claude"
    if re.fullmatch(r"https://oauth-redirect\.googleusercontent\.com/r/user_bound_custom-mcp-[a-zA-Z0-9_-]{1,128}", uri):
        return "Gemini"
    return None


class OAuth:
    def __init__(
        self, issuer: str, pin: str, clients: ClientRegistry,
        access_ttl: int, refresh_ttl: int, token_database: Path,
        on_callback: "Callable[[], None] | None" = None,
        *, chatgpt_cimd: bool = False, provider_dcr: bool = False,
    ) -> None:
        self.provider_dcr = provider_dcr
        self.on_callback = on_callback
        self.origin = issuer.rstrip("/")
        self.issuer = f"{self.origin}/"
        self.resource = f"{self.origin}/mcp"
        self.pin = pin
        self.clients = clients
        self.chatgpt = (OAuthClient(CHATGPT_CLIENT_ID, "ChatGPT", None, (RedirectRule(CHATGPT_CALLBACK),))
                        if chatgpt_cimd else None)
        self.chatgpt_metadata_valid = False
        self.chatgpt_metadata_until = 0.0
        self.chatgpt_metadata_lock = asyncio.Lock()
        self.access_ttl = access_ttl
        self.refresh_ttl = refresh_ttl
        self.secure_cookie = issuer.startswith("https://")
        self.consents: dict[str, Consent] = {}
        self.codes: dict[str, Consent] = {}
        self.token_store = OAuthTokenStore(token_database)
        self.token_store.prune_bindings([self.binding(client) for client in self.registered_clients().values()])
        self.failed_pin_attempts: deque[float] = deque()

    def registered_clients(self) -> dict[str, OAuthClient]:
        clients = self.clients.read()
        if self.chatgpt is not None:
            clients[self.chatgpt.client_id] = self.chatgpt
        if self.provider_dcr:
            for cid, digest, uri in self.token_store.registrations(time.time()):
                name = registration_name(uri)
                if name and cid not in clients:
                    clients[cid] = OAuthClient(cid, name, digest, (RedirectRule(uri),), dynamic=True)
        return clients

    async def register(self, request: Request) -> JSONResponse:
        if request.headers.get("content-type", "").split(";")[0].strip().lower() != "application/json":
            return oauth_error("invalid_client_metadata")
        try:
            body = bytearray()
            async for chunk in request.stream():
                if len(body) + len(chunk) > 16384:
                    return oauth_error("invalid_client_metadata", 413)
                body.extend(chunk)
            data = json.loads(body)
            if not isinstance(data, dict):
                raise ValueError
        except (ValueError, RecursionError, ClientDisconnect):
            return oauth_error("invalid_client_metadata")
        uris = data.get("redirect_uris")
        if (not isinstance(uris, list) or len(uris) != 1 or not isinstance(uris[0], str)
                or not registration_name(uris[0])):
            return oauth_error("invalid_redirect_uri")
        method = data.get("token_endpoint_auth_method", "client_secret_basic")
        grants = data.get("grant_types", ["authorization_code", "refresh_token"])
        if (method not in ("none", "client_secret_basic", "client_secret_post")
                or data.get("response_types", ["code"]) != ["code"]
                or not isinstance(grants, list) or "authorization_code" not in grants
                or any(g not in ("authorization_code", "refresh_token") for g in grants)):
            return oauth_error("invalid_client_metadata")
        cid = "dcr-" + secrets.token_urlsafe(24)
        now = int(time.time())
        reply = dict(client_id=cid, client_id_issued_at=now, redirect_uris=uris, grant_types=grants,
                     response_types=["code"], token_endpoint_auth_method=method, scope=SCOPE)
        digest = None
        if method != "none":
            secret = secrets.token_urlsafe(32)
            digest = hashlib.sha256(secret.encode()).hexdigest()
            reply.update(client_secret=secret, client_secret_expires_at=0)
        if not self.token_store.register(cid, digest, uris[0], now):
            return oauth_error("temporarily_unavailable", 429)
        return JSONResponse(reply, 201, headers=PRIVATE_HEADERS)

    async def verify_chatgpt_metadata(self) -> bool:
        async with self.chatgpt_metadata_lock:
            if time.monotonic() >= self.chatgpt_metadata_until:
                try:
                    valid, ttl = await check_chatgpt_metadata()
                except (httpx.HTTPError, TimeoutError, ValueError, RecursionError):
                    valid, ttl = False, 15
                self.chatgpt_metadata_valid = valid
                self.chatgpt_metadata_until = time.monotonic() + ttl
            return self.chatgpt_metadata_valid

    def callback_seen(self) -> None:
        if self.on_callback is not None:
            self.on_callback()

    def binding(self, client: OAuthClient) -> bytes:
        return hashlib.sha256(json.dumps([self.resource, client.client_id, client.secret, self.pin]).encode()).digest()

    def prune(self, now: float) -> None:
        for records in (self.consents, self.codes):
            for key in [key for key, record in records.items() if record.expires <= now]:
                del records[key]

    async def verify_token(self, token: str) -> AccessToken | None:
        record = self.token_store.access(token, time.time())
        if record is None:
            return None
        binding, expires = record
        for client in self.registered_clients().values():
            if hmac.compare_digest(binding, self.binding(client)):
                return AccessToken(token=token, client_id=client.client_id, scopes=[SCOPE],
                                   expires_at=int(expires), resource=self.resource)
        return None

    async def metadata(self, _: Request) -> JSONResponse:
        return JSONResponse({
            "issuer": self.issuer,
            "authorization_endpoint": f"{self.origin}/authorize",
            **({"registration_endpoint": f"{self.origin}/register"} if self.provider_dcr else {}),
            "token_endpoint": f"{self.origin}/token",
            "response_types_supported": ["code"],
            "response_modes_supported": ["query"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post", "none"],
            "scopes_supported": [SCOPE],
            "authorization_response_iss_parameter_supported": True,
            **({"client_id_metadata_document_supported": True} if self.chatgpt is not None else {}),
        })

    async def protected_resource(self, _: Request) -> JSONResponse:
        return JSONResponse({
            "resource": self.resource,
            "authorization_servers": [self.issuer],
            "scopes_supported": [SCOPE],
            "bearer_methods_supported": ["header"],
        })

    async def authorize(self, request: Request) -> Response:
        if request.method == "GET":
            return await self.consent_page(request)
        try:
            form = await form_fields(request)
        except (ValueError, ClientDisconnect):
            return oauth_error("invalid_request", description="The approval form could not be read. Reconnect from the client.")
        flow = form.get("flow", "")
        origin = request.headers.get("origin")
        matching_cookie = bool(flow) and secret_matches(flow, request.cookies.get(COOKIE, ""))
        if origin not in (None, "null", self.origin) or not flow or not (origin == self.origin or matching_cookie):
            return oauth_error("invalid_request", description="The approval form could not be verified. Reconnect from the client in a browser.")
        now = time.time()
        self.prune(now)
        record = self.consents.get(flow)
        if record is None:
            return oauth_error("invalid_request", description="This approval page expired or was already used. Reconnect from the client.")
        client = self.registered_clients().get(record.client_id)
        if not client or record.binding != self.binding(client):
            return oauth_error("invalid_request", description="The OAuth client changed. Reconnect from the client.")
        if not client.accepts(record.redirect):
            if not self.token_store.remember_callback(client.client_id, record.redirect, now):
                return oauth_error("temporarily_unavailable", 503)
            self.callback_seen()
            return self.consent_form(client, flow, record.redirect, waiting=True, status=403)

        attempts = self.failed_pin_attempts
        while attempts and attempts[0] <= now - 60:
            attempts.popleft()
        if len(attempts) >= 8:
            return oauth_error("temporarily_unavailable", 429, **{"Retry-After": "60"})
        if not secret_matches(form.get("pin", ""), self.pin):
            attempts.append(now)
            return oauth_error("access_denied", 403)
        if len(self.codes) >= MAX_RECORDS:
            return oauth_error("temporarily_unavailable", 503)

        del self.consents[flow]
        code = secrets.token_urlsafe(32)
        self.codes[code] = replace(record, expires=now + 120)
        uri = urlsplit(record.redirect)
        values = {"code": code, "iss": self.issuer}
        if record.state is not None:
            values["state"] = record.state
        query = f"{uri.query}&" if uri.query else ""
        callback = urlunsplit(uri._replace(query=query + urlencode(values)))
        response = RedirectResponse(callback, status_code=303, headers=PRIVATE_HEADERS)
        if matching_cookie:
            response.delete_cookie(COOKIE, path="/authorize", secure=self.secure_cookie, httponly=True, samesite="lax")
        return response

    async def consent_page(self, request: Request) -> Response:
        if len(request.scope["query_string"]) > 8192:
            return oauth_error("invalid_request")
        try:
            fields = unique_fields(request.query_params.multi_items())
        except ValueError:
            return oauth_error("invalid_request")
        client = self.registered_clients().get(fields.get("client_id", ""))
        if client is None:
            return oauth_error("invalid_client")
        redirect = fields.get("redirect_uri", "")
        try:
            parse_redirect(redirect)
        except ValueError:
            return oauth_error("invalid_request")
        challenge = fields.get("code_challenge", "")
        if (
            fields.get("response_type") != "code"
            or fields.get("response_mode", "query") != "query"
            or fields.get("code_challenge_method") != "S256"
            or not CHALLENGE.fullmatch(challenge)
            or fields.get("resource", self.resource) != self.resource
        ):
            return oauth_error("invalid_request")
        if fields.get("scope", SCOPE).split() not in ([], [SCOPE]):
            return oauth_error("invalid_scope")
        waiting = not client.accepts(redirect)
        if client.dynamic and waiting:
            return oauth_error("invalid_request")
        if client is self.chatgpt:
            if waiting:
                return oauth_error("invalid_request", description="The ChatGPT callback must match its published URL.")
            if not await self.verify_chatgpt_metadata():
                return oauth_error("temporarily_unavailable", 503, description="ChatGPT's OAuth metadata could not be verified.")
        now = time.time()
        if waiting and not self.token_store.remember_callback(client.client_id, redirect, now):
            return oauth_error("temporarily_unavailable", 503)
        if waiting:
            self.callback_seen()
        self.prune(now)
        if len(self.consents) >= MAX_RECORDS:
            return oauth_error("temporarily_unavailable", 503)
        flow = secrets.token_urlsafe(32)
        self.consents[flow] = Consent(client.client_id, self.binding(client), redirect, challenge, fields.get("state"),
                                      now + CONSENT_TTL_SECONDS)
        return self.consent_form(client, flow, redirect, waiting=waiting)

    def consent_form(self, client: OAuthClient, flow: str, redirect: str, *, waiting: bool, status: int = 200) -> HTMLResponse:
        notice = (
            "<p>此回调地址尚未登记。请在本机打开「Arch MCP 管理」，在「审批」中批准此回调，然后在本页直接提交授权口令。</p>"
            if waiting else ""
        )
        page = f"""<!doctype html>
<html lang="zh"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>授权远程 MCP 客户端</title></head><body>
<main><h1>授权远程 MCP 客户端</h1>
<p>{html.escape(client.name)}（<code>{html.escape(client.client_id)}</code>）请求访问此服务器的共享文件夹。</p>
<p>回调地址 <code>{html.escape(redirect)}</code></p>
{notice}
<form method="post" action="/authorize">
  <input type="hidden" name="flow" value="{flow}">
  <label>授权口令 <input name="pin" type="password" required autofocus></label>
  <button type="submit">授权连接</button>
</form></main></body></html>"""
        callback = urlsplit(redirect)
        callback_origin = f"{callback.scheme}://{callback.netloc}" if callback.scheme == "https" else f"{callback.scheme}:"
        headers = {
            **PRIVATE_HEADERS,
            "Referrer-Policy": "same-origin",
            "Content-Security-Policy": (
                f"default-src 'none'; form-action 'self' {callback_origin}; base-uri 'none'; frame-ancestors 'none'"
            ),
        }
        response = HTMLResponse(page, status_code=status, headers=headers)
        response.set_cookie(COOKIE, flow, max_age=CONSENT_TTL_SECONDS, path="/authorize", secure=self.secure_cookie,
                            httponly=True, samesite="lax")
        return response

    def authenticate_client(self, request: Request, form: dict[str, str]) -> OAuthClient | None:
        client_id = form.get("client_id", "")
        secret = form.get("client_secret", "")
        authorization = request.headers.get("authorization")
        if authorization is not None:
            method, _, credentials = authorization.partition(" ")
            if method.lower() != "basic" or "client_secret" in form:
                return None
            try:
                raw = base64.b64decode(credentials, validate=True).decode("utf-8")
                basic_id, separator, basic_secret = raw.partition(":")
                client_id = unquote_plus(basic_id, errors="strict")
                secret = unquote_plus(basic_secret, errors="strict")
                if not separator or form.get("client_id", client_id) != client_id:
                    return None
            except (ValueError, binascii.Error):
                return None
        client = self.registered_clients().get(client_id)
        if client is None:
            return None
        if (client.dynamic or client is self.chatgpt) and ({"client_assertion", "client_assertion_type"} & form.keys()):
            return None
        if client.secret is None:
            return client if authorization is None and not secret else None
        if client.dynamic:
            secret = hashlib.sha256(secret.encode()).hexdigest()
        return client if secret_matches(secret, client.secret) else None

    async def exchange(self, request: Request) -> JSONResponse:
        try:
            form = await form_fields(request)
        except (ValueError, ClientDisconnect):
            return oauth_error("invalid_request")
        client = self.authenticate_client(request, form)
        if client is None:
            return oauth_error("invalid_client", 401, **{"WWW-Authenticate": 'Basic realm="MCP OAuth"'})
        if form.get("resource", self.resource) != self.resource:
            return oauth_error("invalid_target")
        now = time.time()
        self.prune(now)
        grant = form.get("grant_type")
        binding = self.binding(client)
        if grant == "authorization_code":
            code = form.get("code", "")
            record = self.codes.get(code)
            verifier = form.get("code_verifier", "")
            if (record is None or record.binding != binding or record.redirect != form.get("redirect_uri")
                    or not client.accepts(record.redirect) or not VERIFIER.fullmatch(verifier)):
                return oauth_error("invalid_grant")
            computed = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
            if not secret_matches(computed, record.challenge):
                return oauth_error("invalid_grant")
            refresh = secrets.token_urlsafe(48)
            refresh_expires = now + self.refresh_ttl
        elif grant == "refresh_token":
            refresh = form.get("refresh_token", "")
            refresh_expires = None
        else:
            return oauth_error("unsupported_grant_type")
        token = secrets.token_urlsafe(48)
        try:
            error = self.token_store.issue(binding, token, now + self.access_ttl, refresh, refresh_expires, now, client.client_id)
        except sqlite3.OperationalError:
            return oauth_error("temporarily_unavailable", 503)
        if error:
            return oauth_error(error, 503 if error == "temporarily_unavailable" else 400)
        if grant == "authorization_code":
            del self.codes[code]
        return JSONResponse({
            "access_token": token, "token_type": "Bearer", "expires_in": self.access_ttl,
            "refresh_token": refresh, "scope": SCOPE,
        }, headers=PRIVATE_HEADERS)
