import fcntl
import json
import os
import re
import secrets
import stat
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import SplitResult, parse_qsl, urlsplit

CLIENT_ID = re.compile(r"[A-Za-z0-9._~-]{1,128}")
CHATGPT_CLIENT_ID = "https://chatgpt.com/oauth/client.json"
CHATGPT_CALLBACK = "https://chatgpt.com/connector_platform_oauth_redirect"
LOOPBACK = {"localhost", "127.0.0.1", "::1"}
NATIVE_SCHEME = re.compile(r"[a-z][a-z0-9-]*(?:\.[a-z0-9][a-z0-9-]*)+")
NATIVE_ALIASES = {"vscode", "vscode-insiders", "cursor", "windsurf", "zed"}
MAX_CALLBACK_LENGTH = 2048
MAX_CLIENTS = 24
MAX_CALLBACKS = 32


def parse_redirect(uri: str) -> SplitResult:
    if not isinstance(uri, str) or not 1 <= len(uri) <= MAX_CALLBACK_LENGTH or re.search(r"[^!-~]|[\\#]", uri):
        raise ValueError("Use a complete OAuth callback URL without spaces or a fragment.")
    url = urlsplit(uri)
    if url.username is not None or url.password is not None or url.port == 0:
        raise ValueError("Invalid OAuth callback authority.")
    if url.scheme == "https":
        if not url.hostname:
            raise ValueError("An HTTPS callback requires a host.")
    elif url.scheme == "http":
        if url.hostname not in LOOPBACK:
            raise ValueError("HTTP callbacks are allowed only on loopback.")
    elif not ((NATIVE_SCHEME.fullmatch(url.scheme) or url.scheme in NATIVE_ALIASES)
              and (url.netloc or url.path.startswith("/"))):
        raise ValueError("Use HTTPS, loopback HTTP, or an application-specific native URI.")
    if url.netloc and not re.fullmatch(r"(?:[a-zA-Z0-9.-]+|\[[a-fA-F0-9:.]+\])(?::[0-9]+)?", url.netloc):
        raise ValueError("Invalid OAuth callback host or port.")
    if {key for key, _ in parse_qsl(url.query, keep_blank_values=True)} & {"code", "state", "error", "iss", "error_description"}:
        raise ValueError("The callback contains a reserved OAuth response parameter.")
    return url


@dataclass(frozen=True)
class RedirectRule:
    uri: str
    any_port: bool = False

    def __post_init__(self) -> None:
        url = parse_redirect(self.uri)
        if type(self.any_port) is not bool or (self.any_port and (url.scheme != "http" or url.hostname not in LOOPBACK)):
            raise ValueError("Variable ports are available only for loopback HTTP callbacks.")

    def matches(self, uri: str) -> bool:
        if self.uri == uri:
            return True
        if not self.any_port:
            return False
        candidate = parse_redirect(uri)
        registered = urlsplit(self.uri)
        return (
            candidate.scheme == registered.scheme and candidate.hostname == registered.hostname
            and candidate.port is not None and candidate.path == registered.path
            and candidate.query == registered.query
        )


@dataclass(frozen=True)
class OAuthClient:
    client_id: str
    name: str
    secret: str | None = field(repr=False)
    redirects: tuple[RedirectRule, ...] = ()

    dynamic: bool = False

    def __post_init__(self) -> None:
        if (self.client_id != CHATGPT_CLIENT_ID and not CLIENT_ID.fullmatch(self.client_id)
                or not isinstance(self.name, str) or not 1 <= len(self.name) <= 120):
            raise ValueError("Invalid OAuth client ID or name.")
        if self.secret is not None and (not isinstance(self.secret, str) or not 24 <= len(self.secret) <= 256):
            raise ValueError("Invalid OAuth client secret.")
        if len(self.redirects) > MAX_CALLBACKS or len({rule.uri for rule in self.redirects}) != len(self.redirects):
            raise ValueError("Too many or duplicate callback addresses.")

    def accepts(self, uri: str) -> bool:
        return any(rule.matches(uri) for rule in self.redirects)


class ClientRegistry:
    def __init__(self, path: Path, default: OAuthClient) -> None:
        self.path = path
        self.default = default

    def read(self) -> dict[str, OAuthClient]:
        try:
            fd = os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            return {self.default.client_id: self.default}
        with os.fdopen(fd, "rb") as handle:
            info = os.fstat(handle.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                    or info.st_nlink != 1 or info.st_mode & 0o077):
                raise ValueError("The OAuth client registry must be a private regular file.")
            raw = handle.read(131073)
        if len(raw) > 131072:
            raise ValueError("The OAuth client registry is too large.")
        entries = json.loads(raw)
        if not isinstance(entries, dict) or len(entries) > MAX_CLIENTS:
            raise ValueError("Invalid OAuth client registry.")
        clients = {self.default.client_id: self.default}
        for client_id, item in entries.items():
            if not CLIENT_ID.fullmatch(client_id) or not isinstance(item, dict) or set(item) - {"name", "secret", "redirects"}:
                raise ValueError("Invalid OAuth client registration.")
            redirects = item.get("redirects")
            if not isinstance(redirects, list) or len(redirects) > MAX_CALLBACKS:
                raise ValueError("Invalid OAuth callback list.")
            rules = []
            for item_rule in redirects:
                if not isinstance(item_rule, dict) or set(item_rule) - {"uri", "any_port"} or "uri" not in item_rule:
                    raise ValueError("Invalid OAuth callback entry.")
                rules.append(RedirectRule(item_rule["uri"], item_rule.get("any_port", False)))
            default = client_id == self.default.client_id
            if not default and "secret" not in item:
                raise ValueError("OAuth client type is missing.")
            clients[client_id] = OAuthClient(
                client_id, item.get("name", self.default.name if default else client_id),
                self.default.secret if default else item["secret"], tuple(rules),
            )
        if len(clients) > MAX_CLIENTS:
            raise ValueError("Too many OAuth clients are registered.")
        return clients

    def update(self, expected: OAuthClient | None, client: OAuthClient | None) -> None:
        if expected is None and client is None:
            raise ValueError("Missing OAuth client.")
        client_id = (client or expected).client_id
        if (not CLIENT_ID.fullmatch(client_id) or expected is not None and expected.client_id != client_id
                or client is None and client_id == self.default.client_id):
            raise ValueError("The existing client ID must stay fixed.")
        lock = os.open(self.path.with_suffix(".lock"), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        with os.fdopen(lock, "rb") as handle:
            fcntl.flock(handle, fcntl.LOCK_EX)
            clients = self.read()
            if clients.get(client_id) != expected:
                raise ValueError("This OAuth client changed elsewhere. Reload before saving.")
            if client is None:
                del clients[client_id]
            else:
                clients[client_id] = client
            if len(clients) > MAX_CLIENTS:
                raise ValueError(f"At most {MAX_CLIENTS} OAuth clients can be registered.")
            entries = {}
            for current in clients.values():
                if current == self.default:
                    continue
                entry = {"name": current.name, "redirects": [
                    {"uri": rule.uri, "any_port": rule.any_port} for rule in current.redirects
                ]}
                if current.client_id != self.default.client_id:
                    entry["secret"] = current.secret
                entries[current.client_id] = entry
            encoded = (json.dumps(entries, ensure_ascii=False, indent=2) + "\n").encode()
            if len(encoded) > 131072:
                raise ValueError("The OAuth client registry is too large.")
            fd, staged = tempfile.mkstemp(prefix=".oauth-clients.", dir=self.path.parent)
            try:
                with os.fdopen(fd, "wb") as output:
                    output.write(encoded)
                    output.flush()
                    os.fsync(output.fileno())
                os.replace(staged, self.path)
            finally:
                Path(staged).unlink(missing_ok=True)

    def add(self, name: str, public: bool) -> OAuthClient:
        client = OAuthClient("arch-client-" + secrets.token_hex(8), name, None if public else secrets.token_urlsafe(40))
        self.update(None, client)
        return client
