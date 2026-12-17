import sys
import argparse
import asyncio
import hashlib
import json
import logging
import os
import re
import socket
import stat
import subprocess
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal
from urllib.parse import SplitResult, urlsplit

import uvicorn
from mcp.server.auth.settings import AuthSettings
from mcp.server.fastmcp import FastMCP
from mcp.server.fastmcp.exceptions import ToolError
from mcp.server.transport_security import TransportSecuritySettings
from starlette.applications import Starlette
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse

from approvals import Approval, ApprovalBroker
from oauth import SCOPE, OAuth
from oauth_clients import ClientRegistry, OAuthClient, RedirectRule
from policy_guard import (
    Decision, Denied, Policy, SandboxProfile, grant_permission, migrate_policy, remember_scope, scope_text,
    tool_parts,
)
from workspace import TRUNCATED, Workspace, shared_folder_problem, validate_shared_folder

SOURCE = Path(__file__).resolve().parent
MAX_WRITE_BYTES = 65_536
MAX_QUEUED_CALLS = 4
HTTP_CONCURRENCY_HEADROOM = 32
LOG = logging.getLogger("arch-remote-mcp")
TOOL_LABELS = {"list_files": "列出目录", "read_file": "读取文件", "write_file": "写入文件", "run_shell": "运行命令"}


def config_directory() -> Path:
    configured = Path(os.environ.get("XDG_CONFIG_HOME", ""))
    base = configured if configured.is_absolute() else Path.home() / ".config"
    return base.resolve() / "arch-remote-mcp"


def runtime_directory() -> Path:
    configured = Path(os.environ.get("XDG_RUNTIME_DIR", ""))
    if sys.platform == "darwin" and not configured.is_absolute():
        return config_directory() / "run"
    base = configured if configured.is_absolute() else Path(f"/run/user/{os.getuid()}")
    return base / "arch-remote-mcp"


def admin_socket_path() -> Path:
    return runtime_directory() / "admin.sock"


def integer_env(name: str, default: int, low: int, high: int) -> int:
    try:
        value = int(os.environ.get(name, default))
    except ValueError:
        raise ValueError(f"{name} must be an integer.") from None
    if not low <= value <= high:
        raise ValueError(f"{name} must be between {low} and {high}.")
    return value


def configured_secret(name: str) -> str:
    value = os.environ.get(name, "")
    if not 24 <= len(value) <= 256 or value.startswith("replace-with-"):
        raise ValueError(f"Set {name} to a separately generated random secret of at least 24 characters.")
    return value


def validate_url(raw: str) -> SplitResult:
    if any(ord(char) <= 32 or ord(char) == 127 for char in raw) or "\\" in raw or "#" in raw:
        raise ValueError("Invalid OAuth URL.")
    url = urlsplit(raw)
    if (
        not url.hostname or "@" in url.netloc or url.port == 0
        or url.scheme not in ("http", "https")
        or (url.scheme == "http" and url.hostname not in ("localhost", "127.0.0.1"))
        or not re.fullmatch(r"[a-zA-Z0-9.-]+", url.hostname)
    ):
        raise ValueError("OAuth URLs require HTTPS, or HTTP on localhost/127.0.0.1 for testing.")
    return url


@dataclass(frozen=True)
class Settings:
    issuer: str
    client_id: str
    client_secret: str = field(repr=False)
    pin: str = field(repr=False)
    redirects: tuple[str, ...]
    state_dir: Path
    policy: Path
    port: int = 8080
    admin_port: int = 8081
    max_concurrent: int = 2
    max_output: int = 16_000
    token_ttl: int = 3600
    refresh_ttl: int = 604_800
    config: Path = field(default_factory=config_directory)
    runtime: Path = field(default_factory=runtime_directory)
    legacy_workspace: Path | None = None
    provider_dcr: bool = False
    chatgpt_cimd: bool = False

    @property
    def protected_paths(self) -> tuple[Path, ...]:
        return (SOURCE, self.config, self.state_dir, self.policy, self.runtime)

    @property
    def client_registry(self) -> ClientRegistry:
        default = OAuthClient(self.client_id, "默认客户端", self.client_secret,
                              tuple(RedirectRule(redirect) for redirect in self.redirects))
        return ClientRegistry(self.config / "oauth-clients.json", default)

    @property
    def admin_origin(self) -> str:
        return f"http://127.0.0.1:{self.admin_port}"

    @classmethod
    def from_environment(cls) -> "Settings":
        port = integer_env("PORT", 8080, 1024, 65535)
        admin_port = integer_env("ADMIN_PORT", 8081, 1024, 65535)
        if admin_port == port:
            raise ValueError("ADMIN_PORT must differ from PORT.")
        issuer = os.environ.get("PUBLIC_BASE_URL", f"http://127.0.0.1:{port}").rstrip("/")
        url = validate_url(issuer)
        if url.path or "?" in issuer or url.netloc != url.netloc.lower():
            raise ValueError("PUBLIC_BASE_URL must be a lowercase origin without a path or query.")
        if url.port == (443 if url.scheme == "https" else 80):
            issuer = f"{url.scheme}://{url.hostname}"
        client_id = os.environ.get("OAUTH_CLIENT_ID", "arch-remote-mcp")
        if not re.fullmatch(r"[a-zA-Z0-9._~-]{1,128}", client_id):
            raise ValueError("Invalid OAUTH_CLIENT_ID.")
        secret = configured_secret("OAUTH_CLIENT_SECRET")
        pin = configured_secret("ADMIN_PIN")
        if pin == secret:
            raise ValueError("ADMIN_PIN and OAUTH_CLIENT_SECRET must be different.")

        redirects = tuple(os.environ.get("OAUTH_REDIRECT_URIS", "").split())
        for redirect in redirects:
            RedirectRule(redirect)

        state_home = Path(os.environ.get("XDG_STATE_HOME", Path.home() / ".local/state"))
        state = Path(os.environ.get("STATE_DIR", state_home / "arch-remote-mcp")).expanduser().resolve()
        config = config_directory()
        policy = Path(os.environ.get("POLICY_PATH", config / "policy.json")).expanduser().resolve()
        # Only used once, to keep the old default workspace when an old policy is upgraded.
        legacy = Path(os.environ.get("WORKSPACE_DIR", Path.home() / "mcp-workspace")).expanduser().resolve()
        return cls(
            issuer, client_id, secret, pin, redirects, state, policy,
            port=port, admin_port=admin_port,
            max_concurrent=integer_env("MAX_CONCURRENT", 2, 1, 128),
            max_output=integer_env("MAX_OUTPUT_CHARS", 16_000, 128, 64_000),
            token_ttl=integer_env("TOKEN_TTL_SECONDS", 3600, 60, 86400),
            refresh_ttl=integer_env("REFRESH_TTL_SECONDS", 604_800, 60, 2_592_000),
            provider_dcr=bool(integer_env("PROVIDER_DCR", 0, 0, 1)),
            config=config, legacy_workspace=legacy, chatgpt_cimd=bool(integer_env("CHATGPT_CIMD", 0, 0, 1)),
        )


class Audit:
    def __init__(self, directory: Path, filename: str = "audit.jsonl") -> None:
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        details = directory.stat()
        if details.st_uid != os.getuid() or details.st_mode & 0o077:
            raise ValueError("STATE_DIR must belong to the service user and have mode 0700.")
        self.path = directory / filename

    @staticmethod
    def check_file(fd: int) -> None:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or info.st_uid != os.getuid() or info.st_mode & 0o077):
            raise OSError("Audit log must be a private regular file.")

    def record(self, tool: str, status: str, detail: dict) -> None:
        record = {"ts": datetime.now(timezone.utc).isoformat(), "tool": tool, "status": status, **detail}
        data = (json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n").encode()
        fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        try:
            self.check_file(fd)
            if os.write(fd, data) != len(data):
                raise OSError("Short audit log write.")
        finally:
            os.close(fd)

    def tail(self, limit: int) -> list[dict]:
        try:
            fd = os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            return []
        with os.fdopen(fd, "rb") as handle:
            self.check_file(fd)
            size = handle.seek(0, os.SEEK_END)
            handle.seek(max(0, size - 512 * 1024))
            lines = handle.read().splitlines()
        records = []
        for line in reversed(lines[1:] if size > 512 * 1024 else lines):
            try:
                records.append(json.loads(line))
            except ValueError:
                continue
            if len(records) >= limit:
                break
        return records


def sandbox_summary(profile: SandboxProfile, readonly: bool) -> str:
    mode = "只读" if readonly or profile.mount == "readonly" else "读写"
    if sys.platform == "darwin":
        return f"macOS Seatbelt · {mode} · 独立临时目录"
    devices = "附加 DRM 渲染节点" if profile.devices == "render" else "基础设备"
    env = "、".join(profile.environment) or "无"
    return f"{mode} · /proc {'可见' if profile.proc else '隐藏'} · /tmp {profile.tmp_mib} MiB · {devices} · 额外变量 {env}"


class WorkspaceTools:
    def __init__(self, settings: Settings, broker: ApprovalBroker) -> None:
        self.settings = settings
        self.broker = broker
        self.audit = Audit(settings.state_dir)
        self.shell_approvals = Audit(settings.state_dir, "shell-approvals.jsonl")
        self.slots = asyncio.Semaphore(settings.max_concurrent)
        self.active = 0

    def policy_changed(self) -> None:
        self.broker.publish("policy")

    async def authorize(
        self, tool: str, approval: Approval, detail: dict, parts: tuple[str, ...], command: str | None,
    ) -> tuple[Policy, Decision, SandboxProfile | None]:
        policy = Policy.load(self.settings.policy)
        root = policy.folder_root(parts)
        if parts and root is None:
            names = ", ".join(policy.visible_folders()) or "(none)"
            raise Denied(f"Unknown shared folder {parts[0]!r}. Shared folders: {names}.")
        decision = policy.decide(tool, command, parts)
        if decision.action == "deny":
            raise Denied(decision.reason)
        if root is not None:
            try:
                validate_shared_folder(root, self.settings.protected_paths)
            except Denied as exc:
                raise Denied(f"Shared folder {parts[0]!r} is unavailable: {exc}") from None
        profile = policy.sandbox_profile(parts) if command is not None else None
        if profile is not None:
            detail["network"] = profile.network
            if profile.active_ssh_target:
                detail["ssh_target"] = profile.active_ssh_target
        if decision.action == "ask":
            if root is not None:
                approval.fields.insert(1, ("宿主路径", str(root.joinpath(*parts[1:]))))
            if profile is not None:
                approval.fields.append(("沙盒", sandbox_summary(profile, decision.readonly)))
                network = "Docker 桥接网络" if sys.platform == "darwin" else "使用本机网络"
                approval.fields.append(("网络", network if profile.network == "host" else "离线"))
                if profile.host_passwd:
                    approval.fields.append(("只读挂载", "/etc/passwd"))
                if profile.active_ssh_target:
                    approval.fields.append(("SSH 目标", profile.active_ssh_target))
            scope, permission = remember_scope(tool, parts)
            if parts:
                label = {"read": "读取", "write": "写入", "shell": "运行 Shell"}[permission]
                approval.remember = f"把「{scope}」及其子目录的{label}权限设为允许"
            try:
                await self.confirm(policy, approval, detail, scope, permission)
            finally:
                if profile is not None and approval.outcome is not None:
                    self.shell_approvals.record(tool, approval.outcome, approval.to_json())
        return policy, decision, profile

    async def confirm(self, policy: Policy, approval: Approval, detail: dict, scope: str, permission: str) -> None:
        self.audit.record(approval.tool, "approval_requested", detail)
        outcome = await self.broker.request(policy, approval)
        detail["decided_by"] = approval.decided_by
        if outcome == "deny":
            reason = {"timeout": "timed out", "cancelled": "was cancelled"}.get(approval.decided_by or "", "was declined")
            raise Denied(f"This action requires local approval. The approval request {reason}.")
        try:
            if Policy.load(self.settings.policy) != policy:
                raise Denied("Local policy changed during approval.")
            if outcome == "remember":
                grant_permission(self.settings.policy, scope, permission, expected=policy)
                detail["remembered"] = f"{scope}:{permission}"
                self.policy_changed()
        except (OSError, Denied):
            detail["decided_by"] = approval.decided_by = "policy_changed"
            approval.outcome = "deny"
            self.broker.publish("approvals")
            raise Denied("Local policy changed during approval or could not be saved.") from None
        self.audit.record(approval.tool, "approved", detail)

    async def call(
        self, tool: str, value: str, *, content: str = "", timeout: int | None = None,
        subdir: str = ".", client: str | None = None,
    ) -> str:
        detail: dict = {}
        if client:
            detail["client"] = client
        if self.active >= self.settings.max_concurrent + MAX_QUEUED_CALLS:
            raise ToolError("The server is busy. Retry shortly.")
        self.active += 1
        try:
            async with self.slots:
                return await self.execute(tool, value, content, timeout, subdir, detail)
        except (Denied, TimeoutError, OSError, UnicodeError) as exc:
            try:
                self.audit.record(tool, "denied" if isinstance(exc, Denied) else "error", detail)
            except OSError:
                LOG.error("Unable to append workspace audit record.", exc_info=True)
            if isinstance(exc, Denied):
                message = str(exc)
            elif isinstance(exc, TimeoutError):
                message = "Command exceeded its timeout and was terminated."
            elif isinstance(exc, FileNotFoundError):
                message = "The path or a required executable was not found."
            elif isinstance(exc, NotADirectoryError):
                message = "A path component is not a directory."
            elif isinstance(exc, IsADirectoryError):
                message = "The path is a directory."
            else:
                message = "Operation failed. Check the server's permissions and configuration."
            raise ToolError(message) from None
        except asyncio.CancelledError:
            try:
                self.audit.record(tool, "cancelled", detail)
            except OSError:
                LOG.error("Unable to append cancellation to the audit log.", exc_info=True)
            raise
        finally:
            self.active -= 1
            self.broker.publish("activity")

    async def execute(
        self, tool: str, value: str, content: str, timeout: int | None, subdir: str, detail: dict,
    ) -> str:
        data = b""
        requested = subdir if tool == "run_shell" else value
        routing = Policy.load(self.settings.policy)
        if requested.startswith("/"):
            path = Path(requested)
            if ".." in path.parts or chr(0) in requested or len(requested.encode()) > 4096:
                raise Denied("Invalid absolute path.")
            for alias, folder in routing.folders.items():
                if path.is_relative_to(folder):
                    parts = (alias, *path.relative_to(folder).parts)
                    break
            else:
                raise Denied("Path is outside the configured shared folders.")
        else:
            parts = tool_parts(requested)
        explicit = requested == "@folders" or requested.startswith("@folders/")
        if routing.legacy_workspace_alias and not explicit and (
            (parts and parts[0] not in routing.folders) or (not parts and tool == "run_shell")
        ):
            parts = (routing.legacy_workspace_alias, *parts)
        if tool == "run_shell":
            if not value.strip() or "\x00" in value:
                raise Denied("Command must be non-empty and cannot contain null bytes.")
            if timeout is not None and not 1 <= timeout <= 120:
                raise Denied("Timeout must be between 1 and 120 seconds.")
            command = value
            detail["subdir"] = scope_text(parts)
            detail["command_sha256"] = hashlib.sha256(command.encode()).hexdigest()
            deadline = f"{timeout} 秒" if timeout is not None else "无服务端时限"
            approval = Approval(tool, "远程客户端请求在沙盒中运行命令",
                                [("目录", detail["subdir"]), ("SHA-256", detail["command_sha256"]),
                                 ("执行时限", deadline)],
                                body=command, client=detail.get("client"))
        else:
            command = None
            if not parts and tool != "list_files":
                raise Denied("A file path is required, starting with a shared folder name.")
            detail["path"] = scope_text(parts)
            approval = Approval(tool, f"远程客户端请求{TOOL_LABELS[tool]}", [("路径", detail["path"])],
                                client=detail.get("client"))
            if tool == "write_file":
                data = content.encode()
                if len(data) > MAX_WRITE_BYTES:
                    raise Denied(f"Write exceeds the {MAX_WRITE_BYTES}-byte limit.")
                fingerprint = hashlib.sha256(data).hexdigest()
                detail.update(bytes=len(data), content_sha256=fingerprint)
                approval.fields.extend((("大小", f"{len(data)} 字节"), ("SHA-256", fingerprint)))
                preview = content[:2000]
                approval.body = preview + ("\n[预览已截断]" if len(preview) < len(content) else "")
        if approval.client:
            approval.fields.append(("客户端", approval.client))

        policy, decision, profile = await self.authorize(tool, approval, detail, parts, command)
        if policy.folders != routing.folders:
            raise Denied("Shared folders changed during this request.")
        if profile is not None:
            detail["readonly"] = decision.readonly or profile.mount == "readonly"
            detail["devices"] = profile.devices
        self.audit.record(tool, "started", detail)
        if not parts:
            names = policy.visible_folders()
            legacy = policy.legacy_workspace_alias
            if explicit and legacy:
                names = [name for name in names if name != legacy]
            entries = [f"{name}/" for name in names]
            if legacy in names and not explicit:
                entries.append("@folders/")
                if policy.file_action("list_files", (legacy,)) == "allow":
                    legacy_root = policy.folders[legacy]
                    if not shared_folder_problem(legacy_root, self.settings.protected_paths):
                        listing = Workspace(legacy_root, self.settings.max_output, legacy).list_files((), policy)
                        if listing != "(empty directory)":
                            entries.append(listing)
            result = "\n".join(entries) or "(no shared folders)"
        else:
            root = policy.folder_root(parts)
            assert root is not None
            target = Workspace(root, self.settings.max_output, parts[0], self.settings.config / "ssh")
            inner = parts[1:]
            if tool == "list_files":
                result = target.list_files(inner, policy)
            elif tool == "read_file":
                result = target.read_file(inner)
            elif tool == "write_file":
                result = target.write_file(inner, data)
            else:
                assert command is not None and profile is not None
                argv = decision.argv
                binary = argv[0] if argv else "bash"
                base = "/bin" if sys.platform == "darwin" and binary in {"bash", "ls", "date", "pwd"} else "/usr/bin"
                args = argv[1:] if argv else ["--noprofile", "--norc", "-c", command]
                executable = [f"{base}/{binary}", *args]
                code, stdout, stderr, truncated = await target.sandboxed(
                    executable, timeout, readonly=decision.readonly, parts=inner, profile=profile,
                )
                detail["exit_code"] = code
                result = f"exit_code: {code}\n--- stdout ---\n{stdout.decode(errors='replace')}\n--- stderr ---\n{stderr.decode(errors='replace')}"
                if truncated:
                    result += TRUNCATED
        self.audit.record(tool, "finished", detail)
        return result


def current_client() -> str | None:
    try:
        from mcp.server.auth.middleware.auth_context import get_access_token
    except ImportError:
        return None
    token = get_access_token()
    return token.client_id if token else None


class Service:
    """Public MCP app, local admin app and the shared state between them."""

    def __init__(self, settings: Settings) -> None:
        settings.config.mkdir(mode=0o700, parents=True, exist_ok=True)
        config_info = settings.config.lstat()
        if not stat.S_ISDIR(config_info.st_mode) or config_info.st_uid != os.getuid() or config_info.st_mode & 0o077:
            raise ValueError("The MCP configuration directory must be a private directory owned by the service user.")
        self.settings = settings
        self.migration_notes = migrate_policy(
            settings.policy, settings.legacy_workspace, protected=settings.protected_paths,
        ) or []
        for note in self.migration_notes:
            LOG.warning("%s", note)
        self.broker = ApprovalBroker()
        self.tools = WorkspaceTools(settings, self.broker)
        self.oauth = OAuth(settings.issuer, settings.pin, settings.client_registry, settings.token_ttl,
                           settings.refresh_ttl, settings.state_dir / "oauth.sqlite3",
                           on_callback=self.callback_seen, chatgpt_cimd=settings.chatgpt_cimd,
                           provider_dcr=settings.provider_dcr)
        self.public = self.create_public_app()
        from admin import Admin

        self.admin = Admin(self)

    def callback_seen(self) -> None:
        self.broker.publish("oauth")
        self.broker.notify()

    def create_public_app(self) -> Starlette:
        settings, tools, oauth = self.settings, self.tools, self.oauth
        public = urlsplit(settings.issuer)
        assert public.hostname is not None
        local = [f"127.0.0.1:{settings.port}", f"localhost:{settings.port}", "127.0.0.1", "localhost"]
        mcp = FastMCP(
            "arch-remote-mcp",
            instructions=(
                "Access folders that the owner shared from this machine. Call list_files() to see the shared "
                "folder names. Use a shared absolute path or folder alias, e.g. 'notes/todo.md'. run_shell needs "
                "subdir set to a shared folder (or a directory inside one); it keeps its host path in the shell "
                "sandbox. Shell networking is offline by default and can be enabled by the owner for a location. "
                "Files and shell commands use the same shared folders. Some calls need local approval."
            ),
            stateless_http=True, json_response=True, max_request_body_size=524_288,
            token_verifier=oauth,
            auth=AuthSettings(issuer_url=settings.issuer, resource_server_url=oauth.resource,
                              required_scopes=[SCOPE], validate_token_resource=True),
            transport_security=TransportSecuritySettings(
                allowed_hosts=list({public.netloc, public.hostname, *local}), allowed_origins=[settings.issuer],
            ),
        )

        @mcp.tool()
        async def list_files(subdir: str = ".") -> str:
            """List a directory. Use '.' to list the shared folder names, or 'folder/sub' to list inside one."""
            return await tools.call("list_files", subdir, client=current_client())

        @mcp.tool()
        async def read_file(path: str) -> str:
            """Read a UTF-8 text file. Use a shared absolute path or alias."""
            return await tools.call("read_file", path, client=current_client())

        @mcp.tool()
        async def write_file(path: str, content: str) -> str:
            """Create or replace a UTF-8 file (max 64 KiB). Use a shared absolute path or alias."""
            return await tools.call("write_file", path, content=content, client=current_client())

        @mcp.tool()
        async def run_shell(command: str, subdir: str = ".", timeout: int | Literal[""] | None = None) -> str:
            """Run Bash in the selected directory at its original path. Omit timeout or leave it empty for no server-side limit. Set 1–120 seconds to limit execution."""
            return await tools.call(
                "run_shell", command, timeout=None if timeout == "" else timeout,
                subdir=subdir, client=current_client(),
            )

        @mcp.custom_route("/healthz", methods=["GET"])
        async def health(_: Request) -> JSONResponse:
            return JSONResponse({"status": "ok"})

        mcp.custom_route("/.well-known/oauth-protected-resource", methods=["GET"])(oauth.protected_resource)
        mcp.custom_route("/.well-known/oauth-authorization-server", methods=["GET"])(oauth.metadata)
        mcp.custom_route("/authorize", methods=["GET", "POST"])(oauth.authorize)
        if settings.provider_dcr:
            mcp.custom_route("/register", methods=["POST"])(oauth.register)
        mcp.custom_route("/token", methods=["POST"])(oauth.exchange)
        app = mcp.streamable_http_app()
        app.add_middleware(TrustedHostMiddleware, allowed_hosts=[public.hostname, "127.0.0.1", "localhost"],
                           www_redirect=False)
        return app

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] == "lifespan":
            await self.public(scope, receive, send)
            return
        server = scope.get("server")
        if server and server[1] == self.settings.admin_port:
            await self.admin.app(scope, receive, send)
        else:
            await self.public(scope, receive, send)


def create_app(settings: Settings) -> Service:
    return Service(settings)


async def serve(service: Service) -> None:
    from contextlib import ExitStack

    settings = service.settings
    with ExitStack() as cleanup:
        sockets = []
        for port in (settings.port, settings.admin_port):
            sock = cleanup.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("127.0.0.1", port))
            sock.listen(128)
            sockets.append(sock)
        unix = bind_admin_socket(settings, cleanup)
        async with await asyncio.start_unix_server(service.admin.issue_over_socket, sock=unix, limit=1024):
            LOG.info("MCP endpoint %s/mcp · admin UI %s · MAX_CONCURRENT=%d",
                     settings.issuer, settings.admin_origin, settings.max_concurrent)
            http_limit = max(64, settings.max_concurrent + MAX_QUEUED_CALLS + HTTP_CONCURRENCY_HEADROOM)
            config = uvicorn.Config(service, access_log=False, proxy_headers=False, limit_concurrency=http_limit,
                                    timeout_graceful_shutdown=3, lifespan="on")
            await uvicorn.Server(config).serve(sockets=sockets)


def bind_admin_socket(settings: Settings, cleanup) -> socket.socket:
    runtime = settings.runtime
    runtime.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = runtime.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError(f"{runtime} must be a private directory owned by the service user.")
    path = runtime / "admin.sock"
    try:
        if not stat.S_ISSOCK(path.lstat().st_mode):
            raise ValueError(f"{path} exists and is not a socket.")
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as probe:
            try:
                probe.connect(str(path))
            except ConnectionRefusedError:
                path.unlink()
            else:
                raise ValueError("A local management listener is already running.")
    except FileNotFoundError:
        pass
    unix = cleanup.enter_context(socket.socket(socket.AF_UNIX, socket.SOCK_STREAM))
    unix.bind(str(path))
    cleanup.callback(path.unlink, missing_ok=True)
    os.chmod(path, 0o600)
    unix.listen(16)
    return unix


async def check_sandbox() -> None:
    from tempfile import TemporaryDirectory

    if sys.platform == "darwin":
        from macos_support import probe
        await probe()
        return
    with TemporaryDirectory(prefix="mcp-sandbox-") as path:
        code, stdout, stderr, _ = await Workspace(Path(path).resolve(), 4096).sandboxed(
            ["/usr/bin/bash", "-c", "pwd"], 5, readonly=True,
        )
        if code or stdout.strip() != os.fsencode(Path(path).resolve()):
            raise RuntimeError(stderr.decode(errors="replace").strip() or "Sandbox check failed.")


def open_admin() -> None:
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(5)
            client.connect(str(admin_socket_path()))
            client.sendall(b"ticket\n")
            with client.makefile("rb") as response:
                url = json.loads(response.readline(2048))["url"]
    except (OSError, KeyError, ValueError):
        message = "Arch MCP 服务没有运行，无法打开管理界面。\n请先执行 systemctl --user start arch-remote-mcp。"
        if sys.platform == "darwin":
            message = "请先启动 Arch MCP 服务，再打开管理界面。"
        raise RuntimeError(message) from None
    subprocess.Popen(["/usr/bin/open" if sys.platform == "darwin" else "/usr/bin/xdg-open", url], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                     start_new_session=True)
    print(f"已在浏览器中打开 {url.split('#', 1)[0]}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Remote MCP server for folders shared from Arch Linux or macOS.")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check-sandbox", action="store_true", help="Test the shell sandbox without starting HTTP.")
    mode.add_argument("--admin", "--edit-permissions", dest="admin", action="store_true",
                      help="Open the local web admin UI of the running service.")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    try:
        if os.geteuid() == 0:
            raise ValueError("Run this server as an unprivileged user.")
        if args.check_sandbox:
            asyncio.run(check_sandbox())
            print("Shell sandbox is available.")
            return
        if args.admin:
            open_admin()
            return
        os.umask(0o077)
        settings = Settings.from_environment()
        service = create_app(settings)
        asyncio.run(serve(service))
    except (OSError, ValueError, RuntimeError, TimeoutError, Denied) as exc:
        parser.exit(1, f"{exc}\n")


if __name__ == "__main__":
    main()
