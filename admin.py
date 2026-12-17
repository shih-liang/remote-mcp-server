import sys
"""Loopback management and same-user ticket issuance."""
import asyncio
import hashlib
import json
import os
import secrets
import socket
import struct
import time
from dataclasses import replace
from pathlib import Path

from starlette.applications import Starlette
from starlette.requests import ClientDisconnect, Request
from starlette.responses import JSONResponse, Response, StreamingResponse
from starlette.routing import Route

from oauth import SCOPE
from oauth_clients import RedirectRule
from policy_guard import (
    SETTINGS_KEYS, TOOL_NAMES, Denied, Policy, SandboxProfile,
    relative_parts, save_directory_rule, save_folder, save_policy_section, save_settings, scope_text,
)
from workspace import open_directory, shared_folder_problem, ssh_targets, validate_shared_folder

UI = Path(__file__).with_name("admin_ui")
COOKIE = "arch_mcp_admin"
SESSION_TTL = 12 * 3600
TICKET_TTL = 60
BODY_LIMIT = 262_144
HEADERS = {
    "Content-Security-Policy": "default-src 'self'; script-src 'self'; style-src 'self'; "
                               "object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
    "Cache-Control": "no-store",
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
}


def error(message: str, status: int = 400) -> JSONResponse:
    return JSONResponse({"error": message}, status_code=status)


async def payload(request: Request) -> dict:
    raw = bytearray()
    async for chunk in request.stream():
        if len(raw) + len(chunk) > BODY_LIMIT:
            raise ValueError("请求内容太大。")
        raw.extend(chunk)
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise ValueError("需要 JSON 对象。")
    return data


def scope_parts(scope: str) -> tuple[str, ...]:
    parts = relative_parts(scope)
    if not parts or scope_text(parts) != scope:
        raise Denied("请选择有效的访问位置。")
    return parts


def absolute(value: str) -> Path:
    if not isinstance(value, str) or not value or "\0" in value or len(os.fsencode(value)) > 4096:
        raise ValueError("需要规范的绝对路径。")
    path = Path(value)
    if path.anchor != "/" or path.as_posix() != value or ".." in path.parts:
        raise ValueError("需要规范的绝对路径。")
    return path


class Admin:
    def __init__(self, service) -> None:
        self.service = service
        self.settings = service.settings
        self.policy = self.settings.policy
        self.broker = service.broker
        self.registry = service.oauth.clients
        self.tickets: dict[str, float] = {}
        self.sessions: dict[str, float] = {}
        self.health_task: asyncio.Task | None = None
        self.health_at = 0.0
        self.health: dict = {"status": "checking"}
        self.assets = {
            name: ((UI / name).read_bytes(), kind)
            for name, kind in {"index.html": "text/html", "app.js": "text/javascript", "style.css": "text/css"}.items()
        }
        routes = [
            Route("/", self.index), Route("/login", self.index),
            Route("/api/login", self.login, methods=["POST"]),
            Route("/api/state", self.state), Route("/api/events", self.events),
            Route("/api/approvals", self.approvals),
            Route("/api/approvals/{approval_id}", self.decide, methods=["POST"]),
            Route("/api/history", self.history),
            Route("/api/locations", self.locations),
            Route("/api/locations/{scope:path}", self.change_location, methods=["PUT", "DELETE"]),
            Route("/api/fs/browse", self.browse),
            Route("/api/sandbox/{scope:path}", self.sandbox, methods=["GET", "PUT"]),
            Route("/api/policy", self.global_policy, methods=["GET", "PUT"]),
            Route("/api/policy/preview", self.preview, methods=["POST"]),
            Route("/api/oauth/clients", self.oauth_clients, methods=["GET", "POST"]),
            Route("/api/oauth/clients/{client_id}", self.delete_client, methods=["DELETE"]),
            Route("/api/oauth/callbacks", self.callbacks, methods=["GET", "PUT", "DELETE"]),
            Route("/assets/{filename}", self.asset),
        ]
        self.app = Starlette(routes=routes, exception_handlers={
            kind: validation_error for kind in (Denied, OSError, ValueError, TypeError, KeyError, ClientDisconnect)
        })
        self.app.add_middleware(AdminBoundary, admin=self)

    def create_ticket(self) -> str:
        now = time.monotonic()
        self.tickets = {key: deadline for key, deadline in self.tickets.items() if deadline > now}
        if len(self.tickets) >= 64:
            self.tickets.pop(next(iter(self.tickets)))
        token = secrets.token_urlsafe(32)
        self.tickets[token] = now + TICKET_TTL
        return f"{self.settings.admin_origin}/login#{token}"

    async def issue_over_socket(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            peer = writer.get_extra_info("socket")
            if peer is None:
                return
            if sys.platform == "darwin":
                from macos_support import peer_uid
                uid = peer_uid(peer.fileno())
            else:
                _, uid, _ = struct.unpack("3i", peer.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
            if uid == os.getuid() and await asyncio.wait_for(reader.readline(), 3) == b"ticket\n":
                writer.write(json.dumps({"url": self.create_ticket()}).encode() + b"\n")
                await asyncio.wait_for(writer.drain(), 3)
        except (OSError, TimeoutError, ValueError):
            pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass

    def authorized(self, key: str, *, touch: bool = False) -> bool:
        now = time.monotonic()
        if self.sessions.get(key, 0) <= now:
            self.sessions.pop(key, None)
            return False
        if touch:
            self.sessions[key] = now + SESSION_TTL
        return True

    async def index(self, _: Request) -> Response:
        body, media_type = self.assets["index.html"]
        return Response(body, media_type=media_type)

    async def asset(self, request: Request) -> Response:
        filename = request.path_params["filename"]
        if filename not in ("app.js", "style.css"):
            return error("资源不存在。", 404)
        body, media_type = self.assets[filename]
        return Response(body, media_type=media_type)

    async def login(self, request: Request) -> JSONResponse:
        ticket = (await payload(request)).get("ticket")
        now = time.monotonic()
        if not isinstance(ticket, str) or self.tickets.pop(ticket, 0) <= now:
            return error("登录链接已过期或已使用，请从应用菜单重新打开。", 401)
        self.sessions = {key: deadline for key, deadline in self.sessions.items() if deadline > now}
        self.sessions.pop(request.cookies.get(COOKIE, ""), None)
        if len(self.sessions) >= 64:
            self.sessions.pop(next(iter(self.sessions)))
        key = secrets.token_urlsafe(32)
        self.sessions[key] = now + SESSION_TTL
        response = JSONResponse({"ok": True})
        response.set_cookie(COOKIE, key, httponly=True, samesite="strict")
        return response

    async def sandbox_check(self) -> None:
        from remote_shell_mcp import check_sandbox

        try:
            await check_sandbox()
            self.health = {"status": "ok"}
        except (OSError, RuntimeError, Denied, TimeoutError) as exc:
            self.health = {"status": "error", "detail": str(exc)}
        self.health_at = time.monotonic()
        self.broker.publish("status")

    async def state(self, _: Request) -> JSONResponse:
        if self.health_task is None or (self.health_task.done() and time.monotonic() - self.health_at > 60):
            self.health_task = asyncio.create_task(self.sandbox_check())
        return JSONResponse({
            "platform": sys.platform, "mcp_url": self.service.oauth.resource, "status": "ok", "sandbox": self.health,
            "notification_error": self.broker.notification_error, "pending": len(self.broker.pending),
            "migration": self.service.migration_notes,
        })

    async def events(self, request: Request) -> StreamingResponse:
        session = request.cookies.get(COOKIE, "")

        async def feed():
            queue = self.broker.subscribe()
            try:
                yield "data: ready\n\n"
                while self.authorized(session):
                    try:
                        event = await asyncio.wait_for(queue.get(), 15)
                    except TimeoutError:
                        yield ": heartbeat\n\n"
                    else:
                        if self.authorized(session):
                            yield f"data: {event}\n\n"
                yield "event: expired\ndata: expired\n\n"
            finally:
                self.broker.listeners.discard(queue)

        return StreamingResponse(feed(), media_type="text/event-stream", headers={"X-Accel-Buffering": "no",
                                                                                  **HEADERS})

    async def approvals(self, _: Request) -> JSONResponse:
        return JSONResponse([item.to_json() for item in self.broker.pending.values() if item.outcome is None])

    async def decide(self, request: Request) -> JSONResponse:
        data = await payload(request)
        outcome = {"allow_once": "allow", "allow_and_remember": "remember", "deny": "deny"}.get(data.get("action"))
        if outcome is None:
            return error("请选择允许一次、允许并记住或拒绝。")
        if not self.broker.resolve(request.path_params["approval_id"], outcome, "owner"):
            return error("该请求已处理、已过期或不支持此操作。", 409)
        return JSONResponse({"ok": True})

    async def history(self, _: Request) -> JSONResponse:
        tools = self.service.tools
        approvals = {record["id"]: record for record in tools.shell_approvals.tail(50)}
        approvals.update((approval.id, approval.to_json()) for approval in self.broker.recent)
        recent = sorted(approvals.values(), key=lambda record: record["created"], reverse=True)
        return JSONResponse({"audit": tools.audit.tail(50), "approvals": recent[:50]})

    async def locations(self, _: Request) -> JSONResponse:
        _, policy = Policy.read(self.policy)
        scopes = sorted(set(policy.directories) | set(policy.sandbox) | {(name,) for name in policy.folders})
        rows = []
        problems = {name: shared_folder_problem(path, self.settings.protected_paths)
                    for name, path in policy.folders.items()}
        for parts in scopes:
            host = policy.folders[parts[0]].joinpath(*parts[1:])
            effective = policy.effective(parts)
            problem = problems[parts[0]]
            if problem:
                for action in effective.values():
                    action.update(action="deny", source=problem)
                    if "listing" in action:
                        action["listing"] = "deny"
            rows.append({
                "scope": scope_text(parts), "path": str(host), "root": len(parts) == 1,
                "problem": problem,
                "rule": policy.directories.get(parts, {}), "effective": effective,
                "has_sandbox": parts in policy.sandbox,
            })
        return JSONResponse(rows)

    async def change_location(self, request: Request) -> JSONResponse:
        data = await payload(request)
        scope = request.path_params["scope"]
        parts = scope_parts(scope)
        delete = request.method == "DELETE"
        if len(parts) == 1 and (delete or "path" in data):
            previous = absolute(data["previous"]) if data.get("previous") is not None else None
            path = absolute(data["path"]) if not delete else None
            if path is not None:
                validate_shared_folder(path, self.settings.protected_paths)
            permissions = data.get("permissions", {"read": "allow", "write": "ask", "shell": "ask"}) if previous is None else None
            save_folder(self.policy, scope, previous, path, permissions=permissions)
        else:
            save_directory_rule(self.policy, scope, data["previous"], {} if delete else data["permissions"])
        self.broker.publish("policy")
        return JSONResponse({"ok": True})

    async def browse(self, request: Request) -> JSONResponse:
        path = absolute(request.query_params.get("path", str(Path.home())))
        with open_directory(path, ()) as fd, os.scandir(fd) as entries:
            children = sorted(entry.name for entry in entries if entry.is_dir(follow_symlinks=False)
                              or (entry.is_symlink() and entry.is_dir(follow_symlinks=True)))
        return JSONResponse({
            "path": str(path), "parent": str(path.parent) if path.parent != path else None,
            "problem": shared_folder_problem(path, self.settings.protected_paths),
            "truncated": len(children) > 200,
            "children": [{"name": name, "path": str(path / name),
                          "problem": shared_folder_problem(path / name, self.settings.protected_paths)}
                         for name in children[:200]],
        })

    async def sandbox(self, request: Request) -> JSONResponse:
        scope = request.path_params["scope"]
        parts = scope_parts(scope)
        policy = Policy.load(self.policy)
        root = policy.folder_root(parts)
        if root is None:
            return error("该文件夹不在共享列表中。", 404)
        targets = ssh_targets(self.settings.config / "ssh")
        if request.method == "GET":
            return JSONResponse({"scope": scope, "rule": policy.sandbox.get(parts, {}),
                                 "ssh_targets": targets,
                                 "effective": policy.sandbox_profile(parts).to_json()})
        data = await payload(request)
        rule = data["rule"]
        profile = SandboxProfile(**rule)
        if sys.platform == "darwin":
            from macos_support import validate_profile
            validate_profile(profile)
        if profile.ssh_target is not None and profile.ssh_target not in targets:
            return error("请选择已登记的 SSH 目标。")
        save_policy_section(self.policy, "sandbox", scope, data["previous"], rule)
        self.broker.publish("policy")
        return JSONResponse({"ok": True})

    async def global_policy(self, request: Request) -> JSONResponse:
        if request.method == "GET":
            raw, policy = Policy.read(self.policy)
            return JSONResponse({
                "previous": {key: raw.get(key) for key in SETTINGS_KEYS},
                "settings": {"confirm_timeout_seconds": policy.confirm_timeout, "confirm_backend": "zenity",
                             "tools": {tool: policy.tools.get(tool, "ask") for tool in TOOL_NAMES},
                             "denied_file_globs": raw.get("denied_file_globs", []),
                             "shell": {"allow_patterns": [p.pattern for p in policy.allow_patterns],
                                       "deny_patterns": [p.pattern for p in policy.deny_patterns]}},
            })
        data = await payload(request)
        save_settings(self.policy, data["previous"], data["settings"])
        self.broker.publish("policy")
        return JSONResponse({"ok": True})

    async def preview(self, request: Request) -> JSONResponse:
        data = await payload(request)
        parts = scope_parts(data["scope"])
        command = data["command"]
        if not isinstance(command, str) or not command.strip() or "\0" in command:
            return error("请输入有效的命令。")
        policy = Policy.load(self.policy)
        decision = policy.decide("run_shell", command, parts)
        profile = policy.sandbox_profile(parts)
        readonly = decision.readonly or profile.mount == "readonly"
        return JSONResponse({"action": decision.action, "readonly": readonly, "network": profile.network,
                             "reason": decision.reason if decision.action == "deny" else None})

    @staticmethod
    def revision(client) -> str:
        value = [client.client_id, client.name, client.secret, [(r.uri, r.any_port) for r in client.redirects]]
        return hashlib.sha256(json.dumps(value).encode()).hexdigest()

    def oauth_client(self, client_id: str, previous: str):
        client = self.registry.read().get(client_id)
        if client is None or self.revision(client) != previous:
            raise Denied("客户端已在别处修改，请刷新后重试。")
        return client

    def pending_callbacks(self) -> list[dict]:
        now = time.time()
        store = self.service.oauth.token_store
        return [{"client_id": client.client_id, "name": client.name, "uri": uri, "previous": self.revision(client)}
                for client in self.registry.read().values() for uri in store.pending_callbacks(client.client_id, now)
                if not client.accepts(uri)]

    async def oauth_clients(self, request: Request) -> JSONResponse:
        oauth = self.service.oauth
        if request.method == "GET":
            return JSONResponse({
                "server": {"MCP URL": oauth.resource,
                           "资源发现": oauth.origin + "/.well-known/oauth-protected-resource/mcp",
                           "授权发现": oauth.origin + "/.well-known/oauth-authorization-server",
                           "授权端点": oauth.origin + "/authorize", "令牌端点": oauth.origin + "/token",
                           "Scope": SCOPE},
                "pin": oauth.pin,
                "clients": [{"id": client.client_id, "name": client.name, "secret": client.secret,
                             "default": client.client_id == self.registry.default.client_id,
                             "previous": self.revision(client),
                             "redirects": [{"uri": r.uri, "any_port": r.any_port} for r in client.redirects]}
                            for client in self.registry.read().values()],
            })
        data = await payload(request)
        public = data["public"]
        if type(public) is not bool:
            raise ValueError("请选择客户端类型。")
        client = self.registry.add(data["name"], public)
        self.broker.publish("oauth")
        return JSONResponse({"id": client.client_id})

    async def delete_client(self, request: Request) -> JSONResponse:
        data = await payload(request)
        current = self.oauth_client(request.path_params["client_id"], data["previous"])
        self.registry.update(current, None)
        self.broker.publish("oauth")
        return JSONResponse({"ok": True})

    async def callbacks(self, request: Request) -> JSONResponse:
        if request.method == "GET":
            return JSONResponse(self.pending_callbacks())
        data = await payload(request)
        current = self.oauth_client(data["client_id"], data["previous"])
        uri = data["uri"]
        store = self.service.oauth.token_store
        rules = tuple(rule for rule in current.redirects if rule.uri != uri)
        if request.method == "PUT":
            rules += (RedirectRule(uri, data.get("any_port", False)),)
        if request.method == "PUT" or not data.get("pending", False):
            self.registry.update(current, replace(current, redirects=rules))
        store.forget_callback(current.client_id, uri)
        self.broker.publish("oauth")
        return JSONResponse({"ok": True})


class AdminBoundary:
    def __init__(self, app, admin: Admin) -> None:
        self.app = app
        self.admin = admin

    async def __call__(self, scope, receive, send) -> None:
        request = Request(scope, receive)
        host = request.headers.get("host", "")
        port = self.admin.settings.admin_port
        response = None
        if request.headers.getlist("host") != [host] or host not in (f"127.0.0.1:{port}", f"localhost:{port}"):
            response = error("管理界面只接受本机地址。", 400)
        elif request.method in ("POST", "PUT", "PATCH", "DELETE"):
            if request.headers.getlist("origin") != [f"http://{host}"]:
                response = error("请求来源不符合管理地址。", 403)
            elif request.headers.get("content-type", "").split(";", 1)[0].strip().lower() != "application/json":
                response = error("管理修改请求需要 application/json。", 415)
        if response is None and request.url.path.startswith("/api/") and request.url.path != "/api/login":
            touch = request.url.path != "/api/events" and request.headers.get("x-admin-background") != "1"
            if not self.admin.authorized(request.cookies.get(COOKIE, ""), touch=touch):
                response = error("请从应用菜单打开 Arch MCP 管理。", 401)

        async def secure(message):
            if message["type"] == "http.response.start":
                headers = {key.lower().encode(): val.encode() for key, val in HEADERS.items()}
                message["headers"] = [(key, val) for key, val in message["headers"] if key not in headers]
                message["headers"].extend(headers.items())
            await send(message)

        if response is not None:
            await response(scope, receive, secure)
            return
        await self.app(scope, receive, secure)


async def validation_error(_: Request, exc: Exception) -> JSONResponse:
    if isinstance(exc, Denied):
        status = 409 if "刷新" in str(exc) or "Reload" in str(exc) else 400
        return error(str(exc), status)
    if isinstance(exc, OSError):
        return error(f"无法访问指定位置或保存配置（{exc.strerror or '系统错误'}）。")
    if isinstance(exc, KeyError):
        return error(f"缺少字段 {exc.args[0]}。")
    if isinstance(exc, (json.JSONDecodeError, UnicodeError, TypeError, ClientDisconnect)):
        return error("请求格式无效。")
    return error(str(exc))
