import asyncio
import json
import time
import unittest
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import AsyncMock, Mock, patch

from httpx import ASGITransport, AsyncClient
from mcp.server.fastmcp.exceptions import ToolError
from starlette.requests import Request

from admin import COOKIE
from policy_guard import Policy, migrate_policy, save_directory_rule
from remote_shell_mcp import Settings, create_app
from workspace import Workspace


class AdminTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.workspace = self.root / "workspace"
        self.workspace.mkdir()
        self.policy = self.root / "policy.json"
        self.policy.write_text(json.dumps({
            "version": 2, "folders": {"workspace": str(self.workspace)},
            "tools": {"list_files": "allow", "read_file": "ask", "write_file": "ask", "run_shell": "ask"},
            "directories": {"workspace": {"read": "allow"}},
        }))
        self.settings = Settings(
            "https://mcp.example.test", "test", "test-client-secret-12345678", "test-admin-pin-01234567890",
            (), self.root / "state", self.policy, config=self.root / "config", runtime=self.root / "run",
        )
        self.service = create_app(self.settings)
        self.admin = self.service.admin
        self.prompt = self.enterContext(patch.object(self.service.broker, "prompt"))
        self.enterContext(patch.object(self.service.broker, "notify"))
        self.client = await self.enterAsyncContext(AsyncClient(
            transport=ASGITransport(app=self.service), base_url=self.settings.admin_origin,
        ))
        self.origin = {"Origin": self.settings.admin_origin}

    async def command(self, path, method, data):
        return await self.client.request(method, path, json=data, headers=self.origin)

    def ticket(self):
        return self.admin.create_ticket().split("#", 1)[1]

    async def sign_in(self):
        response = await self.command("/api/login", "POST", {"ticket": self.ticket()})
        self.assertEqual(response.status_code, 200, response.text)

    async def wait_approval(self):
        async with asyncio.timeout(1):
            while not self.service.broker.pending:
                await asyncio.sleep(0)
        return next(iter(self.service.broker.pending.values()))

    async def test_loopback_host_origin_session_and_one_use_ticket(self):
        self.assertEqual((await self.client.get("/api/state")).status_code, 401)
        self.assertEqual((await self.client.get("/", headers={"Host": "example.com:8081"})).status_code, 400)
        self.assertEqual((await self.client.get("/", headers={"Host": "localhost"})).status_code, 400)
        self.assertEqual((await self.client.get("/", headers={"Host": "localhost:8081"})).status_code, 200)
        asset = await self.client.get("/assets/app.js")
        self.assertEqual(asset.status_code, 200)
        self.assertIn("script-src 'self'", asset.headers["content-security-policy"])
        self.assertEqual((await self.client.get("http://127.0.0.1:8080/api/state")).status_code, 404)
        ticket = self.ticket()
        self.assertEqual((await self.client.post("/api/login", json={"ticket": ticket})).status_code, 403)
        self.assertEqual((await self.client.post("/api/login", json={"ticket": ticket},
                                                  headers={"Origin": "https://other.example"})).status_code, 403)
        self.assertEqual((await self.client.post("/api/login", data={"ticket": ticket},
                                                  headers=self.origin)).status_code, 415)
        login = await self.command("/api/login", "POST", {"ticket": ticket})
        self.assertEqual(login.status_code, 200)
        self.assertIn("HttpOnly", login.headers["set-cookie"])
        self.assertIn("SameSite=strict", login.headers["set-cookie"])
        self.assertEqual((await self.command("/api/login", "POST", {"ticket": ticket})).status_code, 401)
        expired = self.ticket()
        self.admin.tickets[expired] = time.monotonic() - 1
        self.assertEqual((await self.command("/api/login", "POST", {"ticket": expired})).status_code, 401)
        session = self.client.cookies.get(COOKIE)
        self.admin.sessions[session] = time.monotonic() - 1
        self.assertEqual((await self.client.get("/api/locations")).status_code, 401)

    async def test_pending_command_visible_over_sse_and_approved_once(self):
        await self.sign_in()
        session = self.client.cookies.get(COOKIE)
        request = Request({"type": "http", "headers": [(b"cookie", f"{COOKIE}={session}".encode())]})
        response = await self.admin.events(request)
        events = response.body_iterator
        self.addAsyncCleanup(events.aclose)
        self.assertEqual(await anext(events), "data: ready\n\n")
        command = "printf '%s' '<script>literal text</script>'"
        with patch.object(Workspace, "sandboxed", return_value=(0, b"executed", b"", False)):
            job = asyncio.create_task(self.service.tools.call("run_shell", command, subdir="workspace", client="test"))
            self.addCleanup(job.cancel)
            self.assertEqual(await asyncio.wait_for(anext(events), 1), "data: approvals\n\n")
            approval = await self.wait_approval()
            cards = (await self.client.get("/api/approvals")).json()
            self.assertEqual(cards[0]["body"], command)
            fields = dict(cards[0]["fields"])
            self.assertEqual(fields["宿主路径"], str(self.workspace))
            self.assertEqual(fields["客户端"], "test")
            self.assertIn("SHA-256", fields)
            self.assertIn("沙盒", fields)
            self.assertEqual(fields["网络"], "离线")
            result = await self.command(f"/api/approvals/{approval.id}", "POST", {"action": "allow_once"})
            self.assertEqual(result.status_code, 200, result.text)
            self.assertIn("executed", await job)
        history = (await self.client.get("/api/history")).json()
        self.assertEqual(history["approvals"][0]["body"], command)
        self.assertNotIn(command, json.dumps(history["audit"]))
        approvals_log = self.settings.state_dir / "shell-approvals.jsonl"
        self.assertEqual(approvals_log.stat().st_mode & 0o777, 0o600)
        restarted = create_app(self.settings)
        async with AsyncClient(transport=ASGITransport(app=restarted), base_url=self.settings.admin_origin) as client:
            ticket = restarted.admin.create_ticket().split("#", 1)[1]
            self.assertEqual((await client.post("/api/login", json={"ticket": ticket}, headers=self.origin)).status_code, 200)
            stored = (await client.get("/api/history")).json()["approvals"]
            self.assertEqual([(item["id"], item["outcome"], item["body"]) for item in stored],
                             [(approval.id, "allow", command)])

    async def test_network_settings_are_inherited_and_apply_to_new_calls(self):
        await self.sign_in()
        root = "/api/sandbox/workspace"
        child = root + "/offline"
        (self.workspace / "offline").mkdir()
        self.assertEqual((await self.client.get(root)).json()["effective"]["network"], "offline")
        enabled = await self.command(root, "PUT", {"previous": {}, "rule": {"network": "host"}})
        self.assertEqual(enabled.status_code, 200, enabled.text)
        self.assertEqual((await self.client.get(child)).json()["effective"]["network"], "host")
        preview = await self.command("/api/policy/preview", "POST", {"scope": "workspace", "command": "echo " + "x" * 5000})
        self.assertEqual(preview.status_code, 200, preview.text)
        self.assertEqual(preview.json()["network"], "host")
        with patch.object(Workspace, "sandboxed", return_value=(0, b"connected", b"", False)) as shell:
            job = asyncio.create_task(self.service.tools.call("run_shell", "echo test", subdir="workspace"))
            self.addCleanup(job.cancel)
            approval = await self.wait_approval()
            self.assertEqual(dict(approval.fields)["网络"], "使用本机网络")
            self.assertEqual((await self.command(f"/api/approvals/{approval.id}", "POST",
                                                {"action": "allow_once"})).status_code, 200)
            self.assertIn("connected", await job)
            self.assertEqual(shell.await_args.kwargs["profile"].network, "host")
        blocked = await self.command(child, "PUT", {"previous": {}, "rule": {"network": "offline"}})
        self.assertEqual(blocked.status_code, 200, blocked.text)
        self.assertEqual((await self.client.get(root)).json()["effective"]["network"], "offline")
        invalid = await self.command(root, "PUT", {"previous": {"network": "host"}, "rule": {"network": "invalid"}})
        self.assertEqual(invalid.status_code, 400, invalid.text)
        self.assertEqual((await self.client.get(root)).json()["rule"]["network"], "host")

    async def test_denial_timeout_and_policy_change(self):
        await self.sign_in()
        for mode, expression in (("deny", "was declined"), ("allow_once", "policy changed")):
            job = asyncio.create_task(self.service.tools.call("write_file", "workspace/test", content="blocked"))
            self.addCleanup(job.cancel)
            approval = await self.wait_approval()
            if mode == "allow_once":
                save_directory_rule(self.policy, "workspace", {"read": "allow"}, {"read": "allow", "write": "deny"})
            response = await self.command(f"/api/approvals/{approval.id}", "POST", {"action": mode})
            self.assertEqual(response.status_code, 200, response.text)
            with self.assertRaisesRegex(ToolError, expression):
                await job
            self.assertFalse((self.workspace / "test").exists())
        save_directory_rule(self.policy, "workspace", {"read": "allow", "write": "deny"}, {"read": "allow"})
        policy = replace(Policy.load(self.policy), confirm_timeout=.02)
        with patch.object(Policy, "load", return_value=policy), self.assertRaisesRegex(ToolError, "timed out"):
            await self.service.tools.call("write_file", "workspace/test", content="blocked")
        self.assertEqual(self.service.broker.recent[0].decided_by, "timeout")

    async def test_remember_and_external_locations_apply_live(self):
        await self.sign_in()
        external = self.root / "测试项目"
        external.mkdir()
        (external / "chapter").mkdir()
        (external / "title.txt").write_text("shared")
        data = {"previous": None, "path": str(self.settings.config)}
        response = await self.command("/api/locations/unsafe", "PUT", data)
        self.assertEqual(response.status_code, 400)
        self.assertIn("服务自身", response.json()["error"])
        picker = (await self.client.get("/api/fs/browse", params={"path": str(self.root)})).json()
        directories = {entry["name"]: entry for entry in picker["children"]}
        self.assertIsNone(directories[external.name]["problem"])
        self.assertIn("服务自身", directories["config"]["problem"])
        response = await self.command("/api/locations/folder-1", "PUT", {"previous": None, "path": str(external)})
        self.assertEqual(response.status_code, 200, response.text)
        tools = self.service.tools
        self.assertEqual(await tools.call("read_file", "@folders/folder-1/title.txt"), "shared")
        self.assertEqual(await tools.call("read_file", "folder-1/title.txt"), "shared")
        response = await self.command("/api/locations/folder-1/chapter", "PUT", {
            "previous": {}, "permissions": {"shell": "deny"},
        })
        self.assertEqual(response.status_code, 200, response.text)
        rows = {row["scope"]: row for row in (await self.client.get("/api/locations")).json()}
        child = rows["folder-1/chapter"]["effective"]
        self.assertEqual(child["read"], {"action": "allow", "source": "folder-1", "configured": None, "listing": "allow"})
        self.assertEqual(child["shell"]["action"], "deny")
        self.assertEqual(rows["folder-1"]["effective"]["shell"]["action"], "deny")
        job = asyncio.create_task(tools.call("write_file", "folder-1/chapter/file", content="remembered"))
        self.addCleanup(job.cancel)
        approval = await self.wait_approval()
        self.assertIn("folder-1/chapter", approval.remember)
        answer = await self.command(f"/api/approvals/{approval.id}", "POST", {"action": "allow_and_remember"})
        self.assertEqual(answer.status_code, 200, answer.text)
        self.assertIn("Wrote", await job)
        self.assertIn("Wrote", await tools.call("write_file", "folder-1/chapter/next", content="later"))
        self.assertEqual(Policy.load(self.policy).directories[("folder-1", "chapter")]["write"], "allow")
        self.assertEqual(Policy.load(self.policy).directories[("folder-1",)]["write"], "ask")

    async def test_oauth_pending_callback_approval_and_client_changes(self):
        await self.sign_in()
        client = await self.command("/api/oauth/clients", "POST", {"name": "Native", "public": True})
        self.assertEqual(client.status_code, 200, client.text)
        client_id = client.json()["id"]
        uri = "http://127.0.0.1:31234/callback"
        self.service.oauth.token_store.remember_callback(client_id, uri, time.time())
        pending = (await self.client.get("/api/oauth/callbacks")).json()
        self.assertEqual([item["uri"] for item in pending], [uri])
        result = await self.command("/api/oauth/callbacks", "PUT", {**pending[0], "any_port": True})
        self.assertEqual(result.status_code, 200, result.text)
        self.assertFalse((await self.client.get("/api/oauth/callbacks")).json())
        self.assertTrue(self.admin.registry.read()[client_id].accepts("http://127.0.0.1:31235/callback"))
        listing = (await self.client.get("/api/oauth/clients")).json()["clients"]
        current = next(item for item in listing if item["id"] == client_id)
        self.assertIsNone(current["secret"])
        result = await self.command(f"/api/oauth/clients/{client_id}", "DELETE", {"previous": current["previous"]})
        self.assertEqual(result.status_code, 200, result.text)
        self.assertNotIn(client_id, self.admin.registry.read())

    async def test_zenity_remember_and_default_timeout(self):
        from approvals import ApprovalBroker

        async def real_prompt(item):
            await ApprovalBroker.prompt(self.service.broker, item)

        self.prompt.side_effect = real_prompt
        process = Mock(returncode=1, communicate=AsyncMock(return_value=("允许并记住\n".encode(), b"")))
        with patch("approvals.sys.platform", "linux"), patch("approvals.shutil.which", return_value="/usr/bin/zenity"), patch(
            "approvals.asyncio.create_subprocess_exec", return_value=process,
        ) as started:
            await self.service.tools.call("write_file", "workspace/remembered", content="saved")
        args = started.await_args.args
        self.assertIn("--extra-button=允许并记住", args)
        self.assertIn("--no-markup", args)
        self.assertTrue(any(str(self.workspace) in part for part in args))
        approval = self.service.broker.recent[0]
        self.assertEqual(approval.outcome, "remember")
        self.assertAlmostEqual(approval.deadline - approval.created, 45.0, delta=0.1)
        self.assertEqual(Policy.load(self.policy).directories[("workspace",)]["write"], "allow")

    async def test_legacy_mounts_migrate_as_shared_folders(self):
        previous = self.root / "old-data"
        previous.mkdir()
        standalone = self.root / "old-file"
        standalone.write_text("not a folder")
        old = json.loads(self.policy.read_text())
        old["sandbox"] = {"workspace": {"mount": "readonly", "resources": {},
                                        "workspace_mounts": {"data": str(previous), "file": str(standalone)}}}
        self.policy.write_text(json.dumps(old))
        notes = migrate_policy(self.policy, None, protected=self.settings.protected_paths)
        self.assertTrue(any("手动选择" in note for note in notes))
        self.assertEqual(json.loads(self.policy.with_name("policy.json.pre-unified.bak").read_text()), old)
        policy = Policy.load(self.policy)
        self.assertEqual(policy.folders["data"], previous)
        self.assertNotIn("file", policy.folders)
        self.assertEqual(policy.sandbox[("workspace",)], {"mount": "readonly"})
        self.assertEqual(policy.directories[("data",)], {"read": "ask", "write": "deny", "shell": "ask"})
