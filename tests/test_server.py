import json
import base64
import asyncio
import hashlib
import json
import os
import re
import unittest
from pathlib import Path
from dataclasses import replace
from tempfile import TemporaryDirectory
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from httpx import ASGITransport, AsyncClient

from approvals import ApprovalBroker
from policy_guard import (
    LEGACY_PREFIX, Denied, SandboxProfile,
    save_directory_rule, save_folder, save_policy_section,
)
from oauth_clients import CHATGPT_CALLBACK, CHATGPT_CLIENT_ID, RedirectRule
from oauth_store import OAuthTokenStore
from remote_shell_mcp import SOURCE, Settings, create_app
from workspace import Workspace

ISSUER = "https://mcp.example.test"
CLIENT_ID = "mcp-test"
SECRET = "test-client-secret-123456789"
PIN = "test-admin-pin-12345678901"
REDIRECT = "https://client.example.test/callback?handle=abc"
VERIFIER = "v" * 64
CHALLENGE = base64.urlsafe_b64encode(hashlib.sha256(VERIFIER.encode()).digest()).rstrip(b"=").decode()
ACCEPT = {"Accept": "application/json, text/event-stream"}


class ServerTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.workspace = self.root / "workspace"
        self.workspace.mkdir()
        self.policy = self.root / "policy.json"
        # Exercise upgrades from the old implicit workspace configuration.
        legacy = json.loads((SOURCE / "policy.json").read_text())
        legacy.pop("version")
        self.policy.write_text(json.dumps(legacy))
        self.state = self.root / "state"
        self.settings = Settings(ISSUER, CLIENT_ID, SECRET, PIN, (REDIRECT,), self.state, self.policy,
                                 config=self.root / "config", legacy_workspace=self.workspace, runtime=self.root / "run")
        self.app = create_app(self.settings).public
        self.client = await self.enterAsyncContext(AsyncClient(
            transport=ASGITransport(app=self.app), base_url=ISSUER, follow_redirects=False,
        ))
        self.authorize_params = {
            "client_id": CLIENT_ID, "response_type": "code", "redirect_uri": REDIRECT, "state": "test-state",
            "code_challenge_method": "S256", "code_challenge": CHALLENGE, "resource": ISSUER + "/mcp",
        }

    async def consent(self):
        page = await self.client.get("/authorize", params=self.authorize_params)
        self.assertEqual(page.status_code, 200, page.text)
        return re.search('name="flow" value="([^"]+)"', page.text)[1]

    async def oauth_code(self):
        response = await self.client.post("/authorize", data={"pin": PIN, "flow": await self.consent()})
        self.assertEqual(response.status_code, 303, response.text)
        callback = urlsplit(response.headers["location"])
        self.assertEqual(callback.netloc, urlsplit(REDIRECT).netloc)
        query = parse_qs(callback.query)
        self.assertEqual(query["state"], ["test-state"])
        self.assertEqual(query["handle"], ["abc"])
        self.assertEqual(query["iss"], [ISSUER + "/"])
        return query["code"][0]

    async def exchange(self, code, **changes):
        form = {
            "grant_type": "authorization_code", "code": code, "redirect_uri": REDIRECT,
            "code_verifier": VERIFIER, "resource": ISSUER + "/mcp",
            "client_id": CLIENT_ID, "client_secret": SECRET,
        }
        return await self.client.post("/token", data={**form, **changes})

    async def rpc(self, token, method, params=None, **headers):
        request = {"jsonrpc": "2.0", "id": 1, "method": method}
        if params is not None:
            request["params"] = params
        return await self.client.post("/mcp", json=request, headers={
            **ACCEPT, "Authorization": f"Bearer {token}", **headers,
        })

    async def tool(self, token, name, **arguments):
        response = await self.rpc(token, "tools/call", {"name": name, "arguments": arguments})
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()["result"]

    async def test_discovery_and_oauth(self):
        async with self.app.router.lifespan_context(self.app):
            resource = (await self.client.get("/.well-known/oauth-protected-resource/mcp")).json()
            self.assertEqual(resource["resource"], ISSUER + "/mcp")
            self.assertEqual(resource["authorization_servers"], [ISSUER + "/"])
            self.assertEqual((await self.client.get("/.well-known/oauth-authorization-server")).json()["issuer"], ISSUER + "/")
            unauthorized = await self.client.post("/mcp", headers=ACCEPT, json={})
            self.assertEqual(unauthorized.status_code, 401)
            self.assertIn("/.well-known/oauth-protected-resource/mcp", unauthorized.headers["www-authenticate"])
            self.assertEqual((await self.client.get("/healthz", headers={"Host": "untrusted.example"})).status_code, 400)
            for fields in (
                {"redirect_uri": "https://untrusted.example/callback", "code_challenge_method": "plain"},
                {"redirect_uri": "javascript:alert(1)"},
                {"code_challenge_method": "plain"},
                {"resource": "https://untrusted.example/mcp"},
            ):
                result = await self.client.get("/authorize", params={**self.authorize_params, **fields})
                self.assertEqual(result.status_code, 400)
                self.assertNotIn("location", result.headers)
            flow = await self.consent()
            self.assertEqual((await self.client.post("/authorize", data={"pin": PIN, "flow": "wrong-flow"})).status_code, 400)
            self.assertEqual((await self.client.post("/authorize", data={"pin": "incorrect", "flow": flow})).status_code, 403)
            code = await self.oauth_code()
            self.assertEqual((await self.exchange(code, client_secret="invalid")).status_code, 401)
            self.assertEqual((await self.exchange(code, resource="https://invalid.example/mcp")).status_code, 400)
            self.assertEqual((await self.exchange(code, code_verifier="x" * 64)).json()["error"], "invalid_grant")
            token = (await self.exchange(code)).json()
            self.assertEqual((await self.exchange(code)).json()["error"], "invalid_grant")

            refresh = {"grant_type": "refresh_token", "refresh_token": token["refresh_token"]}
            refreshed = await self.client.post("/token", data=refresh, auth=(CLIENT_ID, SECRET))
            self.assertEqual(refreshed.status_code, 200, refreshed.text)
            self.assertEqual(refreshed.json()["refresh_token"], token["refresh_token"])
            self.assertNotEqual(refreshed.json()["access_token"], token["access_token"])
            self.assertEqual((await self.rpc(refreshed.json()["access_token"], "tools/list")).status_code, 200)

    def test_registration_capacity_preserves_authorized_clients(self):
        from oauth_store import OAuthTokenStore

        store = OAuthTokenStore(self.settings.state_dir / "capacity.sqlite3")
        with patch("oauth_store.MAX_DYNAMIC_CLIENTS", 2):
            self.assertTrue(store.register("first", None, REDIRECT, 1))
            self.assertTrue(store.register("second", None, REDIRECT, 2))
            self.assertIsNone(store.issue(b"a", "access", 100, "refresh", 200, 3, "first"))
            self.assertTrue(store.register("third", None, REDIRECT, 4))
            self.assertEqual({row[0] for row in store.registrations(4)}, {"first", "third"})
            self.assertIsNone(store.issue(b"b", "access2", 100, "refresh2", 200, 5, "third"))
            self.assertFalse(store.register("fourth", None, REDIRECT, 6))

    async def test_provider_registration(self):
        settings = replace(self.settings, provider_dcr=True)
        app = create_app(settings).public
        async with app.router.lifespan_context(app), AsyncClient(
            transport=ASGITransport(app=app), base_url=ISSUER,
        ) as c:
            self.assertEqual((await c.post("/register", json={"redirect_uris": [REDIRECT]})).status_code, 400)
            for uri, method in [
                ("https://claude.ai/api/mcp/auth_callback", "none"),
                ("https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-abc", "client_secret_post"),
            ]:
                result = await c.post("/register", json={"redirect_uris": [uri], "token_endpoint_auth_method": method})
                self.assertEqual(result.status_code, 201)
                credentials = {k: v for k, v in result.json().items() if k in ("client_id", "client_secret")}
                params = dict(self.authorize_params, client_id=credentials["client_id"], redirect_uri=uri)
                self.assertEqual((await c.get("/authorize", params=dict(params, redirect_uri=REDIRECT))).status_code, 400)
                page = await c.get("/authorize", params=params)
                flow = re.search('name="flow" value="([^"]+)"', page.text)[1]
                response = await c.post("/authorize", data={"pin": PIN, "flow": flow})
                code = parse_qs(urlsplit(response.headers["location"]).query)["code"][0]
                form = dict(credentials, code=code, grant_type="authorization_code", redirect_uri=uri, code_verifier=VERIFIER)
                self.assertEqual((await c.post("/token", data=dict(form, client_secret="wrong"))).status_code, 401)
                token = (await c.post("/token", data=form)).json()
        app = create_app(settings).public
        async with app.router.lifespan_context(app), AsyncClient(transport=ASGITransport(app=app), base_url=ISSUER) as c:
            refresh = dict(credentials, grant_type="refresh_token", refresh_token=token["refresh_token"])
            self.assertEqual((await c.post("/token", data=refresh)).status_code, 200)

    async def test_chatgpt_published_identity_and_oauth_token_refresh(self):
        async with self.app.router.lifespan_context(self.app):
            current_token = (await self.exchange(await self.oauth_code())).json()["access_token"]

        settings = replace(self.settings, chatgpt_cimd=True)
        service = create_app(settings)
        params = {**self.authorize_params, "client_id": CHATGPT_CLIENT_ID, "redirect_uri": CHATGPT_CALLBACK}
        metadata = self.enterContext(patch("oauth.check_chatgpt_metadata", return_value=(True, 300)))
        async with service.public.router.lifespan_context(service.public), AsyncClient(
            transport=ASGITransport(app=service.public), base_url=ISSUER,
        ) as self.client:
            discovery = (await self.client.get("/.well-known/oauth-authorization-server")).json()
            self.assertTrue(discovery["client_id_metadata_document_supported"])
            self.assertEqual((await self.rpc(current_token, "tools/list")).status_code, 200)
            for fields in (
                {"redirect_uri": "https://chatgpt.com/connector/oauth/unregistered"},
                {"client_id": "https://example.test/client.json"},
            ):
                invalid = await self.client.get("/authorize", params={**params, **fields})
                self.assertEqual(invalid.status_code, 400)
            metadata.assert_not_awaited()
            page = await self.client.get("/authorize", params=params)
            self.assertEqual(page.status_code, 200, page.text)
            metadata.assert_awaited_once()
            flow = re.search('name="flow" value="([^"]+)"', page.text)[1]
            forbidden = await self.client.post("/authorize", data={"pin": "wrong", "flow": flow})
            self.assertEqual(forbidden.status_code, 403)
            authorized = await self.client.post("/authorize", data={"pin": PIN, "flow": flow})
            self.assertEqual(authorized.status_code, 303, authorized.text)
            callback = urlsplit(authorized.headers["location"])
            self.assertEqual(callback._replace(query="").geturl(), CHATGPT_CALLBACK)
            query = parse_qs(callback.query)
            self.assertEqual(query["iss"], [ISSUER + "/"])
            self.assertEqual(query["state"], ["test-state"])
            command = {"grant_type": "authorization_code", "client_id": CHATGPT_CLIENT_ID,
                       "redirect_uri": CHATGPT_CALLBACK, "code": query["code"][0], "code_verifier": VERIFIER}
            rejected = await self.client.post("/token", data={**command, "client_assertion": "unverified"})
            self.assertEqual(rejected.status_code, 401)
            result = await self.client.post("/token", data=command)
            self.assertEqual(result.status_code, 200, result.text)
            token = result.json()
            self.assertEqual((await self.rpc(token["access_token"], "tools/list")).status_code, 200)

        restarted = create_app(settings).public
        async with restarted.router.lifespan_context(restarted), AsyncClient(
            transport=ASGITransport(app=restarted), base_url=ISSUER,
        ) as self.client:
            refreshed = await self.client.post("/token", data={
                "grant_type": "refresh_token", "client_id": CHATGPT_CLIENT_ID, "refresh_token": token["refresh_token"],
            })
            self.assertEqual(refreshed.status_code, 200, refreshed.text)
            self.assertEqual((await self.rpc(refreshed.json()["access_token"], "tools/list")).status_code, 200)

    async def test_client_callback_is_learned_locally_and_public_pkce_works(self):
        async with self.app.router.lifespan_context(self.app):
            existing = (await self.exchange(await self.oauth_code())).json()["access_token"]
            registry = self.settings.client_registry
            native = registry.add("Native test client", public=True)
            store = OAuthTokenStore(self.state / "oauth.sqlite3")
            callback = "http://[::1]:18765/oauth?handle=client"
            params = {**self.authorize_params, "client_id": native.client_id, "redirect_uri": callback}
            waiting = await self.client.get("/authorize", params=params)
            self.assertEqual(waiting.status_code, 200)
            self.assertNotIn("location", waiting.headers)
            self.assertIn('name="pin"', waiting.text)
            flow = re.search('name="flow" value="([^"]+)"', waiting.text)[1]
            before_registration = await self.client.post("/authorize", data={"pin": PIN, "flow": flow})
            self.assertEqual(before_registration.status_code, 403)
            self.assertNotIn("location", before_registration.headers)
            self.assertEqual(store.pending_callbacks(native.client_id, 0), [callback])
            self.assertEqual(store.pending_callbacks(CLIENT_ID, 0), [])

            app_callback = "com.example.editor:/oauth"
            native = replace(native, redirects=(RedirectRule(callback, any_port=True), RedirectRule(app_callback)))
            registry.update(registry.read()[native.client_id], native)
            store.forget_callback(native.client_id, callback)
            approval = await self.client.post("/authorize", data={"pin": PIN, "flow": flow})
            self.assertEqual(approval.status_code, 303)
            other_port = await self.client.get("/authorize", params={
                **params, "redirect_uri": "http://[::1]:28765/oauth?handle=client",
            })
            self.assertEqual(other_port.status_code, 200)
            self.assertNotIn("中批准此回调", other_port.text)
            wrong_path = await self.client.get("/authorize", params={
                **params, "redirect_uri": "http://[::1]:28765/different?handle=client",
            })
            self.assertIn("中批准此回调", wrong_path.text)
            native_page = await self.client.get("/authorize", params={**params, "redirect_uri": app_callback})
            self.assertEqual(native_page.status_code, 200)
            self.assertIn("com.example.editor:", native_page.headers["content-security-policy"])
            redirect = urlsplit(approval.headers["location"])
            self.assertEqual(redirect.port, 18765)
            code = parse_qs(redirect.query)["code"][0]
            exchange = {"grant_type": "authorization_code", "client_id": native.client_id,
                        "redirect_uri": callback, "code": code, "code_verifier": VERIFIER}
            wrong_client = await self.client.post("/token", data={**exchange, "client_id": CLIENT_ID, "client_secret": SECRET})
            self.assertEqual(wrong_client.json()["error"], "invalid_grant")
            wrong_port = await self.client.post("/token", data={**exchange, "redirect_uri": callback.replace(":18765", ":28765")})
            self.assertEqual(wrong_port.json()["error"], "invalid_grant")
            issued = await self.client.post("/token", data=exchange)
            self.assertEqual(issued.status_code, 200)
            self.assertEqual((await self.rpc(issued.json()["access_token"], "tools/list")).status_code, 200)
            registry.update(native, None)
            self.assertEqual((await self.rpc(issued.json()["access_token"], "tools/list")).status_code, 401)
            self.assertEqual((await self.rpc(existing, "tools/list")).status_code, 200)

    async def test_browser_approval_without_cookies(self):
        flow = await self.consent()
        # A second tab can load the approval page before the first is submitted.
        second_page = await self.client.get("/authorize", params=self.authorize_params)
        self.assertEqual(second_page.headers["Referrer-Policy"], "same-origin")
        self.assertIn("form-action 'self' https://client.example.test", second_page.headers["Content-Security-Policy"])
        self.client.cookies.clear()
        form = {"pin": PIN, "flow": flow}
        unverified = await self.client.post("/authorize", data=form)
        self.assertEqual(unverified.status_code, 400)
        cross_origin = await self.client.post("/authorize", data=form, headers={"Origin": "https://untrusted.example"})
        self.assertEqual(cross_origin.status_code, 400)
        approved = await self.client.post("/authorize", data=form, headers={"Origin": ISSUER})
        self.assertEqual(approved.status_code, 303)
        self.assertTrue(approved.headers["location"].startswith(REDIRECT))
        replay = await self.client.post("/authorize", data=form, headers={"Origin": ISSUER})
        self.assertEqual(replay.status_code, 400)
        self.assertIn("expired or was already used", replay.json()["error_description"])

    async def test_issued_tokens_survive_app_restart(self):
        async with self.app.router.lifespan_context(self.app):
            issued = (await self.exchange(await self.oauth_code())).json()
        database = self.state / "oauth.sqlite3"
        self.assertEqual(database.stat().st_mode & 0o777, 0o600)
        for field in ("access_token", "refresh_token"):
            self.assertNotIn(issued[field].encode(), database.read_bytes())

        restarted = create_app(self.settings).public
        async with restarted.router.lifespan_context(restarted), AsyncClient(
            transport=ASGITransport(app=restarted), base_url=ISSUER,
        ) as self.client:
            self.assertEqual((await self.rpc(issued["access_token"], "tools/list")).status_code, 200)
            refresh = {"grant_type": "refresh_token", "refresh_token": issued["refresh_token"]}
            refreshed = await self.client.post("/token", data=refresh, auth=(CLIENT_ID, SECRET))
            self.assertEqual(refreshed.status_code, 200)
            self.assertEqual(refreshed.json()["refresh_token"], issued["refresh_token"])
            self.assertEqual((await self.rpc(refreshed.json()["access_token"], "tools/list")).status_code, 200)

        rotated = create_app(replace(self.settings, client_secret="new-client-secret-1234567890")).public
        async with rotated.router.lifespan_context(rotated), AsyncClient(
            transport=ASGITransport(app=rotated), base_url=ISSUER,
        ) as self.client:
            self.assertEqual((await self.rpc(issued["access_token"], "tools/list")).status_code, 401)
            expired = await self.client.post("/token", data=refresh, auth=(CLIENT_ID, "new-client-secret-1234567890"))
            self.assertEqual(expired.json()["error"], "invalid_grant")

    async def test_mcp_tools_and_policy(self):
        async with self.app.router.lifespan_context(self.app):
            token = (await self.exchange(await self.oauth_code())).json()["access_token"]
            initialized = await self.rpc(token, "initialize", {
                "protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "test", "version": "1"},
            })
            self.assertEqual(initialized.json()["result"]["serverInfo"]["name"], "arch-remote-mcp")
            self.assertEqual((await self.rpc(token, "tools/list", Origin="https://untrusted.example")).status_code, 403)
            names = {item["name"] for item in (await self.rpc(token, "tools/list")).json()["result"]["tools"]}
            self.assertEqual(names, {"list_files", "read_file", "write_file", "run_shell"})

            outside = self.root / "outside.txt"
            outside.write_text("outside content")
            (self.workspace / "safe.txt").write_text("inside content")
            (self.workspace / ".env").write_text("private")
            (self.workspace / "alias").symlink_to(outside)
            os.link(outside, self.workspace / "linked")
            listing = (await self.tool(token, "list_files"))["content"][0]["text"]
            self.assertIn("safe.txt", listing)
            self.assertNotIn(".env", listing)
            self.assertNotIn("alias", listing)
            self.assertEqual((await self.tool(token, "read_file", path="safe.txt"))["content"][0]["text"], "inside content")
            absolute = await self.tool(token, "read_file", path=str(self.workspace / "safe.txt"))
            self.assertEqual(absolute["content"][0]["text"], "inside content")
            with patch.object(Workspace, "sandboxed", return_value=(0, b"", b"", False)) as shell:
                result = await self.tool(token, "run_shell", subdir=str(self.workspace), command="pwd")
                self.assertFalse(result["isError"])
                self.assertEqual(shell.await_args.kwargs["parts"], ())
            for name in (str(self.workspace / "../outside.txt"), "../outside.txt", str(outside), "alias", "linked", "./.env"):
                self.assertTrue((await self.tool(token, "read_file", path=name))["isError"], name)
            with patch.object(ApprovalBroker, "request", return_value="deny") as confirm:
                self.assertTrue((await self.tool(token, "write_file", path="new.txt", content="new"))["isError"])
                self.assertTrue((await self.tool(token, "run_shell", command="pwd && echo needs-approval"))["isError"])
                self.assertEqual(confirm.await_count, 2)
                self.assertFalse((self.workspace / "new.txt").exists())
            with patch.object(ApprovalBroker, "request", return_value="allow"):
                self.assertFalse((await self.tool(token, "write_file", path="nested/new.txt", content="new"))["isError"])
            self.assertEqual((self.workspace / "nested/new.txt").read_text(), "new")
            policy = json.loads(self.policy.read_text())
            policy["tools"]["read_file"] = "deny"
            self.policy.write_text(json.dumps(policy))
            self.assertTrue((await self.tool(token, "read_file", path="safe.txt"))["isError"])
            self.policy.write_text("{")
            self.assertTrue((await self.tool(token, "list_files"))["isError"])
            audit = [json.loads(line) for line in (self.state / "audit.jsonl").read_text().splitlines()]
            self.assertIn("approved", {entry["status"] for entry in audit})
            self.assertIn("denied", {entry["status"] for entry in audit})
            self.assertTrue(any("command_sha256" in entry for entry in audit))

    async def test_directory_grants_take_effect_and_can_be_revoked_live(self):
        async with self.app.router.lifespan_context(self.app):
            token = (await self.exchange(await self.oauth_code())).json()["access_token"]
            schema = (await self.rpc(token, "tools/list")).json()["result"]["tools"]
            shell_schema = next(tool["inputSchema"] for tool in schema if tool["name"] == "run_shell")
            self.assertIn("subdir", shell_schema["properties"])
            (self.workspace / "project").mkdir()
            (self.workspace / "project-other").mkdir()
            granted = {"read": "allow", "write": "allow", "shell": "allow"}
            save_directory_rule(self.policy, "workspace/project", {}, granted)
            self.assertEqual(self.policy.stat().st_mode & 0o777, 0o600)
            with self.assertRaises(Denied):
                save_directory_rule(self.policy, "workspace/project", {}, {"shell": "deny"})
            with patch.object(ApprovalBroker, "request", return_value="deny") as confirm, patch.object(
                Workspace, "sandboxed", return_value=(0, b"shell output", b"", False),
            ) as shell:
                for filename in ("one.txt", "nested/two.txt"):
                    result = await self.tool(token, "write_file", path=f"project/{filename}", content=filename)
                    self.assertFalse(result["isError"])
                result = await self.tool(token, "run_shell", subdir="project", command="printf hello > result")
                self.assertFalse(result["isError"])
                self.assertEqual(shell.await_args.kwargs, {
                    "readonly": False, "parts": ("project",), "profile": SandboxProfile(),
                })
                confirm.assert_not_awaited()

                self.assertTrue((await self.tool(token, "write_file", path="project-other/no.txt", content="x"))["isError"])
                self.assertTrue((await self.tool(token, "run_shell", subdir="project-other", command="echo ask"))["isError"])
                self.assertTrue((await self.tool(token, "run_shell", subdir="project", command="sudo true"))["isError"])
                self.assertEqual(confirm.await_count, 2)

                save_directory_rule(self.policy, "workspace/project/nested", {}, {"write": "deny"})
                result = await self.tool(token, "run_shell", subdir="project", command="cat one.txt")
                self.assertFalse(result["isError"])
                self.assertEqual(shell.await_args.kwargs, {
                    "readonly": True, "parts": ("project",), "profile": SandboxProfile(),
                })
                result = await self.tool(token, "write_file", path="project/nested/two.txt", content="denied")
                self.assertTrue(result["isError"])
                save_directory_rule(self.policy, "workspace/project/nested", {"write": "deny"}, {"read": "deny"})
                self.assertTrue((await self.tool(token, "read_file", path="project/nested/two.txt"))["isError"])
                self.assertTrue((await self.tool(token, "run_shell", subdir="project", command="cat one.txt"))["isError"])
                self.assertEqual(shell.await_count, 2)

                save_directory_rule(self.policy, "workspace/project/nested", {"read": "deny"}, {})
                save_directory_rule(self.policy, "workspace/project", granted, {})
                self.assertTrue((await self.tool(token, "run_shell", subdir="project", command="echo ask again"))["isError"])
                self.assertTrue((await self.tool(token, "write_file", path="project/three.txt", content="x"))["isError"])
                self.assertEqual(confirm.await_count, 4)

    async def test_shell_timeout_is_optional(self):
        async with self.app.router.lifespan_context(self.app):
            token = (await self.exchange(await self.oauth_code())).json()["access_token"]
            schema = (await self.rpc(token, "tools/list")).json()["result"]["tools"]
            shell_schema = next(tool["inputSchema"] for tool in schema if tool["name"] == "run_shell")
            self.assertNotIn("timeout", shell_schema["required"])
            self.assertIsNone(shell_schema["properties"]["timeout"]["default"])
            save_directory_rule(self.policy, "workspace", {}, {"shell": "allow"})
            with patch.object(Workspace, "sandboxed", return_value=(0, b"ok", b"", False)) as shell:
                for args, effective in (({}, None), ({"timeout": None}, None), ({"timeout": ""}, None),
                                        ({"timeout": 15}, 15)):
                    with self.subTest(args=args):
                        result = await self.tool(token, "run_shell", command="echo check", subdir="workspace", **args)
                        self.assertFalse(result["isError"], result)
                        self.assertEqual(shell.await_args.args[1], effective)
                for invalid in (0, 121):
                    result = await self.tool(token, "run_shell", command="echo check", subdir="workspace",
                                             timeout=invalid)
                    self.assertTrue(result["isError"], result)

    async def test_shell_profiles_reload_and_inherit(self):
        async with self.app.router.lifespan_context(self.app):
            token = (await self.exchange(await self.oauth_code())).json()["access_token"]
            save_directory_rule(self.policy, "workspace/project", {}, {"shell": "allow", "write": "allow"})
            root = {"tmp_mib": 96, "environment": {"BUILD_MODE": "test"}}
            child = {"mount": "readonly", "proc": False}
            save_policy_section(self.policy, "sandbox", "workspace", {}, root)
            save_policy_section(self.policy, "sandbox", "workspace/project/data", {}, child)
            with patch.object(Workspace, "sandboxed", return_value=(0, b"", b"", False)) as shell:
                result = await self.tool(token, "run_shell", subdir="project/data", command="echo test")
                self.assertFalse(result["isError"])
                self.assertEqual(shell.await_args.kwargs["profile"], SandboxProfile(**(root | child)))
                result = await self.tool(token, "run_shell", subdir="project", command="echo test")
                self.assertFalse(result["isError"])
                self.assertEqual(shell.await_args.kwargs["profile"], SandboxProfile(mount="readonly", **root))
                await self.tool(token, "run_shell", subdir="project/data/subdir", command="echo test")
                self.assertFalse(shell.await_args.kwargs["profile"].proc)
                save_policy_section(self.policy, "sandbox", "workspace/project/data", child, {})
                await self.tool(token, "run_shell", subdir="project", command="echo test")
                self.assertEqual(shell.await_args.kwargs["profile"], SandboxProfile(**root))
                with self.assertRaises(Denied):
                    save_policy_section(self.policy, "sandbox", "workspace/project", {}, {"resources": {"host": "/etc"}})

    async def test_external_folder_path_and_permissions_reload_live(self):
        async with self.app.router.lifespan_context(self.app):
            token = (await self.exchange(await self.oauth_code())).json()["access_token"]
            outside = self.root / ".external-project"
            replacement = self.root / "second-project"
            outside.mkdir()
            replacement.mkdir()
            scope = f"{LEGACY_PREFIX}/notes"
            save_folder(self.policy, "notes", None, outside, permissions={"read": "ask"})
            listed = await self.tool(token, "list_files", subdir=LEGACY_PREFIX)
            self.assertIn("notes/", listed["content"][0]["text"])
            with patch.object(ApprovalBroker, "request", return_value="deny") as confirm:
                denied = await self.tool(token, "list_files", subdir=scope)
                self.assertTrue(denied["isError"])
                denied = await self.tool(token, "write_file", path=f"{scope}/notes.txt", content="needs local approval")
                self.assertTrue(denied["isError"])
                self.assertEqual(confirm.await_count, 2)
            rule = {"read": "allow", "write": "allow", "shell": "allow"}
            save_directory_rule(self.policy, "notes", {"read": "ask"}, rule)
            listed = await self.tool(token, "list_files", subdir=LEGACY_PREFIX)
            self.assertIn("notes/", listed["content"][0]["text"])
            with patch.object(Workspace, "sandboxed", autospec=True, return_value=(0, b"", b"", False)) as shell:
                self.assertFalse((await self.tool(token, "run_shell", subdir=scope, command="echo test"))["isError"])
                self.assertEqual(shell.await_args.args[0].root, outside)
                self.assertFalse(shell.await_args.kwargs["readonly"])
            posted = await self.tool(token, "write_file", path=f"{scope}/notes.txt", content="outside")
            self.assertFalse(posted["isError"])
            self.assertEqual((outside / "notes.txt").read_text(), "outside")
            save_folder(self.policy, "notes", outside, replacement)
            posted = await self.tool(token, "write_file", path=f"{scope}/notes.txt", content="new directory")
            self.assertFalse(posted["isError"])
            self.assertEqual((replacement / "notes.txt").read_text(), "new directory")
            self.assertEqual((outside / "notes.txt").read_text(), "outside")
            save_directory_rule(self.policy, "notes", rule, {**rule, "write": "deny"})
            self.assertTrue((await self.tool(token, "write_file", path=f"{scope}/notes.txt", content="denied"))["isError"])
            self.assertFalse((await self.tool(token, "read_file", path=f"{scope}/notes.txt"))["isError"])
            save_directory_rule(self.policy, "notes", {**rule, "write": "deny"}, {"read": "deny"})
            listed = await self.tool(token, "list_files", subdir=LEGACY_PREFIX)
            self.assertNotIn("notes/", listed["content"][0]["text"])
            with patch.object(Workspace, "sandboxed", return_value=(0, bytes(self.workspace), b"", False)) as shell:
                self.assertFalse((await self.tool(token, "run_shell", subdir=".", command="pwd"))["isError"])
                shell.assert_awaited_once()
            save_folder(self.policy, "notes", replacement, None)
            self.assertTrue((await self.tool(token, "read_file", path=f"{scope}/notes.txt"))["isError"])

    async def test_long_shell_command_is_allowed(self):
        async with self.app.router.lifespan_context(self.app):
            token = (await self.exchange(await self.oauth_code())).json()["access_token"]
            save_directory_rule(self.policy, "workspace", {}, {"shell": "allow"})
            long_command = "echo " + "a" * 5000
            with patch.object(Workspace, "sandboxed", return_value=(0, b"ok\n", b"", False)) as shell:
                result = await self.tool(token, "run_shell", subdir="workspace", command=long_command)
                self.assertFalse(result["isError"])
                self.assertEqual(shell.await_args.args[0][-1], long_command)
            self.assertTrue((await self.tool(token, "run_shell", subdir="workspace", command="   "))["isError"])
            self.assertTrue((await self.tool(token, "run_shell", subdir="workspace", command="echo a\x00b"))["isError"])


@unittest.skipUnless(os.environ.get("RUN_SANDBOX_TESTS") == "1", "requires host user namespaces")
class SandboxTest(unittest.IsolatedAsyncioTestCase):
    async def test_shell_loads_only_the_selected_ssh_configuration(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            configs = root / "ssh"
            target = configs / "test-host"
            target.mkdir(parents=True)
            (target / "ssh_config").write_text(
                "Host test-host\n HostName example.test\n IdentityAgent none\n"
                " UserKnownHostsFile /etc/ssh/arch-mcp-known-hosts\n StrictHostKeyChecking yes\n"
            )
            (target / "known_hosts").write_text("# trusted host keys\n")
            work = root / "workspace"
            work.mkdir()
            workspace = Workspace(work, 8192, ssh_config=configs)
            profile = SandboxProfile(ssh_target="test-host", network="host", host_passwd=True)
            code, stdout, stderr, _ = await workspace.sandboxed(
                ["/usr/bin/ssh", "-G", "-T", "test-host"], 5, readonly=True, profile=profile,
            )
            self.assertEqual(code, 0, stderr)
            self.assertIn(b"hostname example.test\n", stdout)
            self.assertIn(b"userknownhostsfile /etc/ssh/arch-mcp-known-hosts\n", stdout)
            self.assertIn(b"identityagent none\n", stdout)
            code, _, stderr, _ = await workspace.sandboxed(
                ["/usr/bin/test", "!", "-e", "/etc/ssh/ssh_config"], 5, readonly=True,
                profile=replace(profile, network="offline"),
            )
            self.assertEqual(code, 0, stderr)

    async def test_host_passwd_is_an_explicit_readonly_mount(self):
        with TemporaryDirectory() as temporary:
            workspace = Workspace(Path(temporary), 1024)
            code, _, stderr, _ = await workspace.sandboxed(
                ["/usr/bin/test", "!", "-e", "/etc/passwd"], 5, readonly=True,
            )
            self.assertEqual(code, 0, stderr)
            probe = (
                "sha256sum /etc/passwd && "
                "awk '$5 == \"/etc/passwd\" && $6 ~ /^ro(,|$)/ { found=1 } END { exit !found }' /proc/self/mountinfo && "
                "test ! -e /etc/shadow && test ! -e \"$HOME/.ssh\""
            )
            code, stdout, stderr, _ = await workspace.sandboxed(
                ["/usr/bin/bash", "-c", probe], 5, readonly=True,
                profile=SandboxProfile(host_passwd=True),
            )
            self.assertEqual(code, 0, stderr)
            self.assertEqual(stdout.split()[0], hashlib.sha256(Path("/etc/passwd").read_bytes()).hexdigest().encode())

    async def test_network_access_requires_the_host_profile(self):
        async def echo(reader, writer):
            try:
                writer.write(await reader.readexactly(4))
                await writer.drain()
            finally:
                writer.close()
                await writer.wait_closed()

        async with await asyncio.start_server(echo, "127.0.0.1", 0) as server:
            port = server.sockets[0].getsockname()[1]
            with TemporaryDirectory() as temporary:
                workspace = Workspace(Path(temporary), 1024)
                argv = ["/usr/bin/python", "-c",
                        "import socket, ssl, sys; "
                        "assert ssl.create_default_context().cert_store_stats()['x509_ca']; "
                        "sock = socket.create_connection(('localhost', int(sys.argv[1])), timeout=2); "
                        "sock.sendall(b'ping'); assert sock.recv(4) == b'ping'", str(port)]
                code, _, stderr, _ = await workspace.sandboxed(
                    argv, 5, readonly=True, profile=SandboxProfile(network="host"),
                )
                self.assertEqual(code, 0, stderr)
                code, _, stderr, _ = await workspace.sandboxed(
                    ["/usr/bin/python", "-c",
                     "import socket, sys; socket.create_connection(('127.0.0.1', int(sys.argv[1])), timeout=2)",
                     str(port)], 5, readonly=True,
                )
                self.assertNotEqual(code, 0)
                self.assertIn(b"ConnectionRefusedError", stderr)

    async def test_shell_profile_is_applied_to_real_mounts(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            workspace = Workspace(root / "workspace", 512)
            workspace.root.mkdir()
            profile = SandboxProfile(mount="readonly", proc=False, tmp_mib=16,
                                     environment={"BUILD_MODE": "test"})
            command = (
                "set -e; test ! -e /proc/self; test \"$BUILD_MODE\" = test; "
                "if touch new-file; then exit 1; fi; "
                "test \"$(stat -fc '%b %S' /tmp)\" = '4096 4096'"
            )
            code, _, stderr, _ = await workspace.sandboxed(
                ["/usr/bin/bash", "-c", command], 5, readonly=False, profile=profile,
            )
            self.assertEqual(code, 0, stderr)
            self.assertFalse((workspace.root / "new-file").exists())

    async def test_shell_mounts_only_the_selected_directory(self):
        with TemporaryDirectory() as temporary:
            workspace = Workspace(Path(temporary), 256)
            (workspace.root / "project").mkdir()
            (workspace.root / "sibling").mkdir()
            (workspace.root / "sibling" / "private.txt").write_text("outside selected directory")
            (workspace.root / "project" / "alias").symlink_to("../sibling/private.txt")
            code, _, stderr, _ = await workspace.sandboxed(
                ["/usr/bin/bash", "-c", "set -e; test ! -e ../sibling/private.txt; test ! -e alias; echo ok > result"],
                5, readonly=False, parts=("project",),
            )
            self.assertEqual(code, 0, stderr)
            self.assertEqual((workspace.root / "project" / "result").read_text(), "ok\n")
            self.assertFalse((workspace.root / "result").exists())

    async def test_shell_boundaries_and_timeout(self):
        with TemporaryDirectory() as path:
            root = Path(path)
            outside = root / "private"
            outside.write_text("host-only")
            workspace = Workspace(root / "workspace", 256)
            workspace.root.mkdir()
            command = (
                f"set -e; test ! -e '{outside}'; test -z \"${{ADMIN_PIN:-}}\"; "
                f"test \"$PWD\" = '{workspace.root}'; test ! -e /workspace; "
                "/usr/bin/python -c 'import socket; assert socket.if_nameindex() == [(1, \"lo\")]'; "
                "echo sandbox > result"
            )
            with patch.dict(os.environ, {"ADMIN_PIN": PIN}):
                code, _, stderr, _ = await workspace.sandboxed(
                    ["/usr/bin/bash", "-c", command], 5, readonly=False,
                )
            self.assertEqual(code, 0, stderr)
            self.assertEqual((workspace.root / "result").read_text().strip(), "sandbox")
            code, _, _, _ = await workspace.sandboxed(
                ["/usr/bin/bash", "-c", "echo blocked > result"], 5, readonly=True,
            )
            self.assertNotEqual(code, 0)
            self.assertEqual((workspace.root / "result").read_text().strip(), "sandbox")
            code, stdout, stderr, truncated = await workspace.sandboxed(
                ["/usr/bin/bash", "-c", "printf '%05000d' 1"], 5, readonly=True,
            )
            self.assertEqual(code, 0)
            self.assertEqual(len(stdout) + len(stderr), 256)
            self.assertTrue(truncated)
            with self.assertRaises(TimeoutError):
                await workspace.sandboxed(
                    ["/usr/bin/bash", "-c", "sleep 30 & wait"], 1, readonly=True,
                )


if __name__ == "__main__":
    unittest.main()
