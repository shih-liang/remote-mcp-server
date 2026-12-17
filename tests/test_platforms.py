from pathlib import Path
import plistlib
import socket
import os
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import AsyncMock, Mock, patch

from approvals import ApprovalBroker, Approval
from macos_support import DIALOG, peer_uid, probe, seatbelt, run_native
from policy_guard import Denied, SandboxProfile, Policy
from setup_local import initialize, agent_definition


class Platforms(unittest.IsolatedAsyncioTestCase):
    def test_new_devices_have_separate_credentials_and_no_shares(self):
        with TemporaryDirectory() as tmp:
            devices = [Path(tmp) / name for name in ("A", "B")]
            values = []
            for config in devices:
                initialize(config)
                env = config / "service.env"
                before = env.read_text()
                initialize(config)
                self.assertEqual(before, env.read_text())
                self.assertEqual(env.stat().st_mode & 0o777, 0o600)
                self.assertFalse(Policy.load(config / "policy.json").folders)
                values.append(dict(line.split("=", 1) for line in before.splitlines() if line and not line.startswith("#")))
                agent = plistlib.dumps(agent_definition("/bin/uv", config))
                self.assertNotIn(values[-1]["ADMIN_PIN"].encode(), agent)
            for key in ("OAUTH_CLIENT_ID", "OAUTH_CLIENT_SECRET", "ADMIN_PIN"):
                self.assertNotEqual(values[0][key], values[1][key])

    def test_seatbelt_rules(self):
        rules = seatbelt(SandboxProfile(), True)
        self.assertIn("(deny default)", rules)
        self.assertNotIn("network-outbound", rules)
        write = '(allow file-write* (subpath (param "SHARE")))'
        self.assertNotIn(write, rules)
        self.assertNotIn(write, seatbelt(SandboxProfile(mount="readonly"), False))
        connected = seatbelt(SandboxProfile(network="host"), False)
        self.assertIn(write, connected)
        self.assertIn("network-outbound", connected)
        with self.assertRaises(Denied):
            seatbelt(SandboxProfile(devices="render"), True)

    async def test_native_dialog_treats_command_as_data(self):
        broker = ApprovalBroker()
        item = Approval("run_shell", "test", [], body='say "untrusted"', remember="remember")
        process = Mock(returncode=0, communicate=AsyncMock(return_value=("允许并记住\n".encode(), b"")))
        with patch("approvals.sys.platform", "darwin"), patch(
            "approvals.asyncio.create_subprocess_exec", return_value=process,
        ) as start, patch.object(broker, "resolve") as resolve:
            await broker.prompt(item)
        self.assertNotIn(item.body, DIALOG)
        self.assertIn(item.body, start.await_args.args[-2])
        resolve.assert_called_once_with(item.id, "remember", "owner")

    @unittest.skipUnless(sys.platform == "darwin", "requires macOS")
    async def test_native_isolation_and_peer(self):
        left, right = socket.socketpair()
        with left, right:
            self.assertEqual(peer_uid(left.fileno()), os.getuid())
        await probe()
        from workspace import Workspace
        with TemporaryDirectory(prefix="mcp native ") as tmp:
            root = Path(tmp).resolve()
            work = Workspace(root, 1024)
            code, out, err, _ = await run_native(work, ["/bin/bash", "-c", "echo test > file && /bin/cat file"],
                                                 5, False, (), SandboxProfile())
            self.assertEqual(code, 0, err)
            self.assertEqual(out, b"test\n")
            self.assertEqual(work.read_file(("file",)), "test\n")
