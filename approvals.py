"""In-memory approval requests shared by MCP and the local admin app."""
import asyncio
import logging
import secrets
import shutil
import sys
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Literal

from policy_guard import Policy, display_text

LOG = logging.getLogger("arch-remote-mcp")
Outcome = Literal["allow", "remember", "deny"]


@dataclass
class Approval:
    tool: str
    summary: str
    fields: list[tuple[str, str]]
    body: str = ""
    remember: str | None = None
    client: str | None = None
    id: str = field(default_factory=lambda: secrets.token_urlsafe(12))
    created: float = field(default_factory=time.time)
    deadline: float = 0.0
    outcome: Outcome | None = None
    decided_by: str | None = None
    decided_at: float | None = None
    future: asyncio.Future[Outcome] | None = field(default=None, repr=False)

    def to_json(self) -> dict:
        return {
            "id": self.id, "tool": self.tool, "summary": self.summary,
            "fields": self.fields, "body": self.body, "remember": self.remember,
            "client": self.client, "created": self.created, "deadline": self.deadline,
            "outcome": self.outcome, "decided_by": self.decided_by, "decided_at": self.decided_at,
        }


class ApprovalBroker:
    def __init__(self) -> None:
        self.pending: dict[str, Approval] = {}
        self.recent: deque[Approval] = deque(maxlen=50)
        self.listeners: set[asyncio.Queue[str]] = set()
        self.notification: asyncio.Task | None = None
        self.last_notification = 0.0
        self.notification_error: str | None = None

    def subscribe(self) -> asyncio.Queue[str]:
        queue: asyncio.Queue[str] = asyncio.Queue(maxsize=1)
        self.listeners.add(queue)
        return queue

    def publish(self, event: str) -> None:
        for queue in self.listeners:
            if not queue.full():
                queue.put_nowait(event)

    def notify(self) -> None:
        now = time.monotonic()
        if (self.notification is not None and not self.notification.done()) or now - self.last_notification < 3:
            return
        self.last_notification = now
        self.notification = asyncio.create_task(self.send_notification())

    async def send_notification(self) -> None:
        executable = shutil.which("notify-send", path="/usr/bin")
        if sys.platform == "darwin":
            args = ["/usr/bin/osascript", "-e", 'display notification "请打开本机管理界面的审批页。" with title "Arch MCP 有请求待审批"']
        elif executable:
            args = [executable, "--app-name=Arch MCP", "Arch MCP 有请求待审批", "请打开本机管理界面的审批页。"]
        else:
            self.notification_error = "系统没有 notify-send。"
            return
        process = None
        try:
            process = await asyncio.create_subprocess_exec(
                *args,
                stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL,
            )
            await asyncio.wait_for(process.wait(), timeout=5)
            self.notification_error = "桌面通知发送失败。" if process.returncode else None
        except (OSError, TimeoutError):
            self.notification_error = "桌面通知服务不可用。"
        finally:
            if process is not None and process.returncode is None:
                try:
                    process.kill()
                except ProcessLookupError:
                    pass
                await process.wait()
            self.publish("status")

    async def request(self, policy: Policy, approval: Approval) -> Outcome:
        approval.future = asyncio.get_running_loop().create_future()
        approval.deadline = time.time() + policy.confirm_timeout
        self.pending[approval.id] = approval
        self.publish("approvals")
        prompt = asyncio.create_task(self.prompt(approval))
        try:
            async with asyncio.timeout(policy.confirm_timeout):
                return await asyncio.shield(approval.future)
        except TimeoutError:
            self.resolve(approval.id, "deny", "timeout")
            return "deny"
        except asyncio.CancelledError:
            self.resolve(approval.id, "deny", "cancelled")
            raise
        finally:
            prompt.cancel()
            await asyncio.gather(prompt, return_exceptions=True)
            self.pending.pop(approval.id, None)
            self.recent.appendleft(approval)
            self.publish("approvals")

    async def prompt(self, approval: Approval) -> None:
        executable = shutil.which("zenity", path="/usr/bin")
        process = None
        native = sys.platform == "darwin"
        if not native and executable is None:
            self.notification_error = "系统没有 Zenity，可以在本页处理审批。"
            self.publish("status")
            return
        remember = "允许并记住"
        sections = [approval.summary, "\n".join(f"{name}  {value}" for name, value in approval.fields),
                    approval.body, approval.remember or ""]
        text = display_text("\n\n".join(part for part in sections if part))
        if native:
            from macos_support import DIALOG
            # No command text is interpolated into AppleScript.
            args = ["/usr/bin/osascript", "-e", DIALOG, "--", text, "yes" if approval.remember else "no"]
        else:
            args = [executable, "--question", "--title=Arch MCP 请求审批", "--no-markup", "--width=680",
                    "--default-cancel", "--ok-label=允许一次", "--cancel-label=拒绝",
                    *(("--extra-button=" + remember,) if approval.remember else ()), "--text=" + text]
        try:
            process = await asyncio.create_subprocess_exec(
                *args,
                stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
            )
            stdout, stderr = await process.communicate()
            if native:
                answer = stdout.decode(errors="replace").strip()
                actions = {"允许一次": "allow", remember: "remember", "拒绝": "deny"}
                if process.returncode or answer not in actions:
                    self.notification_error = "macOS 弹窗不可用，请在本页审批。"
                    self.publish("status")
                    return
                self.notification_error = None
                self.resolve(approval.id, actions[answer], "owner")
                return
            diagnostic = stderr.decode(errors="replace").lower()
            display_error = any(message in diagnostic for message in ("cannot open display", "failed to open display",
                                                                      "unable to init server", "no display"))
            if process.returncode not in (0, 1) or display_error:
                self.notification_error = "Zenity 无法显示审批，请在本页处理。"
                self.publish("status")
                return
            self.notification_error = None
            outcome = "remember" if stdout.decode(errors="replace").strip() == remember else (
                "allow" if process.returncode == 0 else "deny"
            )
            self.resolve(approval.id, outcome, "owner")
        except OSError:
            self.notification_error = "系统弹窗无法启动，请在本页处理。"
            self.publish("status")
        finally:
            if process is not None and process.returncode is None:
                try:
                    process.kill()
                except ProcessLookupError:
                    pass
                await process.communicate()

    def resolve(self, approval_id: str, outcome: Outcome, decided_by: str) -> bool:
        approval = self.pending.get(approval_id)
        if approval is None or approval.future is None or approval.future.done():
            return False
        if outcome == "remember" and not approval.remember:
            return False
        expired = time.time() >= approval.deadline
        approval.outcome = "deny" if expired else outcome
        approval.decided_by = "timeout" if expired else decided_by
        approval.decided_at = time.time()
        approval.future.set_result(approval.outcome)
        self.publish("approvals")
        return not expired
