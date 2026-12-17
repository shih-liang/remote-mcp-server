"""Native macOS integration. Shell commands require Seatbelt."""
import asyncio
import ctypes
import fcntl
import os
from pathlib import Path
from tempfile import TemporaryDirectory

from policy_guard import Denied, SandboxProfile

SANDBOX = "/usr/bin/sandbox-exec"
DIALOG = """
on run argv
    set choices to {"拒绝", "允许一次"}
    if item 2 of argv is "yes" then set choices to {"拒绝", "允许一次", "允许并记住"}
    try
        set answer to display dialog (item 1 of argv) with title "Arch MCP 请求审批" buttons choices default button 1 cancel button 1
        return button returned of answer
    on error number -128
        return "拒绝"
    end try
end run
"""


def peer_uid(fd: int) -> int:
    uid, gid = ctypes.c_uint(), ctypes.c_uint()
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.getpeereid(fd, ctypes.byref(uid), ctypes.byref(gid)):
        raise OSError(ctypes.get_errno(), "getpeereid failed")
    return uid.value


def check_path(fd: int, expected: Path) -> None:
    # Darwin F_GETPATH returns the actual spelling on case-insensitive volumes.
    raw = fcntl.fcntl(fd, getattr(fcntl, "F_GETPATH", 50), bytes(1024))
    if Path(os.fsdecode(raw.split(b"\0", 1)[0])) != expected:
        raise Denied("Use the exact on-disk path, including capitalization.")


def validate_profile(profile: SandboxProfile) -> None:
    if (profile.host_passwd or profile.ssh_target or profile.devices != "minimal"
            or not profile.proc or profile.tmp_mib != 64):
        raise Denied("macOS cannot apply Linux-specific passwd, SSH, DRM, proc or tmpfs settings.")


def seatbelt(profile: SandboxProfile, readonly: bool) -> str:
    validate_profile(profile)
    rules = """
(version 1)
(deny default)
(allow process-exec process-fork sysctl-read)
(allow signal process-info* (target same-sandbox))
(allow file-read* (literal "/"))
(allow file-read-metadata (literal "/usr") (literal "/System") (literal "/private")
    (literal "/private/var") (literal "/dev") (literal "/etc") (literal "/var"))
(allow file-read* file-map-executable
    (subpath "/bin") (subpath "/sbin") (subpath "/usr/bin") (subpath "/usr/sbin")
    (subpath "/System/Volumes/Preboot/Cryptexes/OS/usr/lib")
    (subpath "/System/Volumes/Preboot/Cryptexes/OS/System/Library")
    (subpath "/private/preboot/Cryptexes/OS/usr/lib")
    (subpath "/private/preboot/Cryptexes/OS/System/Library")
    (subpath "/usr/lib") (subpath "/usr/share") (subpath "/System/Library")
    (literal "/dev/random") (literal "/dev/urandom") (literal "/dev/zero")
    (literal "/private/etc/localtime") (subpath "/private/var/db/timezone")
    (subpath (param "SHARE")))
(allow file-read* file-write* (literal "/dev/null") (subpath (param "SCRATCH")))
(allow mach-lookup (global-name "com.apple.system.opendirectoryd.libinfo"))
"""
    if not readonly and profile.mount != "readonly":
        rules += '(allow file-write* (subpath (param "SHARE")))\n'
        rules += '(deny file-write-unlink (literal (param "SHARE")))\n'
    if profile.network == "host":
        rules += """
(allow network-outbound (remote ip "*:*"))
(allow mach-lookup (global-name "com.apple.mDNSResponder") (global-name "com.apple.SystemConfiguration.configd"))
(allow file-read* (literal "/private/etc/hosts") (literal "/private/var/run/resolv.conf")
    (subpath "/private/etc/ssl") (literal "/private/etc/services"))
"""
    return rules


async def run_native(workspace, argv, timeout, readonly, parts, profile):
    rules = seatbelt(profile, readonly)
    path = workspace.root.joinpath(*parts)
    with workspace.directory(parts), TemporaryDirectory(prefix="mcp-private-") as tmp:
        scratch = str(Path(tmp).resolve())
        env = {**profile.environment, "PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LANG": "en_US.UTF-8",
               "HOME": scratch, "TMPDIR": scratch}
        proc = await asyncio.create_subprocess_exec(
            SANDBOX, "-D", f"SHARE={path}", "-D", f"SCRATCH={scratch}", "-p", rules, *argv,
            cwd=path, env=env, start_new_session=True, stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
        )
        return await workspace.collect(proc, timeout)


async def probe():
    from workspace import Workspace

    with TemporaryDirectory(prefix="mcp-check-") as tmp:
        root = Path(tmp).resolve()
        share = root / "shared"
        share.mkdir()
        (share / "inside").write_text("ok\n")
        (root / "outside").write_text("private\n")
        target = Workspace(share, 2048)
        cmd = ('read x < inside && test "$x" = ok || exit 1; '
               'if read y < ../outside; then exit 2; fi; '
               'if echo bad > blocked; then exit 3; fi; /bin/pwd')
        code, out, err, _ = await run_native(target, ["/bin/bash", "--noprofile", "--norc", "-c", cmd],
                                             5, True, (), SandboxProfile())
        if code or out.strip() != os.fsencode(share) or (share / "blocked").exists():
            raise Denied(f"Seatbelt isolation check failed (exit {code}): " + err.decode(errors="replace"))


_verified = False


async def ensure_sandbox():
    global _verified
    if not _verified:
        await probe()
        _verified = True
