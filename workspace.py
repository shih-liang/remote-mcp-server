import errno
import sys
import asyncio
import os
import signal
import stat
from contextlib import ExitStack, contextmanager
from pathlib import Path
from secrets import token_hex

from policy_guard import FOLDER_ALIAS, Denied, Policy, SandboxProfile

DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
BWRAP = "/usr/bin/bwrap"
TRUNCATED = "\n[output truncated]"
DEFAULT_SANDBOX = SandboxProfile()
NETWORK_FILES = (
    "/etc/resolv.conf",
    "/etc/hosts",
    "/etc/nsswitch.conf",
    "/etc/ssl/cert.pem",
    "/etc/ssl/certs/ca-certificates.crt",
)
SSH_FILES = (("ssh_config", "/etc/ssh/ssh_config"), ("known_hosts", "/etc/ssh/arch-mcp-known-hosts"))
SYSTEM_PATHS = tuple(Path(item) for item in (
    "/boot", "/dev", "/etc", "/proc", "/root", "/sys", "/usr", "/bin", "/sbin", "/lib", "/lib64",
    "/var/lib", "/var/log", "/var/cache", "/srv/http",
))


@contextmanager
def open_directory(root: Path, parts: tuple[str, ...], create: bool = False):
    root = root.absolute()
    fd = os.open("/", DIR_FLAGS)
    try:
        for part in root.parts[1:]:
            if part == "..":
                raise Denied("Use a normalized absolute directory.")
            child = os.open(part, DIR_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = child
        for part in parts:
            if create:
                try:
                    os.mkdir(part, mode=0o700, dir_fd=fd)
                except FileExistsError:
                    pass
            child = os.open(part, DIR_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = child
        if sys.platform == "darwin":
            from macos_support import check_path
            check_path(fd, root.joinpath(*parts))
        yield fd
    finally:
        os.close(fd)


def shared_folder_problem(path: Path, protected: tuple[Path, ...]) -> str | None:
    """Explain why ``path`` cannot be shared, or return None when it can."""
    home = Path.home().resolve()
    credentials = (
        home / ".ssh", home / ".gnupg", home / ".local/share/keyrings", home / ".password-store",
        home / ".mozilla", home / ".config/systemd", home / ".config/chromium", home / ".config/google-chrome",
    )
    if sys.platform == "darwin":
        credentials += (home / "Library", home / ".config/gh", home / ".aws",
                        Path("/Library"), Path("/Applications"), Path("/System"), Path("/private/etc"),
                        Path("/private/var/db"), Path("/opt/homebrew"))
        if path == Path("/Volumes") or (path.is_relative_to("/Users") and not path.is_relative_to(home)):
            return "请选择自己的共享目录。"
    if not path.is_absolute() or ".." in path.parts or path.as_posix() != str(path):
        return "需要规范的绝对路径。"
    if path in (Path("/"), Path("/home"), Path("/tmp"), Path("/var/tmp"), Path("/mnt"), Path("/media"), Path("/run")):
        return "不能共享整个顶层目录，请选择其中具体的文件夹。"
    if path == home:
        return "不能共享整个主目录，请选择其中具体的文件夹。"
    if path.is_relative_to("/run") and not path.is_relative_to(Path("/run/media") / home.name):
        return "/run 下只能共享 /run/media/<用户名> 中的可移动磁盘。"
    if path.is_relative_to("/home") and not path.is_relative_to(home):
        return "不能共享其他用户的主目录。"
    for root in SYSTEM_PATHS:
        if path.is_relative_to(root) or root.is_relative_to(path):
            return f"包含或位于系统目录 {root}。"
    for root in credentials:
        if path.is_relative_to(root) or root.is_relative_to(path):
            return f"包含或位于凭据目录 {root}。"
    for root in protected:
        if path.is_relative_to(root):
            return f"位于服务自身的目录 {root} 中。"
        if root.is_relative_to(path):
            return f"包含服务自身的代码、配置或状态目录 {root}，请选择更具体的文件夹。"
    try:
        with open_directory(path, ()):
            pass
    except FileNotFoundError:
        return "目录不存在。"
    except NotADirectoryError:
        return "不是目录。"
    except OSError as exc:
        if exc.errno == errno.ELOOP:  # ELOOP: a component is a symbolic link
            return "路径中包含符号链接，请选择实际目录。"
        return f"无法打开目录（{exc.strerror}）。"
    return None


def validate_shared_folder(path: Path, protected: tuple[Path, ...]) -> None:
    problem = shared_folder_problem(path, protected)
    if problem:
        raise Denied(problem)


def ssh_targets(directory: Path) -> list[str]:
    return sorted(path.name for path in directory.glob("*")
                  if FOLDER_ALIAS.fullmatch(path.name) and all((path / filename).is_file() for filename, _ in SSH_FILES))


@contextmanager
def ssh_configuration(directory: Path, name: str):
    with ExitStack() as files:
        mounts = []
        try:
            folder = files.enter_context(open_directory(directory, (name,)))
            for filename, destination in SSH_FILES:
                fd = os.open(filename, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=folder)
                files.callback(os.close, fd)
                info = os.fstat(fd)
                if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o022:
                    raise Denied(f"SSH target {name!r} has an unsafe configuration file.")
                mounts.append((fd, destination))
        except OSError as exc:
            raise Denied(f"SSH target {name!r} configuration is unavailable.") from exc
        yield mounts


def render_devices() -> list[str]:
    arguments = []
    for node in sorted(Path("/dev/dri").glob("renderD[0-9]*")):
        try:
            info = node.lstat()
        except FileNotFoundError:
            continue
        if stat.S_ISCHR(info.st_mode) and os.major(info.st_rdev) == 226 and os.minor(info.st_rdev) >= 128:
            arguments.extend(("--dev-bind", str(node), str(node)))
    if not arguments:
        raise Denied("The profile requires a DRM render device, but no render node is present.")
    return arguments


class Workspace:
    """One shared folder on the host."""

    def __init__(self, root: Path, max_output: int, alias: str = "", ssh_config: Path | None = None) -> None:
        self.root = root
        self.alias = alias
        self.max_output = max_output
        self.ssh_config = ssh_config

    def directory(self, parts: tuple[str, ...], create: bool = False):
        return open_directory(self.root, parts, create)

    def list_files(self, parts: tuple[str, ...], policy: Policy) -> str:
        entries: list[str] = []
        size = 0
        truncated = False
        with self.directory(parts) as fd, os.scandir(fd) as children:
            for entry in children:
                if entry.is_symlink() or policy.file_action("list_files", (self.alias, *parts, entry.name)) == "deny":
                    continue
                name = entry.name + ("/" if entry.is_dir(follow_symlinks=False) else "")
                size += len(name) + 1
                if size > self.max_output:
                    truncated = True
                    break
                entries.append(name)
        listing = "\n".join(sorted(entries)) or "(empty directory)"
        return listing + (TRUNCATED if truncated else "")

    def read_file(self, parts: tuple[str, ...]) -> str:
        if not parts:
            raise Denied("A file path is required.")
        with self.directory(parts[:-1]) as parent:
            fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        with os.fdopen(fd, "rb") as handle:
            if sys.platform == "darwin":
                from macos_support import check_path
                check_path(handle.fileno(), self.root.joinpath(*parts))
            info = os.fstat(handle.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise Denied("Only regular files without hard links are readable.")
            data = handle.read(self.max_output + 1)
        result = data[:self.max_output].decode("utf-8", errors="replace")
        return result + (TRUNCATED if len(data) > self.max_output else "")

    def write_file(self, parts: tuple[str, ...], data: bytes) -> str:
        if not parts:
            raise Denied("A file path is required.")
        name = parts[-1]
        with self.directory(parts[:-1], create=True) as parent:
            mode = 0o600
            try:
                info = os.stat(name, dir_fd=parent, follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                    raise Denied("Only regular files without hard links can be overwritten.")
                if sys.platform == "darwin" and name not in os.listdir(parent):
                    raise Denied("Use the exact on-disk file name.")
                mode = stat.S_IMODE(info.st_mode) & 0o777

            temporary = f".mcp-write-{token_hex(12)}"
            fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=parent)
            try:
                with os.fdopen(fd, "wb") as handle:
                    handle.write(data)
                    handle.flush()
                    os.fchmod(handle.fileno(), mode)
                    os.fsync(handle.fileno())
                os.replace(temporary, name, src_dir_fd=parent, dst_dir_fd=parent)
            except BaseException:
                os.unlink(temporary, dir_fd=parent)
                raise
        return f"Wrote {'/'.join((self.alias, *parts)) if self.alias else '/'.join(parts)} ({len(data)} bytes)."

    async def sandboxed(
        self, argv: list[str], timeout: int | None, *, readonly: bool, parts: tuple[str, ...] = (),
        profile: SandboxProfile = DEFAULT_SANDBOX,
    ) -> tuple[int, bytes, bytes, bool]:
        if sys.platform == "darwin":
            from macos_support import ensure_sandbox, run_native
            await ensure_sandbox()
            return await run_native(self, argv, timeout, readonly, parts, profile)
        destination = str(self.root.joinpath(*parts))
        mount = "--ro-bind-fd" if readonly or profile.mount == "readonly" else "--bind-fd"
        passwd_args = ("--ro-bind", "/etc/passwd", "/etc/passwd") if profile.host_passwd else ()
        network_args = []
        if profile.network == "host":
            network_args.append("--share-net")
            for path in NETWORK_FILES:
                network_args.extend(("--ro-bind-try", path, path))
        proc_args = ("--proc", "/proc") if profile.proc else ()
        device_args = render_devices() if profile.devices == "render" else ()
        environment = {"PATH": "/usr/bin", "HOME": "/tmp", "LANG": "C.UTF-8", **profile.environment}
        env_args = [arg for key, value in environment.items() for arg in ("--setenv", key, value)]
        with self.directory(parts) as fd, ExitStack() as files:
            ssh_mounts = []
            if profile.active_ssh_target:
                if self.ssh_config is None:
                    raise Denied("SSH target configuration is unavailable.")
                ssh_mounts = files.enter_context(ssh_configuration(self.ssh_config, profile.active_ssh_target))
            ssh_args = [arg for source, dest in ssh_mounts for arg in ("--ro-bind-fd", str(source), dest)]
            proc = await asyncio.create_subprocess_exec(
                BWRAP, "--unshare-all", *network_args, "--unshare-user", "--disable-userns", "--die-with-parent",
                "--new-session", "--cap-drop", "ALL", "--ro-bind", "/usr", "/usr",
                "--symlink", "usr/bin", "/bin", "--symlink", "usr/bin", "/sbin",
                "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib", "/lib64",
                *passwd_args, *ssh_args, *proc_args, "--dev", "/dev", *device_args,
                "--size", str(profile.tmp_mib * 1024**2), "--tmpfs", "/tmp",
                mount, str(fd), destination, "--chdir", destination,
                "--clearenv", *env_args, "--", *argv,
                env={"PATH": "/usr/bin", "LANG": "C.UTF-8"},
                pass_fds=(fd, *(source for source, _ in ssh_mounts)), start_new_session=True,
                stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
            )

        return await self.collect(proc, timeout)

    async def collect(self, proc: asyncio.subprocess.Process, timeout: int | None) -> tuple[int, bytes, bytes, bool]:
        remaining = self.max_output
        truncated = False

        async def drain(stream: asyncio.StreamReader) -> bytes:
            nonlocal remaining, truncated
            captured = bytearray()
            while chunk := await stream.read(8192):
                captured.extend(chunk[:remaining])
                truncated |= len(chunk) > remaining
                remaining = max(0, remaining - len(chunk))
            return bytes(captured)

        assert proc.stdout is not None and proc.stderr is not None
        try:
            async with asyncio.timeout(timeout):
                stdout, stderr, code = await asyncio.gather(drain(proc.stdout), drain(proc.stderr), proc.wait())
                return code, stdout, stderr, truncated
        finally:
            if proc.returncode is None:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                # Drain pipes after the cancelled readers exit, so a full pipe cannot block wait().
                await asyncio.gather(proc.stdout.read(), proc.stderr.read(), proc.wait())
