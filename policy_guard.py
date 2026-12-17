"""Permission policy for shared folders.

Policy version 2 has a single concept: shared folders. Every shared folder has an alias and a
host path. MCP paths start with the alias (``project/src/main.py``) and the same rules apply to
file tools and to Shell.
"""
import fcntl
import fnmatch
import json
import os
import re
import shlex
import tempfile
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Callable, Literal

Action = Literal["allow", "ask", "deny"]
ACTIONS = ("allow", "ask", "deny")
POLICY_VERSION = 2
TOOL_NAMES = ("list_files", "read_file", "write_file", "run_shell")
DIRECTORY_PERMISSIONS = ("read", "write", "shell")
LEGACY_PREFIX = "@folders"
WORKSPACE_MOUNTS = ".mcp-mounts"
PRIVATE_PATHS = (".env", ".env.*", ".ssh", ".aws", "*.pem", "*.key", WORKSPACE_MOUNTS)
SHELL_META = re.compile(r"[;&|`$><\\\n\r(){}*?\[\]]")
SANDBOX_OPTIONS = {"mount", "host_passwd", "network", "ssh_target", "proc", "tmp_mib", "devices", "environment"}
LEGACY_MOUNTS = {"resources", "workspace_mounts"}
FOLDER_ALIAS = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")
CONFIRM_BACKENDS = ("auto", "zenity", "kdialog", "web")
SETTINGS_KEYS = ("confirm_backend", "confirm_timeout_seconds", "tools", "denied_file_globs", "shell")
POLICY_KEYS = {"version", *SETTINGS_KEYS, "folders", "directories", "sandbox", "legacy_workspace_alias"}
RESERVED_ENV = {
    "PATH", "HOME", "DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY", "XDG_RUNTIME_DIR",
    "DBUS_SESSION_BUS_ADDRESS", "DBUS_SYSTEM_BUS_ADDRESS",
}


class Denied(Exception):
    pass


def relative_parts(path: str) -> tuple[str, ...]:
    if not isinstance(path, str) or not path or "\x00" in path or len(path.encode()) > 1024:
        raise Denied("Invalid path.")
    relative = PurePosixPath(path)
    if relative.is_absolute() or ".." in relative.parts:
        raise Denied("Use a relative path that starts with a shared folder name.")
    return relative.parts


def tool_parts(path: str) -> tuple[str, ...]:
    """Parse a path received from an MCP client. The old ``@folders/`` prefix is still accepted."""
    parts = relative_parts(path)
    return parts[1:] if parts[:1] == (LEGACY_PREFIX,) else parts


def scope_text(parts: tuple[str, ...]) -> str:
    return "/".join(parts) or "."


@dataclass(frozen=True)
class SandboxProfile:
    mount: str = "policy"
    host_passwd: bool = False
    network: str = "offline"
    ssh_target: str | None = None
    proc: bool = True
    tmp_mib: int = 64
    devices: str = "minimal"
    environment: dict[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.mount not in ("policy", "readonly") or type(self.proc) is not bool:
            raise ValueError("Invalid mount or /proc setting.")
        if type(self.host_passwd) is not bool:
            raise ValueError("Host passwd mount must be enabled or disabled.")
        if self.network not in ("offline", "host"):
            raise ValueError("Network must be offline or host.")
        if self.ssh_target is not None and (
            not isinstance(self.ssh_target, str) or not FOLDER_ALIAS.fullmatch(self.ssh_target)
        ):
            raise ValueError("Invalid SSH target name.")
        if type(self.tmp_mib) is not int or not 8 <= self.tmp_mib <= 256:
            raise ValueError("Private /tmp size must be 8–256 MiB.")
        if self.devices not in ("minimal", "render"):
            raise ValueError("Invalid device setting.")
        if not isinstance(self.environment, dict) or len(self.environment) > 32:
            raise ValueError("Invalid environment mapping (maximum 32 variables).")
        for key, value in self.environment.items():
            if (not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,63}", key) or key in RESERVED_ENV
                    or not isinstance(value, str) or any(char in value for char in ("\x00", "\n", "\r"))
                    or len(value.encode()) > 1024):
                raise ValueError(f"Invalid environment variable {key!r}.")

    def to_json(self) -> dict:
        return {"mount": self.mount, "host_passwd": self.host_passwd, "network": self.network,
                "ssh_target": self.ssh_target, "proc": self.proc, "tmp_mib": self.tmp_mib,
                "devices": self.devices, "environment": dict(self.environment)}

    @property
    def active_ssh_target(self) -> str | None:
        return self.ssh_target if self.network == "host" and self.host_passwd else None


@dataclass(frozen=True)
class Decision:
    action: Action
    argv: list[str] | None = None
    readonly: bool = True
    reason: str = "Tool call blocked by the local policy."


def safe_readonly_command(command: str) -> list[str] | None:
    """Recognize only fixed binaries and arguments for unattended commands."""
    if SHELL_META.search(command):
        return None
    try:
        args = shlex.split(command)
    except ValueError:
        return None
    if args in (["pwd"], ["whoami"], ["date"]):
        return args
    if args and args[0] == "uname" and args[1:] in ([], ["-a"], ["-s"], ["-r"], ["-m"], ["-v"]):
        return args
    if args and args[0] == "ls" and (
        len(args) == 1 or (len(args) == 2 and re.fullmatch(r"-[alh]+", args[1]))
    ):
        return args
    return None


def _validate_settings(data: dict) -> tuple:
    if data.get("version") != POLICY_VERSION:
        raise ValueError("unsupported policy version (expected 2)")
    tools = data["tools"]
    if not isinstance(tools, dict) or tools.keys() - set(TOOL_NAMES) or any(
        action not in ACTIONS for action in tools.values()
    ):
        raise ValueError("invalid tool defaults")
    backend = data.get("confirm_backend", "zenity")
    timeout = data.get("confirm_timeout_seconds", 45)
    if backend not in CONFIRM_BACKENDS:
        raise ValueError("invalid confirm_backend")
    if type(timeout) is not int or not 5 <= timeout <= 120:
        raise ValueError("confirm_timeout_seconds must be 5–120")
    globs = data.get("denied_file_globs", [])
    if not isinstance(globs, list) or not all(isinstance(glob, str) and glob for glob in globs):
        raise ValueError("invalid denied_file_globs")
    shell = data.get("shell", {})
    if not isinstance(shell, dict) or shell.keys() - {"deny_patterns", "allow_patterns"}:
        raise ValueError("invalid shell policy")
    compiled = {}
    for key in ("deny_patterns", "allow_patterns"):
        patterns = shell.get(key, [])
        if not isinstance(patterns, list) or not all(isinstance(pattern, str) for pattern in patterns):
            raise ValueError(f"invalid shell.{key}")
        try:
            compiled[key] = tuple(re.compile(pattern) for pattern in patterns)
        except re.error as exc:
            raise ValueError(f"invalid regular expression in shell.{key}: {exc}") from None
    return "zenity", timeout, tools, globs, compiled


@dataclass(frozen=True)
class Policy:
    backend: str
    confirm_timeout: int
    tools: dict[str, Action]
    denied_globs: tuple[str, ...]
    deny_patterns: tuple[re.Pattern[str], ...]
    allow_patterns: tuple[re.Pattern[str], ...]
    folders: dict[str, Path]
    directories: dict[tuple[str, ...], dict[str, Action]]
    sandbox: dict[tuple[str, ...], dict]
    legacy_workspace_alias: str | None = None

    @classmethod
    def load(cls, path: Path) -> "Policy":
        return cls.read(path)[1]

    @classmethod
    def read(cls, path: Path) -> tuple[dict, "Policy"]:
        try:
            with path.open("rb") as handle:
                raw = handle.read(262_145)
        except OSError as exc:
            raise Denied("Permission policy is unavailable.") from exc
        return cls.parse(raw)

    @classmethod
    def parse(cls, raw: bytes) -> tuple[dict, "Policy"]:
        try:
            if len(raw) > 262_144:
                raise ValueError("policy is too large")
            data = json.loads(raw)
            if not isinstance(data, dict):
                raise ValueError("policy must be a JSON object")
            if data.keys() - POLICY_KEYS:
                raise ValueError(f"unknown policy keys: {', '.join(sorted(data.keys() - POLICY_KEYS))}")
            backend, timeout, tools, globs, compiled = _validate_settings(data)

            entries = data.get("folders", {})
            if not isinstance(entries, dict) or len(entries) > 64:
                raise ValueError("invalid folders")
            folders: dict[str, Path] = {}
            for name, location in entries.items():
                if not FOLDER_ALIAS.fullmatch(name) or name == LEGACY_PREFIX:
                    raise ValueError(f"invalid shared folder name {name!r}")
                if not isinstance(location, str) or "\x00" in location or len(location.encode()) > 4096:
                    raise ValueError(f"invalid path for shared folder {name!r}")
                directory = Path(location)
                if not directory.is_absolute() or directory.as_posix() != location or ".." in directory.parts:
                    raise ValueError(f"shared folder {name!r} needs a normalized absolute path")
                for other_name, other in folders.items():
                    if directory.is_relative_to(other) or other.is_relative_to(directory):
                        raise ValueError(f"shared folders {other_name!r} and {name!r} overlap")
                folders[name] = directory

            def scoped(section: str) -> dict[tuple[str, ...], dict]:
                rules = data.get(section, {})
                if not isinstance(rules, dict):
                    raise ValueError(f"invalid {section}")
                result = {}
                for scope, value in rules.items():
                    parts = relative_parts(scope)
                    if not parts or scope_text(parts) != scope or parts[0] not in folders or not isinstance(value, dict):
                        raise ValueError(f"invalid {section} entry {scope!r}")
                    result[parts] = value
                return result

            directories = scoped("directories")
            for parts, permissions in directories.items():
                if permissions.keys() - set(DIRECTORY_PERMISSIONS) or any(
                    action not in ACTIONS for action in permissions.values()
                ):
                    raise ValueError(f"invalid permissions for {scope_text(parts)!r}")
            sandbox = scoped("sandbox")
            for parts, overrides in sandbox.items():
                if overrides.keys() - SANDBOX_OPTIONS:
                    raise ValueError(f"unknown sandbox setting in {scope_text(parts)!r}")
                SandboxProfile(**overrides)
            legacy = data.get("legacy_workspace_alias")
            if legacy is not None and (not isinstance(legacy, str) or legacy not in folders):
                raise ValueError("unknown legacy workspace alias")
            return data, cls(backend, timeout, tools, (*PRIVATE_PATHS, *globs), compiled["deny_patterns"],
                             compiled["allow_patterns"], folders, directories, sandbox, legacy)
        except (Denied, KeyError, ValueError, TypeError, OverflowError, RecursionError) as exc:
            detail = f"missing key {exc}" if isinstance(exc, KeyError) else str(exc)
            raise Denied(f"Permission policy is invalid: {detail}") from exc

    # -- paths -----------------------------------------------------------------------------------

    def folder_root(self, parts: tuple[str, ...]) -> Path | None:
        return self.folders.get(parts[0]) if parts else None

    def file_allowed(self, parts: tuple[str, ...]) -> bool:
        if not parts or parts[0] not in self.folders:
            return False
        inner = parts[1:]
        for index, name in enumerate(inner):
            prefix = "/".join(inner[:index + 1])
            if any(fnmatch.fnmatchcase(name, glob) or fnmatch.fnmatchcase(prefix, glob)
                   for glob in self.denied_globs):
                return False
        return True

    def directory_action(self, parts: tuple[str, ...], permission: str) -> Action | None:
        return self.directory_source(parts, permission)[0]

    def directory_source(self, parts: tuple[str, ...], permission: str) -> tuple[Action | None, str | None]:
        for length in range(len(parts), 0, -1):
            actions = self.directories.get(parts[:length], {})
            if permission in actions:
                return actions[permission], scope_text(parts[:length])
        return None, None

    def visible_folders(self) -> list[str]:
        return sorted(name for name in self.folders if self.file_action("list_files", (name,)) != "deny")

    @staticmethod
    def mounted_child(parts: tuple[str, ...], child: tuple[str, ...]) -> bool:
        return bool(parts) and len(child) > len(parts) and child[:len(parts)] == parts

    def sandbox_profile(self, parts: tuple[str, ...]) -> SandboxProfile:
        overrides: dict = {}
        for length in range(1, len(parts) + 1):
            overrides.update(self.sandbox.get(parts[:length], {}))
        if any(self.mounted_child(parts, child) and rule.get("mount") == "readonly"
               for child, rule in self.sandbox.items()):
            overrides["mount"] = "readonly"
        if overrides.get("network") == "host" and any(
            self.mounted_child(parts, child) and rule.get("network") == "offline"
            for child, rule in self.sandbox.items()
        ):
            overrides["network"] = "offline"
        return SandboxProfile(**overrides)

    # -- decisions -------------------------------------------------------------------------------

    def file_action(self, tool: str, parts: tuple[str, ...]) -> Action:
        fallback = self.tools.get(tool, "ask")
        if not parts:
            return fallback if tool == "list_files" else "deny"
        if fallback == "deny" or not self.file_allowed(parts):
            return "deny"
        permission = "write" if tool == "write_file" else "read"
        return self.directory_action(parts, permission) or fallback

    def effective(self, parts: tuple[str, ...]) -> dict[str, dict]:
        """Explain the effective action for each permission at ``parts`` (used by the admin UI)."""
        tools = {"read": "read_file", "write": "write_file", "shell": "run_shell"}
        result = {}
        for permission, tool in tools.items():
            fallback = self.tools.get(tool, "ask")
            action, source = self.directory_source(parts, permission)
            if not self.file_allowed(parts):
                result[permission] = {"action": "deny", "source": "denied_file_globs"}
            elif fallback == "deny":
                result[permission] = {"action": "deny", "source": "tools"}
            elif action is None:
                result[permission] = {"action": fallback, "source": "tools"}
            else:
                result[permission] = {"action": action, "source": source}
            result[permission]["configured"] = self.directories.get(parts, {}).get(permission)
        result["read"]["listing"] = self.file_action("list_files", parts)
        shell = self.decide("run_shell", None, parts)
        profile = self.sandbox_profile(parts)
        result["shell"]["action"] = shell.action
        result["shell"]["readonly"] = shell.readonly or profile.mount == "readonly"
        result["shell"]["network"] = profile.network
        if shell.action == "deny" and result["shell"]["source"] not in ("tools", "denied_file_globs"):
            result["shell"]["source"] = shell.reason
        return result

    def decide(self, tool: str, command: str | None, parts: tuple[str, ...] = ()) -> Decision:
        if tool != "run_shell":
            return Decision(self.file_action(tool, parts))
        fallback = self.tools.get("run_shell", "ask")
        if not parts:
            return Decision("deny", reason="Choose a shared folder as subdir, for example subdir='<folder>'.")
        if fallback == "deny" or not self.file_allowed(parts) or (command is not None and any(
            pattern.search(command) for pattern in self.deny_patterns
        )):
            return Decision("deny")

        # Every configured restriction under a mounted directory also applies when Bash enters it.
        scopes = [parts, *(child for child in self.directories if self.mounted_child(parts, child))]
        shell_actions = {self.directory_action(scope, "shell") for scope in scopes}
        read_actions = {self.file_action("read_file", scope) for scope in scopes}
        if "deny" in shell_actions or "deny" in read_actions:
            return Decision("deny", reason="Shell scope contains a denied directory. Select a narrower subdir.")

        shell_action = self.directory_action(parts, "shell")
        argv = safe_readonly_command(command) if command is not None else None
        safe_default = argv is not None and (fallback == "allow" or any(
            pattern.fullmatch(command) for pattern in self.allow_patterns
        ))
        unattended = "ask" not in shell_actions | read_actions and (
            shell_action == "allow" or safe_default
        )
        write_actions = {self.file_action("write_file", scope) for scope in scopes}
        readonly = argv is not None or "deny" in write_actions or (unattended and "ask" in write_actions)
        return Decision("allow" if unattended else "ask", argv, readonly)


def remember_scope(tool: str, parts: tuple[str, ...]) -> tuple[str, str]:
    """Return (directory, permission) that "allow and remember" grants for an approved call."""
    if tool in ("read_file", "write_file") and len(parts) > 1:
        parts = parts[:-1]
    permission = {"write_file": "write", "run_shell": "shell"}.get(tool, "read")
    return scope_text(parts), permission


def display_text(value: str) -> str:
    return "".join(
        char if char == "\n" or unicodedata.category(char) not in {"Cc", "Cf", "Cs", "Zl", "Zp"}
        else ascii(char)[1:-1] for char in value
    )


# -- policy editing -------------------------------------------------------------------------------

def edit_policy(path: Path, edit: Callable[[dict, Policy], None]) -> None:
    lock_path = path.with_name(f".{path.name}.lock")
    fd = os.open(lock_path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "rb") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        data, policy = Policy.read(path)
        edit(data, policy)
        write_policy(path, data)


def write_policy(path: Path, data: dict) -> None:
    updated = (json.dumps(data, ensure_ascii=False, indent=2) + "\n").encode()
    Policy.parse(updated)
    temp_fd, staged = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(temp_fd, "wb") as handle:
            handle.write(updated)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(staged, path)
    finally:
        Path(staged).unlink(missing_ok=True)


def save_policy_section(path: Path, section: str, directory: str, previous: dict, changes: dict) -> None:
    def edit(data: dict, policy: Policy) -> None:
        parts = relative_parts(directory)
        if not parts or scope_text(parts) != directory or parts[0] not in policy.folders:
            raise Denied("This folder is not shared.")
        if changes and not policy.file_allowed(parts):
            raise Denied("This directory is blocked by denied_file_globs.")
        rules = data.setdefault(section, {})
        if rules.get(directory, {}) != previous:
            raise Denied("This rule was changed elsewhere. Reload before saving.")
        if changes:
            rules[directory] = changes
        else:
            rules.pop(directory, None)

    edit_policy(path, edit)


def save_directory_rule(path: Path, directory: str, previous: dict, permissions: dict) -> None:
    save_policy_section(path, "directories", directory, previous, permissions)


def grant_permission(path: Path, directory: str, permission: str, *, expected: Policy | None = None) -> None:
    """Set one permission to ``allow`` while keeping the rest of the rule."""
    def edit(data: dict, policy: Policy) -> None:
        if expected is not None and policy != expected:
            raise Denied("Local policy changed during approval.")
        if relative_parts(directory)[0] not in policy.folders:
            raise Denied("This folder is no longer shared.")
        rules = data.setdefault("directories", {})
        rules[directory] = {**rules.get(directory, {}), permission: "allow"}

    edit_policy(path, edit)


def save_folder(
    path: Path, alias: str, previous: Path | None, folder: Path | None,
    *, permissions: dict[str, Action] | None = None,
) -> None:
    def edit(data: dict, policy: Policy) -> None:
        if not FOLDER_ALIAS.fullmatch(alias) or alias == LEGACY_PREFIX:
            raise Denied("名称只能使用字母、数字、点、下划线和连字符，且以字母或数字开头（最多 64 个字符）。")
        if policy.folders.get(alias) != previous:
            raise Denied("该名称已被使用，或共享设置已在别处修改。请刷新后重试。")
        entries = data.setdefault("folders", {})
        if folder is not None:
            for name, other in policy.folders.items():
                if name != alias and (folder.is_relative_to(other) or other.is_relative_to(folder)):
                    raise Denied(f"该目录与已共享的「{name}」（{other}）重叠。")
            entries[alias] = str(folder)
            if permissions is not None:
                data.setdefault("directories", {})[alias] = permissions
        else:
            entries.pop(alias, None)
            if data.get("legacy_workspace_alias") == alias:
                data.pop("legacy_workspace_alias")
            for key in ("directories", "sandbox"):
                rules = data.get(key, {})
                for rule in list(rules):
                    if rule == alias or rule.startswith(alias + "/"):
                        del rules[rule]

    edit_policy(path, edit)


def save_settings(path: Path, previous: dict, settings: dict) -> None:
    def edit(data: dict, _: Policy) -> None:
        if {key: data.get(key) for key in SETTINGS_KEYS} != previous:
            raise Denied("设置已在别处修改。请刷新后重试。")
        if settings.keys() - set(SETTINGS_KEYS):
            raise Denied("未知的设置项。")
        data.update(settings)

    edit_policy(path, edit)


# -- migration ------------------------------------------------------------------------------------

def migrate_policy(path: Path, legacy_workspace: Path | None, *,
                   protected: tuple[Path, ...] = ()) -> list[str] | None:
    """Preserve legacy shared locations and retire the two Shell-only mount settings."""
    lock_path = path.with_name(f".{path.name}.lock")
    fd = os.open(lock_path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "rb") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            raw = path.read_bytes()
            data = json.loads(raw)
        except (OSError, ValueError):
            return None
        if not isinstance(data, dict):
            return None
        if "version" in data:
            if data["version"] != POLICY_VERSION:
                return None
            notes = migrate_mounts(data, protected)
            if notes:
                finish_migration(path, raw, data, ".pre-unified.bak", notes)
            return notes or None
        notes: list[str] = []
        migrated: dict = {"version": POLICY_VERSION}
        for key in SETTINGS_KEYS:
            if key in data:
                migrated[key] = data[key]
        migrated.setdefault("tools", {"list_files": "allow", "read_file": "allow",
                                      "write_file": "ask", "run_shell": "ask"})
        if migrated.get("confirm_timeout_seconds", 45) < 5:
            migrated["confirm_timeout_seconds"] = 5
        folders: dict[str, str] = {}
        for alias, location in (data.get("folders") or {}).items():
            folders[alias] = location
        workspace_alias = None
        if legacy_workspace is not None and legacy_workspace.is_dir():
            candidate = Path(legacy_workspace)
            if not any(candidate.is_relative_to(Path(other)) or Path(other).is_relative_to(candidate)
                       for other in folders.values()):
                workspace_alias = "workspace"
                index = 1
                while workspace_alias in folders:
                    workspace_alias = f"workspace-{index}"
                    index += 1
                folders = {workspace_alias: str(candidate), **folders}
                migrated["legacy_workspace_alias"] = workspace_alias
                notes.append(f"默认工作区 {candidate} 已作为共享文件夹「{workspace_alias}」保留。")

        def convert(scope: str) -> str | None:
            parts = PurePosixPath(scope).parts
            if parts[:1] == (LEGACY_PREFIX,):
                return "/".join(parts[1:]) if len(parts) > 1 and parts[1] in folders else None
            if workspace_alias is None:
                return None
            return "/".join((workspace_alias, *(part for part in parts if part != ".")))

        directories = {}
        for scope, rule in (data.get("directories") or {}).items():
            target = convert(scope)
            if target:
                directories[target] = rule
            else:
                notes.append(f"已丢弃无法对应的目录规则 {scope}。")
        for name in folders:
            if name != workspace_alias:
                directories[name] = {"read": "ask", "write": "ask", "shell": "ask", **directories.get(name, {})}
        sandbox = {}
        for scope, rule in (data.get("sandbox") or {}).items():
            target = convert(scope)
            if not target or not isinstance(rule, dict):
                notes.append(f"已丢弃无法对应的沙盒设置 {scope}。")
                continue
            converted = {key: value for key, value in rule.items() if key in SANDBOX_OPTIONS | LEGACY_MOUNTS}
            if "workspace" in rule:
                converted["mount"] = rule["workspace"]
            if converted:
                sandbox[target] = converted
        global_sandbox = (data.get("sandbox") or {}).get(".", {})
        if isinstance(global_sandbox, dict):
            inherited = {key: value for key, value in global_sandbox.items()
                         if key in SANDBOX_OPTIONS}
            if "workspace" in global_sandbox:
                inherited["mount"] = global_sandbox["workspace"]
            if inherited:
                for name in folders:
                    if name != workspace_alias:
                        sandbox[name] = {**inherited, **sandbox.get(name, {})}
        migrated.update(folders=folders, directories=directories, sandbox=sandbox)
        notes.extend(migrate_mounts(migrated, protected))
        finish_migration(path, raw, migrated, ".v1.bak", notes)
        return notes


def migrate_mounts(data: dict, protected: tuple[Path, ...]) -> list[str]:
    from workspace import shared_folder_problem

    notes = []
    profiles = data.get("sandbox", {})
    if not isinstance(profiles, dict):
        return notes
    folders = data.setdefault("folders", {})
    directories = data.setdefault("directories", {})
    resource_root = Path.home() / "mcp-resources"
    for scope, profile in profiles.items():
        if not isinstance(profile, dict):
            continue
        for kind in sorted(LEGACY_MOUNTS & profile.keys()):
            mounts = profile.pop(kind, None)
            if not notes:
                notes.append("旧沙盒挂载配置已转换到统一的共享目录模型。")
            if not isinstance(mounts, dict):
                continue
            for label, value in mounts.items():
                try:
                    if not isinstance(value, str):
                        raise Denied("路径无效。")
                    candidate = (resource_root.joinpath(*relative_parts(value)) if kind == "resources"
                                 else Path(value))
                    for existing, host in folders.items():
                        if candidate.is_relative_to(Path(host)):
                            notes.append(f"原沙盒挂载「{label}」已包含在共享位置「{existing}」中。")
                            break
                    else:
                        problem = shared_folder_problem(candidate, protected)
                        if problem or any(Path(host).is_relative_to(candidate) for host in folders.values()):
                            raise Denied(problem or "与现有共享位置重叠。")
                        name = label
                        index = 1
                        while not FOLDER_ALIAS.fullmatch(name) or name in folders:
                            name = f"folder-{index}"
                            index += 1
                        folders[name] = str(candidate)
                        directories[name] = {"read": "ask", "write": "deny", "shell": "ask"}
                        notes.append(f"原沙盒挂载「{label}」已迁移为共享位置「{name}」。")
                except (Denied, TypeError, ValueError) as exc:
                    notes.append(f"原沙盒挂载「{scope}/{label}」需要手动选择共享目录。{exc}")
    return notes


def finish_migration(path: Path, original: bytes, migrated: dict, suffix: str, notes: list[str]) -> None:
    try:
        Policy.parse(json.dumps(migrated).encode())
    except Denied as exc:
        raise Denied(f"Unable to migrate the policy automatically: {exc}") from exc
    backup = path.with_name(path.name + suffix)
    try:
        fd = os.open(backup, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    except FileExistsError:
        pass
    else:
        with os.fdopen(fd, "wb") as handle:
            handle.write(original)
            handle.flush()
            os.fsync(handle.fileno())
    write_policy(path, migrated)
    notes.insert(0, f"原策略已备份为 {backup.name}。")
