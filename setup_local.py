"""Create private per-installation settings and optionally a macOS login agent."""
import argparse
import os
from pathlib import Path
import plistlib
import secrets
import shutil
import subprocess
import sys

from remote_shell_mcp import SOURCE, config_directory

LABEL = "org.arch-remote-mcp.server"


def initialize(config: Path):
    config.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = config.lstat()
    if config.is_symlink() or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError(f"Expected a private configuration directory (0700): {config}")
    values = {
        "OAUTH_CLIENT_ID": "mcp-" + secrets.token_hex(12),
        "OAUTH_CLIENT_SECRET": secrets.token_hex(32),
        "ADMIN_PIN": secrets.token_hex(24),
    }
    lines = (SOURCE / ".env.example").read_text().splitlines()
    for i, line in enumerate(lines):
        key = line.partition("=")[0]
        if key in values:
            lines[i] = f"{key}={values[key]}"
    for name, content in (("service.env", "\n".join(lines) + "\n"), ("policy.json", (SOURCE / "policy.json").read_text())):
        try:
            fd = os.open(config / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            continue
        with os.fdopen(fd, "w") as file:
            file.write(content)


def agent_definition(uv: str, config: Path):
    return {
        "Label": LABEL,
        "ProgramArguments": [uv, "run", "--no-sync", "--env-file", str(config / "service.env"),
                             "python", str(SOURCE / "remote_shell_mcp.py")],
        "WorkingDirectory": str(SOURCE),
        "EnvironmentVariables": {"XDG_CONFIG_HOME": str(config.parent)},
        "RunAtLoad": True,
        "KeepAlive": {"SuccessfulExit": False},
        "ThrottleInterval": 15,
        "LimitLoadToSessionType": "Aqua",
    }


def install_agent(config: Path):
    uv = shutil.which("uv")
    if sys.platform != "darwin" or not uv:
        raise ValueError("The login agent requires macOS and uv.")
    path = Path.home() / "Library/LaunchAgents" / f"{LABEL}.plist"
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_suffix(".tmp-" + secrets.token_hex(8))
    with temp.open("xb") as file:
        plistlib.dump(agent_definition(uv, config), file)
    temp.replace(path)
    domain = f"gui/{os.getuid()}"
    subprocess.run(["/bin/launchctl", "bootout", f"{domain}/{LABEL}"], stderr=subprocess.DEVNULL)
    subprocess.run(["/bin/launchctl", "bootstrap", domain, str(path)], check=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--launch-agent", action="store_true", help="Install or restart the macOS login agent")
    args = parser.parse_args()
    if not os.getuid():
        parser.error("Run as the desktop user.")
    os.umask(0o077)
    directory = config_directory()
    initialize(directory)
    print(f"Settings: {directory} (existing files preserved)")
    if args.launch_agent:
        install_agent(directory)
