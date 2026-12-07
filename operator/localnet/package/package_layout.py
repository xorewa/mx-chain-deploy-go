"""Paths and session names for the native sealed localnet package."""
import os
from pathlib import Path
import sys


# Linux sockaddr_un.sun_path includes the terminating NUL.
MAX_SOCKET_PATH_BYTES = 107
NATIVE_TMUX_SESSIONS = ("sp2-runtime", "sp2-termui")


def package_tmux_socket(assembly: Path) -> Path:
    path = assembly.resolve() / "package" / "operator.sock"
    if len(os.fsencode(path)) > MAX_SOCKET_PATH_BYTES:
        raise ValueError("assembly path is too long for the package tmux socket; choose a shorter assembly name")
    return path


if __name__ == "__main__":
    package_tmux_socket(Path(sys.argv[1]))
