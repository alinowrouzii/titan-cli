"""Copy files by publishing the VM ssh port and running the system scp."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional, Sequence

from titan.config import known_hosts_path
from titan.forward import run_forward


@dataclass(frozen=True)
class Remote:
    user: Optional[str]
    target: str
    path: str


@dataclass(frozen=True)
class ScpRequest:
    paths: tuple
    remote_index: int
    remote: Remote
    recursive: bool
    extra: tuple


def parse_scp_args(argv: Sequence[str]) -> ScpRequest:
    if "--" in argv:
        cut = list(argv).index("--")
        head = list(argv[:cut])
        extra = tuple(argv[cut + 1 :])
    else:
        head = list(argv)
        extra = ()
    recursive = False
    paths: List[str] = []
    for token in head:
        if token == "-r":
            recursive = True
            continue
        if token.startswith("-"):
            raise ValueError("unknown flag %s. pass scp options after --" % token)
        paths.append(token)
    if len(paths) < 2:
        raise ValueError("need a source and a destination")
    remotes = []
    for index, token in enumerate(paths):
        found = _remote(token)
        if found is not None:
            remotes.append((index, found))
    if not remotes:
        raise ValueError("remote path missing. use target:path")
    if len(remotes) > 1:
        raise ValueError("one remote path only")
    index, remote = remotes[0]
    if index != len(paths) - 1 and not (index == 0 and len(paths) == 2):
        raise ValueError("remote path must be the source or the destination")
    return ScpRequest(tuple(paths), index, remote, recursive, extra)


def scp_argv(request: ScpRequest, port: int, user: str, alias: str, known_hosts: str) -> List[str]:
    command = [
        "scp",
        "-P",
        str(port),
        "-o",
        "HostKeyAlias=%s" % alias,
        "-o",
        "StrictHostKeyChecking=accept-new",
        "-o",
        "UserKnownHostsFile=%s" % known_hosts,
    ]
    if request.recursive:
        command.append("-r")
    command.extend(request.extra)
    for index, token in enumerate(request.paths):
        if index == request.remote_index:
            command.append("%s@127.0.0.1:%s" % (user, request.remote.path))
        else:
            command.append(token)
    return command


def run_scp(url: str, origin: str, credential: Optional[dict], alias: str, user: str, request: ScpRequest) -> int:
    known = known_hosts_path()
    known.parent.mkdir(parents=True, exist_ok=True)
    password = ""
    if credential and user == (credential.get("username") or ""):
        password = credential.get("password") or ""

    def job(port: int) -> int:
        command = scp_argv(request, port, user, alias, str(known))
        env = os.environ.copy()
        cleanup = None
        if password:
            env, cleanup = _askpass_env(env, password)
        try:
            return subprocess.call(command, env=env)
        except FileNotFoundError:
            print("scp not found", file=sys.stderr)
            return 127
        finally:
            if cleanup is not None:
                cleanup()

    return run_forward(url, origin, credential, [("L", 0, 22, "127.0.0.1")], job=job)


def _remote(token: str) -> Optional[Remote]:
    if ":" not in token:
        return None
    left, path = token.split(":", 1)
    if not left:
        return None
    user = None
    target = left
    if "@" in left:
        user, target = left.rsplit("@", 1)
        if not user or not target:
            return None
    return Remote(user, target, path)


def _askpass_env(env: dict, password: str):
    directory = Path(tempfile.mkdtemp(prefix="titan-scp-"))
    secret = directory / "secret"
    secret.write_bytes(password.encode("utf-8") + b"\n")
    secret.chmod(0o600)
    script = directory / "askpass"
    script.write_text("#!/bin/sh\ncat '%s'\n" % secret)
    script.chmod(0o700)
    copied = dict(env)
    copied["SSH_ASKPASS"] = str(script)
    copied["SSH_ASKPASS_REQUIRE"] = "force"
    copied.setdefault("DISPLAY", ":0")

    def cleanup() -> None:
        shutil.rmtree(directory, ignore_errors=True)

    return copied, cleanup
