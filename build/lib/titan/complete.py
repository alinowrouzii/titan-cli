"""Bash completion for titan commands and ssh targets."""

from __future__ import annotations

from typing import Callable, List, Sequence

from titan.accesses import Access
from titan.config import tunnels_path
from titan.tunnels import load_tunnels

COMMANDS = ("login", "logout", "ls", "ssh", "scp", "rdp", "totp", "cred", "tunnel")
TOTP_COMMANDS = ("set", "delete")
CRED_COMMANDS = ("set", "default", "delete")
TUNNEL_COMMANDS = ("run", "save", "ls", "show", "rm")
TUNNEL_ALIAS_COMMANDS = ("run", "show", "rm")
SSH_FLAGS = ("-L", "-R")

Loader = Callable[[], Sequence[Access]]


def bash_script() -> str:
    return """_titan_complete() {
  local line
  COMPREPLY=()
  while IFS= read -r line; do
    [ -n "$line" ] || continue
    COMPREPLY+=("$line")
  done < <(titan completion candidates -- "$COMP_CWORD" "${COMP_WORDS[@]}" 2>/dev/null)
}
complete -F _titan_complete titan
"""


def candidates(
    words: Sequence[str],
    cword: int,
    load_rows: Loader,
    load_rdp: Loader = None,
) -> List[str]:
    if cword <= 0:
        return []
    if cword == 1:
        current = words[1] if len(words) > 1 else ""
        return _prefix(COMMANDS, current)
    command = words[1] if len(words) > 1 else ""
    if command == "ssh":
        return _ssh_candidates(words, cword, load_rows)
    if command == "scp":
        return _scp_candidates(words, cword, load_rows)
    if command == "rdp":
        return _rdp_candidates(words, cword, load_rdp or load_rows)
    if command == "totp" and cword == 2:
        current = words[2] if len(words) > 2 else ""
        return _prefix(TOTP_COMMANDS, current)
    if command == "cred" and cword == 2:
        current = words[2] if len(words) > 2 else ""
        return _prefix(CRED_COMMANDS, current)
    if command == "tunnel":
        return _tunnel_candidates(words, cword)
    return []


def _tunnel_candidates(words: Sequence[str], cword: int) -> List[str]:
    if cword == 2:
        current = words[2] if len(words) > 2 else ""
        return _prefix(TUNNEL_COMMANDS, current)
    if cword != 3:
        return []
    sub = words[2] if len(words) > 2 else ""
    if sub not in TUNNEL_ALIAS_COMMANDS:
        return []
    current = words[3] if len(words) > 3 else ""
    try:
        names = sorted(load_tunnels(tunnels_path()))
    except RuntimeError:
        return []
    return _prefix(names, current)


def _rdp_candidates(words: Sequence[str], cword: int, load_rows: Loader) -> List[str]:
    if cword != 2:
        return []
    current = words[cword] if cword < len(words) else ""
    return _prefix(_server_words(load_rows()), current)


def _scp_candidates(words: Sequence[str], cword: int, load_rows: Loader) -> List[str]:
    current = words[cword] if cword < len(words) else ""
    before = list(words[2:cword])
    if "--" in before:
        return []
    if current.startswith("-"):
        return _prefix(("-r",), current)
    if ":" in current:
        return []
    return _prefix(_server_words(load_rows()), current)


def _ssh_candidates(words: Sequence[str], cword: int, load_rows: Loader) -> List[str]:
    current = words[cword] if cword < len(words) else ""
    before = list(words[2:cword])
    if current.startswith("-"):
        return _prefix(SSH_FLAGS, current)
    if before and before[-1] in SSH_FLAGS:
        return []
    if _target_present(before):
        return []
    return _prefix(_server_words(load_rows()), current)


def _target_present(before: Sequence[str]) -> bool:
    index = 0
    while index < len(before):
        token = before[index]
        if token in SSH_FLAGS:
            index += 2
            continue
        if token.startswith("-"):
            index += 1
            continue
        return True
    return False


def _server_words(rows: Sequence[Access]) -> List[str]:
    seen = set()
    words: List[str] = []
    for access in rows:
        for word in (access.name, access.resource_name, access.resource_ip):
            if not word or word in seen:
                continue
            seen.add(word)
            words.append(word)
    return words


def _prefix(words: Sequence[str], prefix: str) -> List[str]:
    folded = prefix.casefold()
    return [word for word in words if word.casefold().startswith(folded)]
