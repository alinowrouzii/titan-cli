"""titan login, titan ls, titan ssh, titan scp, titan rdp, titan cred, titan tunnel."""

from __future__ import annotations

import argparse
import difflib
import getpass
import inspect
import sys
import urllib.error
import uuid
from pathlib import Path
from typing import List, Optional, Sequence

from titan.accesses import Access, format_row, resolve
from titan.complete import bash_script, candidates
from titan.auth import AuthError, delete_paths, load_session, pick_efnet, save_session
from titan.config import (
    INSTALL_HINT,
    base_url,
    credentials_path,
    session_path,
    totp_path,
    tunnels_path,
)
from titan.credentials import (
    apply_picks,
    credential_for,
    delete_default,
    delete_server,
    format_menu,
    load_credentials,
    parse_one_server,
    parse_picks,
    save_credentials,
    set_default,
)
from titan.pam import (
    PROTOCOL_RDP,
    PROTOCOL_SSH,
    VERIFY_OTP,
    PamError,
    SessionExpired,
    decode_access_list,
    decode_login,
    decode_providers,
    encode_list_accesses,
    encode_login,
    encode_logout,
    encode_providers,
    encode_verify_otp,
    post_thrift,
    require_authenticated,
)
from titan.rdp import launch_rdp
from titan.migration import accounts_in_text, choose_account, secret_base32
from titan.qrscan import read_qr_payload
from titan.totp import load_totp, save_totp, totp_candidates
from titan.forward import parse_local_forward, parse_port_pair, run_forward
from titan.scp import parse_scp_args, run_scp
from titan.shell import run_shell, ssh_proxy_url, terminal_size
from titan.tunnels import (
    delete_tunnel,
    format_list,
    format_show,
    get_tunnel,
    load_tunnels,
    save_tunnels,
    set_tunnel,
    to_cli_forwards,
)

PAGE = 100


_PARSER_TAKES_SUGGEST = "suggest_on_error" in inspect.signature(
    argparse.ArgumentParser.__init__
).parameters


def _closest_command(typed: str, choices) -> Optional[str]:
    if not isinstance(typed, str) or not choices or typed in choices:
        return None
    names = [name for name in choices if isinstance(name, str)]
    found = difflib.get_close_matches(typed, names, n=1, cutoff=0.6)
    return found[0] if found else None


class _Parser(argparse.ArgumentParser):
    def __init__(self, *args, **kwargs):
        self._similar = None
        if _PARSER_TAKES_SUGGEST:
            kwargs["suggest_on_error"] = False
        super().__init__(*args, **kwargs)

    def _check_value(self, action, value):
        self._similar = None
        missed = (
            isinstance(action, argparse._SubParsersAction)
            and value not in action.choices
        )
        if missed:
            self._similar = _closest_command(value, action.choices)
        super()._check_value(action, value)

    def error(self, message):
        similar = self._similar
        self._similar = None
        if similar:
            message = f"{message}\n\nThe most similar command is\n\t{similar}"
        super().error(message)


class _RememberForward(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        found = getattr(namespace, self.dest)
        if found is None:
            found = []
            setattr(namespace, self.dest, found)
        found.append((option_string, values))


def main(argv: Optional[Sequence[str]] = None) -> int:
    raw = list(sys.argv[1:] if argv is None else argv)
    if raw[:1] == ["scp"]:
        try:
            return cmd_scp(raw[1:])
        except SessionExpired as exc:
            print(exc, file=sys.stderr)
            return 1
        except (AuthError, PamError, RuntimeError) as exc:
            print(exc, file=sys.stderr)
            return 1
    parser = _Parser(
        prog="titan",
        epilog=INSTALL_HINT,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("login")
    sub.add_parser("logout")
    sub.add_parser("ls")
    totp = sub.add_parser("totp")
    totp_sub = totp.add_subparsers(dest="totp_cmd", required=True)
    totp_set = totp_sub.add_parser(
        "set",
        epilog=INSTALL_HINT,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    totp_set.add_argument(
        "--qr",
        help="Google Authenticator export QR image, or an otpauth text file",
    )
    totp_set.add_argument(
        "--account",
        help="issuer or account name when the export QR holds more than one",
    )
    totp_sub.add_parser("delete")
    cred = sub.add_parser("cred")
    cred_sub = cred.add_subparsers(dest="cred_cmd", required=True)
    cred_sub.add_parser(
        "set",
        help="Save VM username and password for chosen servers",
        description="Save VM username and password for chosen servers",
    )
    cred_sub.add_parser("default", help="Save one VM username and password for every server")
    cred_sub.add_parser("delete", help="Delete saved VM passwords")
    comp = sub.add_parser("completion", help="Shell completion")
    comp_sub = comp.add_subparsers(dest="completion_cmd", required=True)
    comp_sub.add_parser("bash", help="Print the bash completion script")
    cand = comp_sub.add_parser("candidates")
    cand.add_argument("payload", nargs=argparse.REMAINDER)
    tunnel = sub.add_parser("tunnel", help="Saved named port forwards")
    tunnel_sub = tunnel.add_subparsers(dest="tunnel_cmd", required=True)
    tunnel_run = tunnel_sub.add_parser("run", help="Open a saved tunnel")
    tunnel_run.add_argument("name", help="tunnel alias")
    tunnel_save = tunnel_sub.add_parser("save", help="Save a named tunnel")
    tunnel_save.add_argument("name", help="tunnel alias")
    tunnel_save.add_argument(
        "target",
        help="server number, access id, name, or IP (same as titan ssh)",
    )
    tunnel_save.add_argument(
        "-L",
        action=_RememberForward,
        dest="forwards",
        default=None,
        metavar="LOCAL:REMOTE",
        help="listen on the laptop, dial the VM. LOCAL:HOST:REMOTE dials that host",
    )
    tunnel_save.add_argument(
        "-R",
        action=_RememberForward,
        dest="forwards",
        metavar="REMOTE:LOCAL",
        help="listen on the VM, dial that port on the laptop",
    )
    tunnel_sub.add_parser("ls", help="List saved tunnels")
    tunnel_show = tunnel_sub.add_parser("show", help="Show one saved tunnel")
    tunnel_show.add_argument("name", help="tunnel alias")
    tunnel_rm = tunnel_sub.add_parser("rm", help="Delete a saved tunnel")
    tunnel_rm.add_argument("name", help="tunnel alias")
    rdp = sub.add_parser("rdp", help="Open a Windows desktop in the browser")
    rdp.add_argument(
        "target",
        nargs="?",
        help="server number, access id, name, or IP. omit to pick from the list",
    )
    sub.add_parser("scp", help="Copy files through the VM ssh port")
    ssh = sub.add_parser("ssh")
    ssh.add_argument(
        "target",
        nargs="?",
        help="server number, access id, name, or IP. 105.226 matches a tail. omit to pick from the list",
    )
    ssh.add_argument(
        "-L",
        action=_RememberForward,
        dest="forwards",
        default=None,
        metavar="LOCAL:REMOTE",
        help="listen on the laptop, dial the VM. LOCAL:HOST:REMOTE dials that host",
    )
    ssh.add_argument(
        "-R",
        action=_RememberForward,
        dest="forwards",
        metavar="REMOTE:LOCAL",
        help="listen on the VM, dial that port on the laptop",
    )
    args = parser.parse_args(raw)
    try:
        if args.cmd == "login":
            return cmd_login()
        if args.cmd == "logout":
            return cmd_logout()
        if args.cmd == "ls":
            return cmd_ls()
        if args.cmd == "totp":
            if args.totp_cmd == "delete":
                return cmd_totp_delete()
            return cmd_totp_set(args.qr, args.account)
        if args.cmd == "cred":
            if args.cred_cmd == "default":
                return cmd_cred_default()
            if args.cred_cmd == "delete":
                return cmd_cred_delete()
            return cmd_cred_set()
        if args.cmd == "completion":
            if args.completion_cmd == "bash":
                return cmd_completion_bash()
            return cmd_completion_candidates(args.payload)
        if args.cmd == "tunnel":
            return cmd_tunnel(args)
        if args.cmd == "rdp":
            return cmd_rdp(args.target)
        return cmd_ssh(args.target, args.forwards or [])
    except SessionExpired as exc:
        print(exc, file=sys.stderr)
        return 1
    except (AuthError, PamError, RuntimeError) as exc:
        print(exc, file=sys.stderr)
        return 1


def cmd_login() -> int:
    username = input("username: ")
    password = getpass.getpass("password: ")
    host = base_url()
    providers = decode_providers(
        post_thrift(host + "/api/auth/auth", encode_providers())
    )
    provider = pick_efnet(providers)
    payload = decode_login(
        post_thrift(
            host + "/api/auth/auth",
            encode_login(username, password, provider.id),
        )
    )
    if payload["state"] == VERIFY_OTP:
        payload = _verify_otp(host, payload["token"])
    require_authenticated(payload)
    path = session_path()
    save_session(path, payload)
    print("logged in. session %s" % path)
    answer = input("save VM passwords now? [y/N] ").strip().lower()
    if answer in ("y", "yes"):
        return cmd_cred_set()
    return 0


def cmd_logout() -> int:
    token = _saved_token()
    if token:
        try:
            post_thrift(
                base_url() + "/api/auth/auth",
                encode_logout(),
                token=token,
            )
        except (PamError, urllib.error.URLError, OSError):
            pass
    # Session only. VM passwords live in credentials.json and stay after logout.
    removed = delete_paths([session_path()])
    for path in removed:
        print("deleted %s" % path)
    kept = credentials_path()
    if kept.is_file():
        print("VM passwords kept %s" % kept)
    elif not removed:
        print("nothing saved")
    return 0


def _saved_token() -> str:
    try:
        return str(load_session(session_path()).get("token") or "")
    except (AuthError, OSError, ValueError):
        return ""


def cmd_totp_delete() -> int:
    removed = delete_paths([totp_path()])
    if not removed:
        print("no totp secret")
        return 0
    print("deleted %s" % removed[0])
    return 0


def cmd_totp_set(qr: Optional[str], account: Optional[str]) -> int:
    label = ""
    if qr:
        secret, label = _secret_from_qr(qr, account)
    else:
        if account:
            raise AuthError("--account needs --qr")
        secret = getpass.getpass("totp secret: ")
    path = totp_path()
    save_totp(path, secret)
    if label:
        print("totp secret saved for %s. %s" % (label, path))
    else:
        print("totp secret saved. %s" % path)
    return 0


def _verify_otp(host: str, token: str) -> dict:
    try:
        secret = load_totp(totp_path())
    except AuthError:
        secret = ""
    if not secret:
        code = input("google authenticator code: ").strip().replace(" ", "")
        if not code.isdigit() or len(code) < 4:
            raise AuthError("type the digits from Google Authenticator")
        return _submit_otp(host, token, code)
    last = PamError("OTP rejected")
    for code in totp_candidates(secret):
        try:
            payload = _submit_otp(host, token, code)
        except PamError as exc:
            last = exc
            continue
        if payload["state"] != VERIFY_OTP:
            return payload
        last = PamError("OTP did not finish login")
    raise last


def _submit_otp(host: str, token: str, code: str) -> dict:
    return decode_login(
        post_thrift(
            host + "/api/auth/users",
            encode_verify_otp(code, False),
            token=token,
        ),
        method="verifyOtpAuth",
    )


def _secret_from_qr(path: str, account: Optional[str]) -> tuple:
    text = read_qr_payload(Path(path))
    exported = accounts_in_text(text)
    if exported:
        chosen = choose_account(exported, account)
        return secret_base32(chosen), chosen.label()
    if account:
        raise AuthError("--account is for a Google Authenticator export QR")
    return text, ""


def cmd_completion_bash() -> int:
    print(bash_script(), end="")
    return 0


def cmd_completion_candidates(payload: Sequence[str]) -> int:
    try:
        args = list(payload)
        if args and args[0] == "--":
            args = args[1:]
        cword = int(args[0])
        words = args[1:]
        for line in candidates(words, cword, _load_accesses, _load_rdp_accesses):
            print(line)
    except Exception:
        return 0
    return 0


def cmd_ls() -> int:
    rows = _load_accesses()
    print("resource\taccess\tip\tid")
    for access in rows:
        print(format_row(access))
    return 0


def cmd_tunnel(args: argparse.Namespace) -> int:
    if args.tunnel_cmd == "ls":
        print(format_list(load_tunnels(tunnels_path())))
        return 0
    if args.tunnel_cmd == "show":
        store = load_tunnels(tunnels_path())
        print(format_show(args.name, get_tunnel(store, args.name)))
        return 0
    if args.tunnel_cmd == "rm":
        path = tunnels_path()
        store = delete_tunnel(load_tunnels(path), args.name)
        save_tunnels(path, store)
        print("saved %s" % path)
        return 0
    if args.tunnel_cmd == "run":
        entry = get_tunnel(load_tunnels(tunnels_path()), args.name)
        return cmd_ssh(entry["target"], to_cli_forwards(entry))
    path = tunnels_path()
    flags = args.forwards or []
    if not flags:
        raise RuntimeError("tunnel needs at least one -L or -R")
    store = set_tunnel(
        load_tunnels(path),
        args.name,
        args.target,
        [(flag[1:], text) for flag, text in flags],
    )
    save_tunnels(path, store)
    print("saved %s" % path)
    return 0


def cmd_rdp(target: Optional[str]) -> int:
    rows = _load_accesses_for(PROTOCOL_RDP)
    access, code = _pick_access(rows, target)
    if code:
        return code
    return launch_rdp(base_url(), _token(), access.id)


def _pick_access(rows: List[Access], target: Optional[str]):
    if not target:
        for index, access in enumerate(rows, start=1):
            print("%d\t%s" % (index, format_row(access)))
        print("type one server number")
        try:
            typed = input("server: ")
        except (EOFError, KeyboardInterrupt):
            print()
            return None, 130
        number = parse_one_server(typed, len(rows))
        return rows[number - 1], 0
    if target.isdigit():
        number = int(target)
        if number < 1 or number > len(rows):
            print(
                "server %s is outside 1-%d" % (target, len(rows)),
                file=sys.stderr,
            )
            return None, 1
        return rows[number - 1], 0
    hits = resolve(rows, target)
    if not hits:
        print("no access matches %s" % target, file=sys.stderr)
        return None, 1
    if len(hits) > 1:
        print("more than one match:", file=sys.stderr)
        for access in hits:
            print(format_row(access), file=sys.stderr)
        return None, 1
    return hits[0], 0


def cmd_scp(words: Sequence[str]) -> int:
    if list(words) in (["-h"], ["--help"]):
        print(
            "\n".join(
                [
                    "usage: titan scp [-r] local [local ...] [user@]target:path",
                    "       titan scp [-r] [user@]target:path local",
                    "       titan scp ... -- scp-options",
                    "",
                    "target matches titan ssh. No user@ uses the saved VM username.",
                    "A saved password is passed to scp when the user matches.",
                    "Otherwise scp asks.",
                ]
            )
        )
        return 0
    try:
        request = parse_scp_args(words)
    except ValueError as exc:
        print(exc, file=sys.stderr)
        return 2
    rows = _load_accesses()
    access, code = _pick_access(rows, request.remote.target)
    if code:
        return code
    cred = credential_for(load_credentials(credentials_path()), access.id)
    user = request.remote.user or (cred or {}).get("username") or ""
    if not user:
        print(
            "no VM username. pass user@target:path or titan cred set",
            file=sys.stderr,
        )
        return 1
    alias = access.resource_ip or access.id
    token = _token()
    host = base_url()
    cols, rows_n = terminal_size()
    url = ssh_proxy_url(host, token, access.id, cols, rows_n, uuid.uuid4().hex)
    return run_scp(url, host, cred, alias, user, request)


def cmd_ssh(target: Optional[str], forwards: Sequence[tuple]) -> int:
    specs, err = _parse_forwards(forwards)
    if err:
        print(err, file=sys.stderr)
        return 2
    rows = _load_accesses()
    if not target:
        store = load_credentials(credentials_path())
        print(format_menu(rows, store, include_default=False))
        print("type one server number")
        try:
            typed = input("server: ")
        except (EOFError, KeyboardInterrupt):
            print()
            return 130
        number = parse_one_server(typed, len(rows))
        return _open(rows[number - 1], specs)
    if target.isdigit():
        number = int(target)
        if number < 1 or number > len(rows):
            print(
                "server %s is outside 1-%d" % (target, len(rows)),
                file=sys.stderr,
            )
            return 1
        return _open(rows[number - 1], specs)
    hits = resolve(rows, target)
    if not hits:
        print("no access matches %s" % target, file=sys.stderr)
        return 1
    if len(hits) > 1:
        print("more than one match:", file=sys.stderr)
        for access in hits:
            print(format_row(access), file=sys.stderr)
        return 1
    return _open(hits[0], specs)


def _parse_forwards(forwards: Sequence[tuple]):
    specs = []
    for flag, text in forwards:
        try:
            if flag == "-L":
                listen, host, dial = parse_local_forward(text)
            else:
                listen, dial = parse_port_pair(text)
                host = "127.0.0.1"
        except ValueError:
            return None, "bad forward spec: %s %s" % (flag, text)
        specs.append(("L" if flag == "-L" else "R", listen, dial, host))
    return specs, ""


def _open(access: Access, specs: List[tuple]) -> int:
    if specs:
        return _open_forward(access, specs)
    return _open_shell(access)


def _open_shell(access: Access) -> int:
    token = _token()
    cols, rows_n = terminal_size()
    host = base_url()
    url = ssh_proxy_url(
        host,
        token,
        access.id,
        cols,
        rows_n,
        uuid.uuid4().hex,
    )
    run_shell(url, host, credential_for(load_credentials(credentials_path()), access.id))
    return 0


def _open_forward(access: Access, specs: List[tuple]) -> int:
    token = _token()
    cols, rows_n = terminal_size()
    host = base_url()
    url = ssh_proxy_url(
        host,
        token,
        access.id,
        cols,
        rows_n,
        uuid.uuid4().hex,
    )
    return run_forward(
        url,
        host,
        credential_for(load_credentials(credentials_path()), access.id),
        specs,
    )


def cmd_cred_set() -> int:
    rows = _load_accesses()
    path = credentials_path()
    store = load_credentials(path)
    print(format_menu(rows, store))
    print("type numbers, for example 1,3 or 0")
    picks = parse_picks(input("servers: "), len(rows))
    values = {}
    for pick in picks:
        if pick == 0:
            values[0] = (
                input("default username: "),
                getpass.getpass("default password: "),
            )
        else:
            access = rows[pick - 1]
            values[pick] = (
                input("username for %s: " % access.resource_name),
                getpass.getpass("password for %s: " % access.resource_name),
            )
    save_credentials(path, apply_picks(store, rows, picks, values))
    print("saved %s" % path)
    return 0


def cmd_cred_default() -> int:
    path = credentials_path()
    store = set_default(
        load_credentials(path),
        input("default username: "),
        getpass.getpass("default password: "),
    )
    save_credentials(path, store)
    print("saved %s" % path)
    return 0


def cmd_cred_delete() -> int:
    rows = _load_accesses()
    path = credentials_path()
    store = load_credentials(path)
    print(format_menu(rows, store))
    print("type numbers to delete, for example 1,3 or 0")
    picks = parse_picks(input("servers: "), len(rows))
    for pick in picks:
        if pick == 0:
            store = delete_default(store)
        else:
            store = delete_server(store, rows[pick - 1].id)
    save_credentials(path, store)
    print("saved %s" % path)
    return 0


def _token() -> str:
    try:
        session = load_session(session_path())
    except FileNotFoundError:
        raise AuthError("no session. run titan login")
    return str(session["token"])


def _load_rdp_accesses() -> List[Access]:
    return _load_accesses_for(PROTOCOL_RDP)


def _load_accesses() -> List[Access]:
    return _load_accesses_for(PROTOCOL_SSH)


def _load_accesses_for(protocol: int) -> List[Access]:
    token = _token()
    host = base_url() + "/api/identity/accesses"
    skip = 0
    found: List[Access] = []
    total = None
    while total is None or len(found) < total:
        page_total, hits = decode_access_list(
            post_thrift(host, encode_list_accesses(protocol, skip, PAGE), token=token)
        )
        total = page_total
        if not hits:
            break
        found.extend(hits)
        skip += len(hits)
    return found


if __name__ == "__main__":
    sys.exit(main())
