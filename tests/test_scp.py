import os
import struct
from pathlib import Path

import pytest

from titan.accesses import Access
from titan.cli import main
from titan.complete import candidates
from titan.credentials import empty_store, save_credentials, set_server
from titan.forward import BOUND, Link, drive_job, encode_frame
from titan.scp import parse_scp_args, run_scp, scp_argv


class Clock(object):
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


def _rows():
    return [
        Access("id-1", "web", "vm-a", "10.0.0.1"),
        Access("id-2", "db", "vm-b", "10.0.0.2"),
    ]


def test_parse_upload_splits_target_and_path():
    request = parse_scp_args(["./file", "105.226:/tmp/a:b"])
    assert request.recursive is False
    assert request.extra == ()
    assert request.remote_index == 1
    assert request.paths == ("./file", "105.226:/tmp/a:b")
    assert request.remote.user is None
    assert request.remote.target == "105.226"
    assert request.remote.path == "/tmp/a:b"


def test_parse_download_keeps_user_and_recursive_flag():
    request = parse_scp_args(["-r", "root@vm-b:/var/log", "./logs"])
    assert request.recursive is True
    assert request.remote_index == 0
    assert request.remote.user == "root"
    assert request.remote.target == "vm-b"
    assert request.remote.path == "/var/log"


def test_parse_upload_keeps_every_local_source():
    request = parse_scp_args(["./a", "./b", "vm:/tmp"])
    assert request.remote_index == 2
    assert request.paths == ("./a", "./b", "vm:/tmp")
    assert request.remote.path == "/tmp"


def test_parse_extra_options_stay_after_the_double_dash():
    request = parse_scp_args(["./a", "105.226:/tmp/a", "--", "-C"])
    assert request.extra == ("-C",)
    assert request.paths == ("./a", "105.226:/tmp/a")


@pytest.mark.parametrize(
    "argv, message",
    [
        (["./a", "./b"], "remote path missing. use target:path"),
        (["h:/a", "h:/b"], "one remote path only"),
        (["./a"], "need a source and a destination"),
        (["-P", "22", "./a", "h:/b"], "unknown flag -P. pass scp options after --"),
        (["./a", "h:/b", "./c"], "remote path must be the source or the destination"),
    ],
)
def test_parse_rejects_bad_shapes(argv, message):
    with pytest.raises(ValueError, match=message):
        parse_scp_args(argv)


def test_scp_argv_rewrites_the_remote_onto_the_local_forward():
    request = parse_scp_args(["-r", "./dir", "105.226:/tmp/dir", "--", "-C"])
    assert scp_argv(request, 4321, "ubuntu", "192.168.105.226", "/tmp/known_hosts") == [
        "scp",
        "-P",
        "4321",
        "-o",
        "HostKeyAlias=192.168.105.226",
        "-o",
        "StrictHostKeyChecking=accept-new",
        "-o",
        "UserKnownHostsFile=/tmp/known_hosts",
        "-r",
        "-C",
        "./dir",
        "ubuntu@127.0.0.1:/tmp/dir",
    ]


def test_drive_job_passes_the_bound_port_then_closes_the_listen():
    link = Link([("L", 0, 22, "127.0.0.1")])
    assert link.start() == 0
    seen = {}

    def pump(_timeout):
        link.push(encode_frame(BOUND, struct.pack(">I", 1)))

    def job(port):
        seen["port"] = port
        return 7

    assert drive_job(link, pump, job, clock=lambda: 0) == 7
    assert seen["port"] > 0
    assert 1 not in link.listeners


def test_drive_job_reports_a_failed_bind():
    link = Link([("L", 0, 22, "127.0.0.1")])
    link.start()
    link.table.mark_fail(1, "address in use")
    with pytest.raises(RuntimeError, match="address in use"):
        drive_job(link, lambda _timeout: None, lambda port: 0, clock=lambda: 0)
    assert 1 not in link.listeners


def test_drive_job_times_out_before_the_copy():
    link = Link([("L", 0, 22, "127.0.0.1")])
    link.start()
    called = []
    clock = Clock()

    def pump(_timeout):
        clock.advance(31)

    with pytest.raises(RuntimeError, match="forward did not open"):
        drive_job(link, pump, lambda port: called.append(port), timeout=30, clock=clock)
    assert called == []
    assert 1 not in link.listeners


def test_run_scp_invokes_system_scp_on_the_forward(monkeypatch, tmp_path):
    log = tmp_path / "args"
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    program = bin_dir / "scp"
    program.write_text(
        "#!/bin/sh\n"
        '"$SSH_ASKPASS" > "%s"\n'
        'printf \'%%s\\n\' "$@" >> "%s"\n'
        'printf \'%%s\\n\' "$SSH_ASKPASS_REQUIRE" >> "%s"\n'
        'printf \'%%s\\n\' "$SSH_ASKPASS" >> "%s"\n' % (log, log, log, log)
    )
    program.chmod(0o755)
    monkeypatch.setenv("PATH", "%s%s%s" % (bin_dir, os.pathsep, os.environ.get("PATH", "")))
    monkeypatch.setattr("titan.scp.known_hosts_path", lambda: tmp_path / "known_hosts")

    def fake_forward(url, origin, credential, specs, job=None):
        assert url == "wss://pam/ssh"
        assert origin == "https://pam"
        assert credential == {"username": "ubuntu", "password": "pw"}
        assert specs == [("L", 0, 22, "127.0.0.1")]
        return job(4321)

    monkeypatch.setattr("titan.scp.run_forward", fake_forward)
    request = parse_scp_args(["./a", "105.226:/tmp/a"])
    assert (
        run_scp(
            "wss://pam/ssh",
            "https://pam",
            {"username": "ubuntu", "password": "pw"},
            "192.168.105.226",
            "ubuntu",
            request,
        )
        == 0
    )
    lines = log.read_text().splitlines()
    assert lines[0] == "pw"
    assert "4321" in lines
    assert "ubuntu@127.0.0.1:/tmp/a" in lines
    assert "force" in lines
    askpass = Path(lines[-1])
    assert not askpass.exists()
    assert not askpass.parent.exists()


def test_run_scp_does_not_send_the_saved_password_for_another_user(monkeypatch, tmp_path):
    log = tmp_path / "args"
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    program = bin_dir / "scp"
    program.write_text(
        "#!/bin/sh\n"
        'if [ -n "$SSH_ASKPASS" ]; then echo ASKPASS-SET >> "%s"; fi\n'
        'printf \'%%s\\n\' "$@" >> "%s"\n' % (log, log)
    )
    program.chmod(0o755)
    monkeypatch.setenv("PATH", "%s%s%s" % (bin_dir, os.pathsep, os.environ.get("PATH", "")))
    monkeypatch.setattr("titan.scp.known_hosts_path", lambda: tmp_path / "known_hosts")
    monkeypatch.setattr(
        "titan.scp.run_forward",
        lambda url, origin, credential, specs, job=None: job(2200),
    )
    request = parse_scp_args(["root@vm:/tmp/a", "./a"])
    assert (
        run_scp(
            "wss://x",
            "https://x",
            {"username": "ubuntu", "password": "pw"},
            "id-9",
            "root",
            request,
        )
        == 0
    )
    assert "ASKPASS-SET" not in log.read_text()


def test_run_scp_skips_askpass_without_a_saved_password(monkeypatch, tmp_path):
    log = tmp_path / "args"
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    program = bin_dir / "scp"
    program.write_text(
        "#!/bin/sh\n"
        'if [ -n "$SSH_ASKPASS" ]; then echo ASKPASS-SET >> "%s"; fi\n'
        'printf \'%%s\\n\' "$@" >> "%s"\n' % (log, log)
    )
    program.chmod(0o755)
    monkeypatch.setenv("PATH", "%s%s%s" % (bin_dir, os.pathsep, os.environ.get("PATH", "")))
    monkeypatch.setattr("titan.scp.known_hosts_path", lambda: tmp_path / "known_hosts")
    monkeypatch.setattr(
        "titan.scp.run_forward",
        lambda url, origin, credential, specs, job=None: job(2200),
    )
    request = parse_scp_args(["vm:/tmp/a", "./a"])
    assert run_scp("wss://x", "https://x", None, "id-9", "root", request) == 0
    text = log.read_text()
    assert "ASKPASS-SET" not in text
    assert "root@127.0.0.1:/tmp/a" in text.splitlines()


def _patch_cli(monkeypatch, seen, rows=None, credentials=None):
    monkeypatch.setattr("titan.cli._load_accesses", lambda: rows if rows is not None else _rows())
    monkeypatch.setattr("titan.cli._token", lambda: "tok")
    if credentials is None:
        monkeypatch.setattr("titan.cli.credentials_path", lambda: Path("/nope/credentials.json"))
    else:
        monkeypatch.setattr("titan.cli.credentials_path", lambda: credentials)

    def fake_run(url, origin, credential, alias, user, request):
        seen["url"] = url
        seen["origin"] = origin
        seen["credential"] = credential
        seen["alias"] = alias
        seen["user"] = user
        seen["request"] = request
        return 0

    monkeypatch.setattr("titan.cli.run_scp", fake_run)


def test_cli_scp_passes_the_recursive_flag(monkeypatch, tmp_path):
    seen = {}
    path = tmp_path / "credentials.json"
    save_credentials(path, set_server(empty_store(), "id-2", "ubuntu", "secret"))
    _patch_cli(monkeypatch, seen, credentials=path)
    assert main(["scp", "-r", "./a", "vm-b:/tmp/a"]) == 0
    assert seen["request"].recursive is True


def test_cli_scp_uses_the_saved_username(monkeypatch, tmp_path):
    seen = {}
    path = tmp_path / "credentials.json"
    save_credentials(path, set_server(empty_store(), "id-2", "ubuntu", "secret"))
    _patch_cli(monkeypatch, seen, credentials=path)
    assert main(["scp", "./a", "vm-b:/tmp/a"]) == 0
    assert seen["user"] == "ubuntu"
    assert seen["alias"] == "10.0.0.2"
    assert seen["credential"]["username"] == "ubuntu"
    assert seen["request"].remote.path == "/tmp/a"
    assert "/ssh-proxy?" in seen["url"]
    assert seen["origin"] == "https://titan.efarda.ir"


def test_cli_scp_user_overrides_the_saved_username(monkeypatch, tmp_path):
    seen = {}
    path = tmp_path / "credentials.json"
    save_credentials(path, set_server(empty_store(), "id-2", "ubuntu", "secret"))
    _patch_cli(monkeypatch, seen, credentials=path)
    assert main(["scp", "./a", "root@2:/tmp/a"]) == 0
    assert seen["user"] == "root"
    assert seen["alias"] == "10.0.0.2"


def test_cli_scp_alias_falls_back_to_the_access_id(monkeypatch):
    seen = {}
    rows = [Access("id-9", "web", "vm", "")]
    _patch_cli(monkeypatch, seen, rows=rows)
    assert main(["scp", "root@web:/tmp/a", "./a"]) == 0
    assert seen["user"] == "root"
    assert seen["alias"] == "id-9"
    assert seen["credential"] is None


def test_cli_scp_stops_without_a_username(monkeypatch, capsys):
    monkeypatch.setattr("titan.cli._load_accesses", _rows)
    monkeypatch.setattr("titan.cli.credentials_path", lambda: Path("/nope/credentials.json"))
    monkeypatch.setattr(
        "titan.cli.run_scp",
        lambda *args: (_ for _ in ()).throw(AssertionError("copy")),
    )
    assert main(["scp", "./a", "vm-b:/tmp/a"]) == 1
    assert capsys.readouterr().err.strip() == (
        "no VM username. pass user@target:path or titan cred set"
    )


def test_cli_scp_reports_a_bad_shape(capsys):
    assert main(["scp", "./a", "./b"]) == 2
    assert capsys.readouterr().err.strip() == "remote path missing. use target:path"


def test_cli_scp_two_matches_do_not_copy(monkeypatch, capsys):
    rows = [
        Access("id-1", "web", "vm", "10.0.0.1"),
        Access("id-2", "web", "vm", "10.0.0.2"),
    ]
    monkeypatch.setattr("titan.cli._load_accesses", lambda: rows)
    monkeypatch.setattr(
        "titan.cli.run_scp",
        lambda *args: (_ for _ in ()).throw(AssertionError("copy")),
    )
    assert main(["scp", "./a", "web:/tmp/a"]) == 1
    assert "more than one match" in capsys.readouterr().err


def test_scp_tab_offers_servers_and_the_recursive_flag():
    rows = [Access("id-1", "web", "vm-a", "10.0.0.1")]

    def boom():
        raise AssertionError("access list should stay unread")

    assert candidates(["titan", "scp", ""], 2, lambda: rows) == [
        "web",
        "vm-a",
        "10.0.0.1",
    ]
    assert candidates(["titan", "scp", "-"], 2, boom) == ["-r"]
    assert candidates(["titan", "scp", "web:"], 2, boom) == []
