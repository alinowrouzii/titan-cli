import json
import struct
from urllib.parse import parse_qs, urlparse

from titan.accesses import Access
from titan.cli import main
from titan.complete import candidates
from titan.pam import encode_list_accesses, encode_list_ssh
from titan.rdp import (
    Desktop,
    desktop_page,
    fetch_rdp_token,
    guacamole_js,
    pam_origin,
    parse_guac_token,
    rdp_token_url,
    tunnel_token,
    upstream_rdp_url,
)


def _protocol_marker(protocol: int) -> bytes:
    # LIST field 1, one struct, I32 field 1, then the protocol enum.
    return (
        bytes([0x0F, 0x00, 0x01, 0x0C, 0x00, 0x00, 0x00, 0x01, 0x08, 0x00, 0x01])
        + struct.pack(">i", protocol)
    )


def test_rdp_list_body_uses_protocol_2():
    body = encode_list_accesses(2, 0, 100)
    assert b"getSelfAllowedAccess" in body
    assert _protocol_marker(2) in body
    assert struct.pack(">i", 1) in body
    assert struct.pack(">i", 3) in body
    assert encode_list_ssh(0, 100) == encode_list_accesses(1, 0, 100)


def test_rdp_token_url_matches_the_browser_query():
    url = rdp_token_url(
        "https://titan.efarda.ir",
        pam_token="pam-secret",
        access_id="acc-1",
        width=1280,
        height=720,
        session_cookie="abc123",
    )
    parsed = urlparse(url)
    query = parse_qs(parsed.query)
    assert parsed.scheme == "https"
    assert parsed.netloc == "titan.efarda.ir"
    assert parsed.path == "/api/guacd-tunnel/rdptoken"
    assert query["width"] == ["1280"]
    assert query["height"] == ["720"]
    assert query["token"] == ["pam-secret"]
    assert query["sessionCookie"] == ["abc123"]
    assert query["accessId"] == ["acc-1"]
    assert "-" not in query["sessionCookie"][0]


def test_parse_guac_token_accepts_raw_and_json_string():
    assert parse_guac_token(b"guac-token") == "guac-token"
    assert parse_guac_token(json.dumps("guac-token").encode()) == "guac-token"


def test_upstream_socket_uses_pam_host_and_guacamole_token():
    assert pam_origin("https://titan.efarda.ir") == "https://titan.efarda.ir"
    assert (
        upstream_rdp_url("https://titan.efarda.ir", "guac-token")
        == "wss://titan.efarda.ir/rdp-proxy?token=guac-token"
    )
    assert (
        upstream_rdp_url("http://titan.example.ir", "guac token")
        == "ws://titan.example.ir/rdp-proxy?token=guac+token"
    )


class _Body:
    def __init__(self, payload: bytes) -> None:
        self.payload = payload

    def read(self) -> bytes:
        return self.payload

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


def test_fetch_rdp_token_sends_session_token_and_returns_body():
    seen = {}

    def opener(request, timeout):
        seen["url"] = request.full_url
        seen["auth"] = request.get_header("Authorization")
        seen["timeout"] = timeout
        return _Body(b"guac-token")

    got = fetch_rdp_token(
        "https://titan.efarda.ir",
        pam_token="pam-secret",
        access_id="acc-1",
        width=800,
        height=600,
        session_cookie="cookie",
        opener=opener,
    )
    query = parse_qs(urlparse(seen["url"]).query)
    assert got == "guac-token"
    assert query["token"] == ["pam-secret"]
    assert query["accessId"] == ["acc-1"]
    assert query["width"] == ["800"]
    assert seen["auth"] == "Bearer pam-secret"
    assert seen["timeout"] == 30


def test_tunnel_token_keeps_base64_plus():
    assert tunnel_token("/rdp-proxy?token=ab+c/d%3D%3D") == "ab+c/d=="


def test_desktop_page_uses_local_tunnel_and_omits_pam_token():
    html = desktop_page(8765)
    assert "ws://127.0.0.1:8765/rdp-proxy" in html
    assert "/rdptoken?width=" in html
    assert "Guacamole.WebSocketTunnel" in html
    assert "Guacamole.Mouse" in html
    assert "Guacamole.Keyboard" in html
    assert "client.connect(" in html
    assert "createClipboardStream" in html
    assert "readText" in html
    assert "Allow clipboard" in html
    assert "pam-secret" not in html


def test_packaged_guacamole_client_has_the_tunnel():
    script = guacamole_js()
    assert "WebSocketTunnel" in script
    assert len(script) > 1000


def test_local_rdptoken_uses_window_size_and_hides_pam_token():
    seen = {}

    def opener(request, timeout):
        seen["url"] = request.full_url
        return _Body(b"guac-token")

    desk = Desktop(
        "https://titan.efarda.ir",
        pam_token="pam-secret",
        access_id="acc-1",
        opener=opener,
        session_cookie="cookie",
    )
    desk.start()
    try:
        import urllib.request

        page = urllib.request.urlopen(desk.page_url, timeout=5).read().decode()
        token = urllib.request.urlopen(
            desk.page_url + "rdptoken?width=800&height=600",
            timeout=5,
        ).read()
        script = urllib.request.urlopen(
            desk.page_url + "guacamole-common.js",
            timeout=5,
        ).read()
    finally:
        desk.stop()
    query = parse_qs(urlparse(seen["url"]).query)
    assert desk.host == "127.0.0.1"
    assert "pam-secret" not in page
    assert "ws://127.0.0.1:%d/rdp-proxy" % desk.ws_port in page
    assert token == b"guac-token"
    assert query["width"] == ["800"]
    assert query["height"] == ["600"]
    assert query["accessId"] == ["acc-1"]
    assert b"WebSocketTunnel" in script


def test_bridge_forwards_with_pam_origin():
    import threading

    from websockets.sync.client import connect
    from websockets.sync.server import serve

    seen = {}

    def upstream(connection):
        seen["origin"] = connection.request.headers["Origin"]
        seen["path"] = connection.request.path
        seen["sub"] = connection.subprotocol
        seen["ext"] = connection.request.headers.get("Sec-WebSocket-Extensions")
        connection.send(b"5.ready;")
        for message in connection:
            seen["inbound"] = message
            break

    server = serve(upstream, "127.0.0.1", 0, subprotocols=["guacamole"])
    port = server.socket.getsockname()[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    desk = Desktop(
        "http://127.0.0.1:%d" % port,
        pam_token="pam-secret",
        access_id="acc-1",
        opener=lambda request, timeout: None,
        session_cookie="cookie",
    )
    desk.start()
    try:
        with connect(
            "ws://127.0.0.1:%d/rdp-proxy?token=guac-token" % desk.ws_port,
            subprotocols=["guacamole"],
        ) as client:
            got = client.recv(timeout=2)
            assert isinstance(got, str)
            assert got == "5.ready;"
            client.send("ping")
            for _ in range(20):
                if seen.get("inbound") == "ping":
                    break
                import time

                time.sleep(0.05)
    finally:
        desk.stop()
        server.shutdown()
    assert seen["origin"] == "http://127.0.0.1:%d" % port
    assert seen["path"] == "/rdp-proxy?token=guac-token"
    assert seen["sub"] == "guacamole"
    assert seen["inbound"] == "ping"
    assert not seen["ext"] or "deflate" not in seen["ext"].lower()


def test_rdp_tab_lists_rdp_rows_only():
    def ssh_rows():
        raise AssertionError("ssh list")

    rows = [Access("id-1", "win-access", "win-host", "10.9.9.9")]
    assert candidates(["titan", "rdp", "wi"], 2, ssh_rows, lambda: rows) == [
        "win-access",
        "win-host",
    ]


def test_rdp_command_opens_one_match(monkeypatch):
    opened = {}
    rows = [Access("acc-1", "win-access", "win-host", "10.9.9.9")]
    monkeypatch.setattr("titan.cli._load_accesses_for", lambda protocol: rows)
    monkeypatch.setattr("titan.cli._token", lambda: "pam-secret")
    monkeypatch.setattr("titan.cli.base_url", lambda: "https://titan.efarda.ir")

    def launch(base_url, pam_token, access_id):
        opened["base"] = base_url
        opened["token"] = pam_token
        opened["id"] = access_id
        return 0

    monkeypatch.setattr("titan.cli.launch_rdp", launch)
    assert main(["rdp", "win-host"]) == 0
    assert opened == {
        "base": "https://titan.efarda.ir",
        "token": "pam-secret",
        "id": "acc-1",
    }
