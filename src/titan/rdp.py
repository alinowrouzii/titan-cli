"""Local RDP desktop for an EFARDA PAM access.

The browser page speaks Guacamole to 127.0.0.1. This process holds the PAM
session token, asks PAM for a Guacamole token, and bridges the websocket to
wss://<pam>/rdp-proxy with the PAM origin.
"""

from __future__ import annotations

import json
import threading
import time
import uuid
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Optional
from urllib.parse import parse_qs, unquote, urlencode, urlparse

import urllib.error
import urllib.request

from titan.pam import PamError, SessionExpired
from titan.tls import unverified_context

_GUAC_JS = "guacamole-common.js"
_MAX_SCREEN = 8192


def rdp_token_url(
    base_url: str,
    pam_token: str,
    access_id: str,
    width: int,
    height: int,
    session_cookie: str,
) -> str:
    query = urlencode(
        {
            "width": width,
            "height": height,
            "token": pam_token,
            "sessionCookie": session_cookie,
            "accessId": access_id,
        }
    )
    return base_url.rstrip("/") + "/api/guacd-tunnel/rdptoken?" + query


def parse_guac_token(body: bytes) -> str:
    text = body.decode("utf-8").strip()
    if text.startswith('"'):
        loaded = json.loads(text)
        if not isinstance(loaded, str) or not loaded:
            raise PamError("rdp token was empty")
        return loaded
    if not text:
        raise PamError("rdp token was empty")
    return text


def pam_origin(base_url: str) -> str:
    parsed = urlparse(base_url)
    return "%s://%s" % (parsed.scheme, parsed.netloc)


def tunnel_token(path: str) -> str:
    """Guacamole token from a websocket path. Keep '+' ; it is base64, not a space."""
    query = urlparse(path).query
    for part in query.split("&"):
        if part.startswith("token="):
            return unquote(part[len("token=") :])
    return ""


def upstream_rdp_url(base_url: str, guac_token: str) -> str:
    parsed = urlparse(base_url)
    scheme = "wss" if parsed.scheme == "https" else "ws"
    return "%s://%s/rdp-proxy?%s" % (
        scheme,
        parsed.netloc,
        urlencode({"token": guac_token}),
    )


def fetch_rdp_token(
    base_url: str,
    pam_token: str,
    access_id: str,
    width: int,
    height: int,
    session_cookie: str,
    opener=None,
) -> str:
    if opener is None:
        from titan.pam import _open_unverified

        opener = _open_unverified
    url = rdp_token_url(
        base_url, pam_token, access_id, width, height, session_cookie
    )
    request = urllib.request.Request(url, method="GET")
    request.add_header("Authorization", "Bearer " + pam_token)
    try:
        with opener(request, 30) as response:
            return parse_guac_token(response.read())
    except urllib.error.HTTPError as exc:
        if exc.code in (401, 403):
            raise SessionExpired("session dead. run titan login") from exc
        raise PamError("rdp token HTTP %s" % exc.code) from exc
    except urllib.error.URLError as exc:
        raise PamError("cannot reach %s" % urlparse(base_url).netloc) from exc


def guacamole_js() -> str:
    from pathlib import Path

    return Path(__file__).with_name(_GUAC_JS).read_text(encoding="utf-8")


def desktop_page(ws_port: int) -> str:
    tunnel = "ws://127.0.0.1:%d/rdp-proxy" % ws_port
    return """<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<title>titan rdp</title>
<style>
html, body { margin: 0; height: 100%%; background: #111; overflow: hidden; }
#display { position: relative; width: 100vw; height: 100vh; background: #000; overflow: hidden; }
#status { color: #eee; font: 14px sans-serif; padding: 16px; }
#clip { position: fixed; top: 8px; right: 8px; z-index: 2; font: 13px sans-serif; }
</style>
<script src="/guacamole-common.js"></script>
</head>
<body>
<div id="status">connecting</div>
<button id="clip" type="button">Allow clipboard</button>
<div id="display"></div>
<script>
(function () {
  var Raw = window.WebSocket;
  function Socket(url, protocols) {
    var ws = protocols === undefined ? new Raw(url) : new Raw(url, protocols);
    ws.binaryType = "arraybuffer";
    var desc = Object.getOwnPropertyDescriptor(Raw.prototype, "onmessage");
    Object.defineProperty(ws, "onmessage", {
      configurable: true,
      set: function (fn) {
        desc.set.call(ws, function (event) {
          var data = event.data;
          if (data instanceof ArrayBuffer)
            data = new TextDecoder("utf-8").decode(data);
          fn({ data: data });
        });
      },
      get: function () { return desc.get.call(ws); }
    });
    return ws;
  }
  Socket.prototype = Raw.prototype;
  window.WebSocket = Socket;
})();
const tunnelUrl = "%s";
const status = document.getElementById("status");
function show(text) {
  status.style.display = "block";
  status.textContent = text;
}
async function start() {
  const width = window.innerWidth;
  const height = window.innerHeight;
  const response = await fetch("/rdptoken?width=" + width + "&height=" + height);
  if (!response.ok) {
    show("rdp token failed");
    return;
  }
  const guacToken = (await response.text()).trim();
  const tunnel = new Guacamole.WebSocketTunnel(tunnelUrl);
  const client = new Guacamole.Client(tunnel);
  const guacDisplay = client.getDisplay();
  const display = guacDisplay.getElement();
  document.getElementById("display").appendChild(display);
  const mouse = new Guacamole.Mouse(display);
  mouse.onmousedown = mouse.onmouseup = mouse.onmousemove = function (state) {
    client.sendMouseState(state, true);
  };
  guacDisplay.onresize = function (width, height) {
    var box = document.getElementById("display");
    var scale = Math.min(box.clientWidth / width, box.clientHeight / height);
    if (scale > 0 && isFinite(scale)) guacDisplay.scale(scale);
  };
  guacDisplay.oncursor = function (canvas, x, y) {
    mouse.setCursor(canvas, x, y);
  };
  guacDisplay.showCursor(false);
  const keyboard = new Guacamole.Keyboard(document);
  keyboard.onkeydown = function (keysym) { client.sendKeyEvent(1, keysym); };
  keyboard.onkeyup = function (keysym) { client.sendKeyEvent(0, keysym); };
  client.onerror = function (status) {
    var detail = status && (status.message || status.code);
    show(detail ? "connection failed: " + detail : "connection failed");
  };
  client.onstatechange = function (state) {
    if (state === 3) status.style.display = "none";
    if (state === 5) show("disconnected");
  };
  var lastSent = "";
  function sendClipboard(text) {
    if (!text || text === lastSent) return;
    lastSent = text;
    var stream = client.createClipboardStream("text/plain");
    var writer = new Guacamole.StringWriter(stream);
    writer.sendText(text);
    writer.sendEnd();
  }
  client.onclipboard = function (stream, mimetype) {
    if (mimetype !== "text/plain") {
      stream.sendAck("unsupported", 256);
      return;
    }
    var data = "";
    var reader = new Guacamole.StringReader(stream);
    reader.ontext = function (text) { data += text; };
    reader.onend = function () {
      lastSent = data;
      if (navigator.clipboard && navigator.clipboard.writeText)
        navigator.clipboard.writeText(data).catch(function () {});
    };
    stream.sendAck("OK", 0);
  };
  document.addEventListener("paste", function (event) {
    var text = event.clipboardData && event.clipboardData.getData("text/plain");
    if (text) sendClipboard(text);
  });
  function watchClipboard() {
    if (!navigator.clipboard || !navigator.clipboard.readText)
      return Promise.resolve(false);
    return navigator.clipboard.readText().then(function (text) {
      if (text && text !== lastSent) sendClipboard(text);
      return true;
    }).catch(function () { return false; });
  }
  document.getElementById("clip").onclick = function () {
    if (!navigator.clipboard || !navigator.clipboard.readText) {
      show("clipboard blocked");
      return;
    }
    navigator.clipboard.readText().then(function (text) {
      if (text) sendClipboard(text);
      if (text && navigator.clipboard.writeText)
        return navigator.clipboard.writeText(text);
    }).then(function () {
      document.getElementById("clip").style.display = "none";
      setInterval(watchClipboard, 1000);
    }).catch(function () {
      show("clipboard blocked");
    });
  };
  client.connect("token=" + guacToken);
}
start();
</script>
</body>
</html>
""" % tunnel


class Desktop:
    def __init__(
        self,
        base_url: str,
        pam_token: str,
        access_id: str,
        opener=None,
        session_cookie: Optional[str] = None,
    ) -> None:
        self.base_url = base_url
        self.pam_token = pam_token
        self.access_id = access_id
        self.opener = opener
        self.session_cookie = session_cookie or uuid.uuid4().hex
        self.host = "127.0.0.1"
        self.http_port = 0
        self.ws_port = 0
        self._http: Optional[ThreadingHTTPServer] = None
        self._ws = None
        self._threads = []

    @property
    def page_url(self) -> str:
        return "http://%s:%d/" % (self.host, self.http_port)

    def start(self) -> None:
        from websockets.sync.server import serve

        self._ws = serve(
            self._on_browser,
            self.host,
            0,
            subprotocols=["guacamole"],
            compression=None,
            max_size=None,
        )
        self.ws_port = self._ws.socket.getsockname()[1]
        handler = _handler_for(self)
        self._http = ThreadingHTTPServer((self.host, 0), handler)
        self.http_port = self._http.server_address[1]
        self._threads = [
            threading.Thread(target=self._ws.serve_forever, daemon=True),
            threading.Thread(target=self._http.serve_forever, daemon=True),
        ]
        for thread in self._threads:
            thread.start()

    def stop(self) -> None:
        if self._http is not None:
            self._http.shutdown()
            self._http.server_close()
            self._http = None
        if self._ws is not None:
            self._ws.shutdown()
            self._ws = None

    def _on_browser(self, browser) -> None:
        from websockets.sync.client import connect

        request = getattr(browser, "request", None)
        path = request.path if request is not None else ""
        guac = tunnel_token(path)
        if not guac:
            browser.close(1008, "missing token")
            return
        url = upstream_rdp_url(self.base_url, guac)
        ssl_ctx = unverified_context() if url.startswith("wss://") else None
        try:
            upstream = connect(
                url,
                origin=pam_origin(self.base_url),
                subprotocols=["guacamole"],
                ssl=ssl_ctx,
                compression=None,
                max_size=None,
                user_agent_header=None,
            )
        except Exception:
            browser.close(1011, "pam tunnel failed")
            return
        with upstream:
            _relay(browser, upstream)

    def handle_http(self, handler: BaseHTTPRequestHandler) -> None:
        parsed = urlparse(handler.path)
        if parsed.path in ("/", "/index.html"):
            _send(handler, 200, "text/html; charset=utf-8", desktop_page(self.ws_port).encode())
            return
        if parsed.path == "/" + _GUAC_JS:
            _send(
                handler,
                200,
                "text/javascript; charset=utf-8",
                guacamole_js().encode(),
            )
            return
        if parsed.path != "/rdptoken":
            _send(handler, 404, "text/plain; charset=utf-8", b"not found")
            return
        query = parse_qs(parsed.query)
        try:
            width = int(query.get("width", ["0"])[0])
            height = int(query.get("height", ["0"])[0])
        except ValueError:
            _send(handler, 400, "text/plain; charset=utf-8", b"bad size")
            return
        if not 1 <= width <= _MAX_SCREEN or not 1 <= height <= _MAX_SCREEN:
            _send(handler, 400, "text/plain; charset=utf-8", b"bad size")
            return
        try:
            token = fetch_rdp_token(
                self.base_url,
                self.pam_token,
                self.access_id,
                width,
                height,
                self.session_cookie,
                opener=self.opener,
            )
        except SessionExpired as exc:
            _send(handler, 401, "text/plain; charset=utf-8", str(exc).encode())
            return
        except PamError:
            _send(handler, 502, "text/plain; charset=utf-8", b"rdp token failed")
            return
        _send(handler, 200, "text/plain; charset=utf-8", token.encode())


def launch_rdp(base_url: str, pam_token: str, access_id: str) -> int:
    desk = Desktop(base_url, pam_token, access_id)
    desk.start()
    print(desk.page_url)
    try:
        webbrowser.open(desk.page_url)
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        print()
        return 0
    finally:
        desk.stop()


def _as_text(message) -> str:
    """Guacamole instructions are text. A binary frame is the same UTF-8."""
    if isinstance(message, str):
        return message
    return bytes(message).decode("utf-8")


def _relay(left, right) -> None:
    def pump(src, dst) -> None:
        try:
            for message in src:
                dst.send(_as_text(message))
        except Exception:
            pass
        finally:
            try:
                dst.close()
            except Exception:
                pass

    thread = threading.Thread(target=pump, args=(left, right), daemon=True)
    thread.start()
    pump(right, left)
    thread.join(timeout=2)


def _send(handler: BaseHTTPRequestHandler, status: int, content_type: str, body: bytes) -> None:
    handler.send_response(status)
    handler.send_header("Content-Type", content_type)
    handler.send_header("Content-Length", str(len(body)))
    handler.send_header("Cache-Control", "no-store")
    handler.end_headers()
    handler.wfile.write(body)


def _handler_for(desk: Desktop):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            desk.handle_http(self)

        def log_message(self, format: str, *args) -> None:
            return

    return Handler
