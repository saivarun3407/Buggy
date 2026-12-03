"""A browsing proxy in front of the capture gateway: any browser, any driver, same guards.

Point a browser at it (Chrome with ``--proxy-server``, driven by a person,
Claude in Chrome or Playwright) and every request the browser makes goes
through :meth:`CaptureGateway.send`, exactly like a request an agent sends:

* off-scope hosts are refused, at ``CONNECT`` already, so nothing leaves;
* the engagement's rate limit and halt switch apply;
* a state-changing request (POST, PUT, PATCH, DELETE) is held for the
  operator's approval. The browser's request waits, up to ``approval_wait``
  seconds, and is sent the moment it is approved; if the wait runs out the
  browser gets a page that names the approval to give;
* every exchange is recorded as a capture and on the ledger, so a finding can
  cite what the browser did.

HTTPS is read by terminating TLS here with a certificate for the requested
host, signed by a CA this proxy makes once (kept with the capture data). All
leaf certificates share one key, so Chrome can trust them without the CA
being installed anywhere: ``--ignore-certificate-errors-spki-list`` with the
hash this proxy prints (that flag only works with its own ``--user-data-dir``).

What the browser did is also written, as request shapes without credentials,
to ``<browsed root>/<engagement>/browsed.jsonl``. Recon reads that file
(:mod:`buggy.pipeline.tools.browsed`), so the probes test what a user did.

Deterministic code, no model. WebSockets are not proxied.
"""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import hashlib
import html
import ipaddress
import json
import logging
import socketserver
import ssl
import sys
import tempfile
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from buggy.capture.gateway import CaptureGateway, GatewayRefusal, Roots
from buggy.pipeline.tools import browsed

log = logging.getLogger("buggy.capture.proxy")

DEFAULT_PORT = 8899
#: Seconds a held request waits for the operator before the browser is told.
APPROVAL_WAIT = 120.0
APPROVAL_POLL = 2.0
NOTE = "browser (proxy)"
MAX_BODY = 1024 * 1024
#: Request headers that describe the hop to this proxy, not the request.
_HOP = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-connection",
        "proxy-authorization",
        "proxy-authenticate",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
        "content-length",
        "host",
    }
)
#: Response headers not passed back: the hop's own, and ones that would let the
#: browser leave the proxy (HTTP/3 over UDP is not proxied).
_DROP_RESPONSE = _HOP | {"alt-svc", "public-key-pins"}


# ── certificates ─────────────────────────────────────────────────────


def _now() -> dt.datetime:
    return dt.datetime.now(dt.UTC)


def _pem_key(key: ec.EllipticCurvePrivateKey) -> bytes:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def _load_or_make_key(path: Path) -> ec.EllipticCurvePrivateKey:
    if path.exists():
        key = serialization.load_pem_private_key(path.read_bytes(), password=None)
        if isinstance(key, ec.EllipticCurvePrivateKey):
            return key
    key = ec.generate_private_key(ec.SECP256R1())
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(_pem_key(key))
    path.chmod(0o600)
    return key


class CertificateAuthority:
    """The proxy's own CA and the one key every host certificate it issues uses."""

    def __init__(self, directory: Path) -> None:
        self.directory = directory
        self.ca_key = _load_or_make_key(directory / "ca-key.pem")
        self.leaf_key = _load_or_make_key(directory / "leaf-key.pem")
        cert_path = directory / "ca.pem"
        cert = None
        if cert_path.exists():
            cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
            if cert.public_key() != self.ca_key.public_key() or cert.not_valid_after_utc < _now():
                cert = None
        if cert is None:
            cert = self._make_ca()
            cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        self.ca_cert = cert
        self._work = Path(tempfile.mkdtemp(prefix="buggy-proxy-"))
        (self._work / "leaf-key.pem").write_bytes(_pem_key(self.leaf_key))
        self._contexts: OrderedDict[str, ssl.SSLContext] = OrderedDict()
        self._lock = threading.Lock()

    def _make_ca(self) -> x509.Certificate:
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Buggy local proxy CA")])
        now = _now()
        return (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(self.ca_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(days=1))
            .not_valid_after(now + dt.timedelta(days=825))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    key_cert_sign=True,
                    crl_sign=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )  # fmt: skip
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(self.ca_key.public_key()), critical=False
            )
            .sign(self.ca_key, hashes.SHA256())
        )

    @property
    def spki(self) -> str:
        """The base64 SHA-256 of the host certificates' public key, for Chrome's
        ``--ignore-certificate-errors-spki-list``."""
        der = self.leaf_key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        return base64.b64encode(hashlib.sha256(der).digest()).decode()

    def leaf(self, host: str) -> x509.Certificate:
        try:
            alt: x509.GeneralName = x509.IPAddress(ipaddress.ip_address(host))
        except ValueError:
            alt = x509.DNSName(host)
        now = _now()
        return (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host[:64])]))
            .issuer_name(self.ca_cert.subject)
            .public_key(self.leaf_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(days=1))
            .not_valid_after(now + dt.timedelta(days=390))
            .add_extension(x509.SubjectAlternativeName([alt]), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(self.ca_key.public_key()),
                critical=False,
            )
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(self.leaf_key.public_key()),
                critical=False,
            )
            .sign(self.ca_key, hashes.SHA256())
        )

    def context(self, host: str) -> ssl.SSLContext:
        """A server TLS context presenting a certificate for ``host`` (cached)."""
        with self._lock:
            cached = self._contexts.get(host)
            if cached is not None:
                self._contexts.move_to_end(host)
                return cached
            chain = self._work / f"{hashlib.sha256(host.encode()).hexdigest()[:20]}.pem"
            chain.write_bytes(
                self.leaf(host).public_bytes(serialization.Encoding.PEM)
                + self.ca_cert.public_bytes(serialization.Encoding.PEM)
            )
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.set_alpn_protocols(["http/1.1"])
            context.load_cert_chain(chain, self._work / "leaf-key.pem")
            self._contexts[host] = context
            while len(self._contexts) > 256:
                self._contexts.popitem(last=False)
            return context


# ── the proxy ────────────────────────────────────────────────────────


@dataclass
class ProxyConfig:
    engagement: str
    approval_wait: float = APPROVAL_WAIT
    approval_poll: float = APPROVAL_POLL
    browsed_root: Path | None = None


class BrowsedLog:
    """Appends request shapes to ``<root>/<engagement>/browsed.jsonl``."""

    def __init__(self, root: Path | None, engagement: str) -> None:
        self.path = browsed.path_for(root, engagement) if root is not None else None
        self._lock = threading.Lock()

    def add(self, line: dict[str, Any] | None) -> None:
        if self.path is None or line is None:
            return
        with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(line, sort_keys=True) + "\n")


class BrowsingProxy(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        address: tuple[str, int],
        gateway: CaptureGateway,
        ca: CertificateAuthority,
        config: ProxyConfig,
        *,
        sleep: Any = time.sleep,
        clock: Any = time.monotonic,
    ) -> None:
        super().__init__(address, _Handler)
        self.gateway = gateway
        self.ca = ca
        self.config = config
        self.browsed = BrowsedLog(config.browsed_root, config.engagement)
        self.sleep = sleep
        self.clock = clock
        self._said: set[str] = set()
        self._said_lock = threading.Lock()

    def say_once(self, key: str, text: str) -> None:
        """Print an operator-facing line once (off-scope hosts repeat a lot)."""
        with self._said_lock:
            if key in self._said:
                return
            self._said.add(key)
        print(text, file=sys.stderr, flush=True)

    def in_scope(self, url: str) -> tuple[bool, str]:
        try:
            scope, _document = self.gateway.scope_for(self.config.engagement)
        except GatewayRefusal as refusal:
            return False, refusal.detail
        return scope.decide(url)


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: BrowsingProxy  # pyright: ignore[reportIncompatibleVariableOverride]
    _origin = ""  # set once a CONNECT tunnel is open: requests then carry a path only

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002 - stdlib signature
        log.debug("%s " + format, self.address_string(), *args)

    def finish(self) -> None:
        try:
            super().finish()
        finally:
            if isinstance(self.connection, ssl.SSLSocket):
                self.connection.close()

    # ── CONNECT: open a TLS tunnel we can read ──────────────────────

    def do_CONNECT(self) -> None:
        host, _, port_text = self.path.rpartition(":")
        host = host.strip("[]").lower()
        try:
            port = int(port_text)
        except ValueError:
            self._reply(400, "bad CONNECT target", close=True)
            return
        origin = f"https://{host}" + ("" if port == 443 else f":{port}")
        allowed, reason = self.server.in_scope(origin + "/")
        if not allowed:
            self.server.say_once(host, f"BLOCKED  {host}  not in scope ({reason})")
            self._reply(403, f"{host} is not in the engagement's scope ({reason})", close=True)
            return
        self.send_response(200, "Connection Established")
        self.end_headers()
        self.wfile.flush()
        try:
            tls = self.server.ca.context(host).wrap_socket(self.connection, server_side=True)
        except (ssl.SSLError, OSError) as exc:
            log.info("TLS with the browser failed for %s: %s", host, exc)
            self.close_connection = True
            return
        self.connection = tls
        self.rfile = tls.makefile("rb", self.rbufsize)
        self.wfile = socketserver._SocketWriter(tls)  # type: ignore[attr-defined]
        self._origin = origin
        self.close_connection = False

    # ── every other method ──────────────────────────────────────────

    def do_GET(self) -> None:
        self._forward()

    do_HEAD = do_POST = do_PUT = do_PATCH = do_DELETE = do_OPTIONS = do_GET

    def _url(self) -> str:
        if self._origin:
            return self._origin + (self.path if self.path.startswith("/") else "/" + self.path)
        return self.path  # a plain-HTTP proxy request carries the absolute URL

    def _body(self) -> bytes | None:
        if "chunked" in (self.headers.get("Transfer-Encoding") or "").lower():
            chunks: list[bytes] = []
            size = 0
            while True:
                line = self.rfile.readline(65537)
                length = int(line.split(b";")[0].strip() or b"0", 16)
                if length == 0:
                    while self.rfile.readline(65537) not in (b"\r\n", b"\n", b""):
                        pass
                    return b"".join(chunks)
                size += length
                if size > MAX_BODY:
                    return None
                chunks.append(self.rfile.read(length))
                self.rfile.readline(65537)
        length = int(self.headers.get("Content-Length") or 0)
        if length > MAX_BODY:
            return None
        return self.rfile.read(length) if length else b""

    def _forward(self) -> None:
        method = self.command.upper()
        url = self._url()
        if urlsplit(url).scheme not in ("http", "https"):
            self._reply(400, "send absolute http(s) URLs to this proxy")
            return
        if (self.headers.get("Upgrade") or "").lower() == "websocket":
            self._reply(501, "WebSockets are not proxied by Buggy")
            return
        body = self._body()
        if body is None:
            self._reply(413, f"request body over {MAX_BODY} bytes", close=True)
            return
        headers = {k: v for k, v in self.headers.items() if k.lower() not in _HOP}
        # Readable captures: ask for an unencoded answer (the browser copes either way).
        headers = {k: v for k, v in headers.items() if k.lower() != "accept-encoding"}
        headers["Accept-Encoding"] = "identity"
        capture = self._send(method, url, headers, body)
        if capture is None:
            return
        if capture.error or capture.status is None:
            self._reply(502, f"the target did not answer: {capture.error or 'no status'}")
            return
        self.server.browsed.add(
            browsed.entry(
                method=method,
                url=url,
                status=capture.status,
                response_type=_header(capture.response_headers, "content-type"),
                request_type=self.headers.get("Content-Type") or "",
                body=body,
                capture_id=capture.id,
                ts=time.time(),
            )
        )
        self._relay(method, capture.status, capture.response_headers, capture.response_body)

    def _send(self, method: str, url: str, headers: dict[str, str], body: bytes) -> Any:
        gateway, config = self.server.gateway, self.server.config
        deadline = self.server.clock() + config.approval_wait
        announced = False
        while True:
            try:
                return gateway.send(
                    config.engagement, method, url, headers=headers, body=body or None, note=NOTE
                )
            except GatewayRefusal as refusal:
                if refusal.code != "APPROVAL_REQUIRED":
                    self.server.say_once(
                        f"{refusal.code}|{method}|{url}", f"REFUSED  {refusal.code}  {method} {url}"
                    )
                    self._reply(403, refusal.detail, code=refusal.code)
                    return None
                request_id = str(refusal.extra.get("request_id") or "")
                if not announced:
                    print(
                        f"HELD     {method} {url}\n"
                        f"         approve: buggy-cli approvals allow {config.engagement} "
                        f"{request_id}",
                        file=sys.stderr,
                        flush=True,
                    )
                    announced = True
                if self.server.clock() >= deadline:
                    self._reply(
                        403,
                        f"{method} {url} changes state, so it waits for your approval. Run: "
                        f"buggy-cli approvals allow {config.engagement} {request_id} — then submit "
                        "it again in the browser.",
                        code="APPROVAL_REQUIRED",
                    )
                    return None
                self.server.sleep(config.approval_poll)

    # ── answers ─────────────────────────────────────────────────────

    def _relay(self, method: str, status: int, headers: dict[str, str], body: bytes) -> None:
        self.send_response(status)
        for name, value in headers.items():
            if name.lower() in _DROP_RESPONSE:
                continue
            for part in value.split("\n") if name.lower() == "set-cookie" else [value]:
                self.send_header(name, part)
        payload = b"" if method == "HEAD" or status in (204, 304) or status < 200 else body
        if method != "HEAD":
            self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        if payload:
            self.wfile.write(payload)

    def _reply(self, status: int, text: str, *, code: str = "", close: bool = False) -> None:
        page = (
            "<!doctype html><meta charset=utf-8><title>Buggy proxy</title>"
            "<body style='font:15px system-ui;max-width:42rem;margin:3rem auto;padding:0 1rem'>"
            f"<h1 style='font-size:20px'>Buggy proxy: {html.escape(code or str(status))}</h1>"
            f"<p>{html.escape(text)}</p></body>"
        ).encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(page)))
        self.send_header("Cache-Control", "no-store")
        if code:
            self.send_header("X-Buggy-Refused", code)
        if close:
            self.send_header("Connection", "close")
            self.close_connection = True
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(page)


def _header(headers: dict[str, str], name: str) -> str:
    return next((v for k, v in headers.items() if k.lower() == name), "")


# ── running it ───────────────────────────────────────────────────────


def build(
    engagement: str,
    *,
    host: str = "127.0.0.1",
    port: int = DEFAULT_PORT,
    roots: Roots | None = None,
    gateway: CaptureGateway | None = None,
    approval_wait: float = APPROVAL_WAIT,
    browsed_root: Path | None = None,
) -> BrowsingProxy:
    roots = roots or Roots.from_env()
    gateway = gateway or CaptureGateway(roots)
    gateway.scope_for(engagement)  # no enforced scope: refuse to start
    ca = CertificateAuthority(roots.data / "proxy-ca")
    config = ProxyConfig(
        engagement,
        approval_wait=approval_wait,
        browsed_root=browsed_root if browsed_root is not None else browsed.root(),
    )
    return BrowsingProxy((host, port), gateway, ca, config)


def publish_trust(server: BrowsingProxy, audit: Path) -> Path:
    """Write the CA certificate and the SPKI hash where the operator can read them."""
    out = audit / "proxy"
    out.mkdir(parents=True, exist_ok=True)
    (out / "ca.pem").write_bytes(server.ca.ca_cert.public_bytes(serialization.Encoding.PEM))
    (out / "spki.txt").write_text(server.ca.spki + "\n", encoding="utf-8")
    return out


def banner(server: BrowsingProxy, port: int, trust_dir: Path) -> str:
    spki = server.ca.spki
    return "\n".join(
        [
            f"Buggy browsing proxy for engagement {server.config.engagement!r} on 127.0.0.1:{port}",
            "Every request goes through the capture gateway: scope, rate limit, approvals, "
            "recorded.",
            "",
            "Start a separate Chrome that uses it (its own profile folder; install the Claude "
            "extension there):",
            '  open -na "Google Chrome" --args --user-data-dir="$HOME/.buggy/chrome" '
            f'--proxy-server="http://127.0.0.1:{port}" '
            f'--ignore-certificate-errors-spki-list="{spki}"',
            "",
            f"CA certificate and SPKI hash: {trust_dir} (on your machine: ~/.buggy/audit/proxy)",
            "Then: buggy hunt --resume <engagement>  (recon reads what you browsed)",
        ]
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="buggy-proxy",
        description="Browse an engagement's targets through the capture gateway.",
    )
    parser.add_argument("engagement", help="engagement name (its scope must be enforced)")
    parser.add_argument("--host", default="127.0.0.1", help="bind address (0.0.0.0 in a container)")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument(
        "--approval-wait",
        type=float,
        default=APPROVAL_WAIT,
        help="seconds a held request waits for your approval before the browser is told",
    )
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.WARNING, format="%(message)s")
    roots = Roots.from_env()
    try:
        server = build(
            args.engagement,
            host=args.host,
            port=args.port,
            roots=roots,
            approval_wait=args.approval_wait,
        )
    except GatewayRefusal as refusal:
        print(f"cannot start: {refusal.detail}", file=sys.stderr)
        return 2
    trust_dir = publish_trust(server, roots.audit)
    print(banner(server, args.port, trust_dir), file=sys.stderr, flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())


__all__ = [
    "APPROVAL_WAIT",
    "DEFAULT_PORT",
    "BrowsingProxy",
    "CertificateAuthority",
    "ProxyConfig",
    "banner",
    "build",
    "main",
    "publish_trust",
]
