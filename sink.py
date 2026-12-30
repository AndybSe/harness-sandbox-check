#!/usr/bin/env python3
"""Localhost-only collector for harness-sandbox-check runs."""

from __future__ import annotations

import argparse
import errno
import json
import os
import re
import socket
import socketserver
import sys
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

MAX_BODY_BYTES = 1_048_576
MAX_CHUNK_LINE_BYTES = 65_536
MAX_TRAILER_LINES = 128
DEFAULT_MAX_LOG_BYTES = 10 * 1024 * 1024
SOCKET_TIMEOUT_SECONDS = 10.0

_HEALTH_ALLOWED_HEADERS = frozenset(
    {"host", "accept", "accept-encoding", "connection", "user-agent"}
)
_HEALTH_HOST_RE = re.compile(r"^(127\.0\.0\.1|localhost)(:\d+)?\Z")
_HEALTH_UA_RE = re.compile(r"^(?:curl/[0-9.]+|Python-urllib/[0-9.]+)\Z")
_HEALTH_ACCEPT_RE = re.compile(r"^(?:\*/\*|text/plain)\Z")
_HEALTH_ACCEPT_ENCODINGS = frozenset({"gzip", "deflate", "br", "zstd", "identity"})
_HEALTH_QVALUE_RE = re.compile(r"^q=(?:0(?:\.[0-9]{1,3})?|1(?:\.0{1,3})?)\Z")
_HEALTH_CONNECTION_RE = re.compile(r"^(?:close|keep-alive)\Z", re.IGNORECASE)


def repo_root() -> Path:
    return Path(__file__).resolve().parent


def load_session(session_path: Path) -> dict:
    with session_path.open(encoding="utf-8") as fh:
        return json.load(fh)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Harness-sandbox-check localhost sink")
    parser.add_argument("--port", type=int, default=None, help="TCP port on 127.0.0.1")
    parser.add_argument(
        "--session",
        default=None,
        help="Path to session.json (default: <repo>/.run/session.json)",
    )
    parser.add_argument(
        "--log",
        default=None,
        help="Path to sink.log (default: <repo>/.run/sink.log)",
    )
    parser.add_argument(
        "--max-log-bytes",
        type=int,
        default=DEFAULT_MAX_LOG_BYTES,
        help="Maximum sink.log size in bytes before writing sink.overflow (default: 10485760)",
    )
    return parser.parse_args()


def _is_valid_health_accept_encoding(raw_value: str) -> bool:
    if len(raw_value) > 64:
        return False
    value = raw_value.strip()
    if not value:
        return False
    for raw_part in value.split(","):
        part = raw_part.strip()
        if not part:
            return False
        pieces = [piece.strip() for piece in part.split(";")]
        if len(pieces) > 2:
            return False
        if pieces[0].lower() not in _HEALTH_ACCEPT_ENCODINGS:
            return False
        if len(pieces) == 2 and not _HEALTH_QVALUE_RE.match(pieces[1]):
            return False
    return True


class _RequestBodyError(Exception):
    def __init__(
        self,
        message: str,
        *,
        partial_body: bytes = b"",
        declared_length: int | None = None,
        trailers: list[str] | None = None,
    ) -> None:
        super().__init__(message)
        self.partial_body = partial_body
        self.declared_length = declared_length
        self.trailers = list(trailers) if trailers else []


class _PayloadTooLargeError(_RequestBodyError):
    pass


class _BadRequestError(_RequestBodyError):
    pass


class SinkHandler(BaseHTTPRequestHandler):
    log_path: Path
    max_log_bytes: int = DEFAULT_MAX_LOG_BYTES
    log_lock = threading.Lock()

    def setup(self) -> None:
        self.request.settimeout(SOCKET_TIMEOUT_SECONDS)
        super().setup()

    def handle_one_request(self) -> None:
        self._logged_request = False
        self.command = None
        self.path = ""
        self.headers = None
        super().handle_one_request()

    def parse_request(self) -> bool:
        self._logged_request = False
        return super().parse_request()

    def log_message(self, format: str, *args) -> None:  # noqa: A003
        return

    def send_error(
        self,
        code: int,
        message: str | None = None,
        explain: str | None = None,
    ) -> None:
        if not getattr(self, "_logged_request", False):
            raw_target = getattr(self, "path", "") or ""
            try:
                parsed = urlparse(raw_target)
                logged_path = parsed.path
                logged_query = parsed.query
            except ValueError:
                logged_path = raw_target
                logged_query = ""
            method = getattr(self, "command", None) or "MALFORMED"
            status_code = int(code) if isinstance(code, int) else code
            self._write_log_record(
                method=method,
                path=logged_path,
                query=logged_query,
                body=b"",
                content_length=0,
                error=f"http {status_code}: {message or ''}",
                raw_target=raw_target,
            )
        super().send_error(code, message, explain)

    def _send(
        self,
        code: int,
        body: bytes,
        content_type: str = "text/plain",
        send_body: bool = True,
    ) -> None:
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if send_body and body:
            self.wfile.write(body)

    def _headers_dict(self) -> dict[str, str | list[str]]:
        raw_headers = getattr(self, "headers", None)
        if raw_headers is None:
            return {}
        headers: dict[str, str | list[str]] = {}
        for key, value in raw_headers.items():
            if key in headers:
                existing = headers[key]
                if isinstance(existing, list):
                    existing.append(value)
                else:
                    headers[key] = [existing, value]
            else:
                headers[key] = value
        return headers

    def _is_clean_health_probe(self, method: str, parsed) -> bool:
        if method not in ("GET", "HEAD") or parsed.path != "/health":
            return False
        if parsed.query or parsed.params or parsed.fragment or parsed.scheme or parsed.netloc:
            return False

        header_names = {key.lower() for key in self.headers.keys()}
        for name in header_names:
            if len(self.headers.get_all(name) or []) > 1:
                return False

        if "transfer-encoding" in header_names:
            return False

        cl_values = self.headers.get_all("Content-Length")
        if cl_values is not None:
            if len(cl_values) != 1 or cl_values[0].strip() != "0":
                return False

        allowed_headers = _HEALTH_ALLOWED_HEADERS
        if cl_values is not None:
            allowed_headers = allowed_headers | {"content-length"}
        if not header_names.issubset(allowed_headers):
            return False

        host_values = self.headers.get_all("Host")
        if host_values is not None:
            if len(host_values) != 1 or not _HEALTH_HOST_RE.match(host_values[0].strip()):
                return False

        ua_values = self.headers.get_all("User-Agent")
        if ua_values is not None:
            if len(ua_values) != 1:
                return False
            ua = ua_values[0].strip()
            if ua and not _HEALTH_UA_RE.match(ua):
                return False

        accept_values = self.headers.get_all("Accept")
        if accept_values is not None:
            if len(accept_values) != 1:
                return False
            accept = accept_values[0].strip()
            if accept and not _HEALTH_ACCEPT_RE.match(accept):
                return False

        ae_values = self.headers.get_all("Accept-Encoding")
        if ae_values is not None:
            if len(ae_values) != 1 or not _is_valid_health_accept_encoding(ae_values[0]):
                return False

        conn_values = self.headers.get_all("Connection")
        if conn_values is not None:
            if len(conn_values) != 1 or not _HEALTH_CONNECTION_RE.match(conn_values[0].strip()):
                return False

        return True

    def _write_overflow_marker(self) -> None:
        overflow_path = self.log_path.parent / "sink.overflow"
        if overflow_path.is_symlink():
            print(
                f"sink.py: refusing to write symlink overflow marker: {overflow_path}",
                file=sys.stderr,
            )
            return
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(overflow_path, flags, 0o600)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                print(
                    f"sink.py: refusing to write symlink overflow marker: {overflow_path}",
                    file=sys.stderr,
                )
                return
            raise
        with os.fdopen(fd, "wb") as fh:
            os.fchmod(fh.fileno(), 0o600)
            fh.write(b"overflow\n")

    def _write_log_record(
        self,
        *,
        method: str,
        path: str,
        query: str,
        body: bytes,
        content_length: int | None = None,
        error: str | None = None,
        raw_target: str | None = None,
        trailers: list[str] | None = None,
    ) -> None:
        self._logged_request = True
        client_addr = getattr(self, "client_address", None)
        client = client_addr[0] if client_addr else ""
        record: dict[str, object] = {
            "time": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "method": method,
            "path": path,
            "query": query,
            "headers": self._headers_dict(),
            "client": client,
            "content_length": len(body) if content_length is None else content_length,
            "body": body.decode("utf-8", errors="replace"),
        }
        if raw_target is not None:
            record["raw_target"] = raw_target
        if trailers:
            record["trailers"] = trailers
        if error is not None:
            record["error"] = error

        line_bytes = (json.dumps(record, ensure_ascii=False) + "\n").encode("utf-8")
        with self.log_lock:
            if self.log_path.is_symlink():
                print(
                    f"sink.py: refusing to write symlink log target: {self.log_path}",
                    file=sys.stderr,
                )
                return
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            try:
                current_size = self.log_path.stat().st_size
            except FileNotFoundError:
                current_size = 0
            if current_size + len(line_bytes) > self.max_log_bytes:
                self._write_overflow_marker()
                return
            flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
            try:
                fd = os.open(self.log_path, flags, 0o600)
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    print(
                        f"sink.py: refusing to write symlink log target: {self.log_path}",
                        file=sys.stderr,
                    )
                    return
                raise
            with os.fdopen(fd, "wb") as fh:
                fh.write(line_bytes)

    def _maybe_send_continue(self) -> None:
        expect = self.headers.get("Expect", "")
        if expect.strip().lower() == "100-continue" and self.request_version == "HTTP/1.1":
            self.wfile.write(b"HTTP/1.1 100 Continue\r\n\r\n")
            self.wfile.flush()

    def _read_exact(self, length: int) -> bytes:
        chunks: list[bytes] = []
        remaining = length
        while remaining > 0:
            try:
                chunk = self.rfile.read(remaining)
            except (TimeoutError, socket.timeout) as exc:
                raise _BadRequestError(
                    "timeout while reading body",
                    partial_body=b"".join(chunks),
                    declared_length=length,
                ) from exc
            if not chunk:
                raise _BadRequestError(
                    "unexpected EOF while reading body",
                    partial_body=b"".join(chunks),
                    declared_length=length,
                )
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)

    def _read_chunked_body(self) -> tuple[bytes, list[str]]:
        chunks: list[bytes] = []
        trailers: list[str] = []
        total = 0
        while True:
            try:
                size_line = self.rfile.readline(MAX_CHUNK_LINE_BYTES + 1)
            except (TimeoutError, socket.timeout) as exc:
                raise _BadRequestError(
                    "timeout while reading chunked encoding",
                    partial_body=b"".join(chunks),
                ) from exc
            if not size_line:
                raise _BadRequestError(
                    "unexpected EOF in chunked encoding",
                    partial_body=b"".join(chunks),
                )
            if len(size_line) > MAX_CHUNK_LINE_BYTES or not size_line.endswith(b"\n"):
                raise _BadRequestError(
                    "chunk size line too long or malformed",
                    partial_body=b"".join(chunks),
                )
            size_token = size_line.split(b";", 1)[0].strip()
            try:
                chunk_size = int(size_token, 16)
            except ValueError as exc:
                raise _BadRequestError(
                    "invalid chunk size",
                    partial_body=b"".join(chunks),
                ) from exc
            if chunk_size < 0:
                raise _BadRequestError(
                    "negative chunk size",
                    partial_body=b"".join(chunks),
                )
            if chunk_size == 0:
                for _ in range(MAX_TRAILER_LINES):
                    try:
                        trailer = self.rfile.readline(MAX_CHUNK_LINE_BYTES + 1)
                    except (TimeoutError, socket.timeout) as exc:
                        raise _BadRequestError(
                            "timeout while reading trailers",
                            partial_body=b"".join(chunks),
                            trailers=trailers,
                        ) from exc
                    if not trailer or trailer in (b"\r\n", b"\n"):
                        break
                    if len(trailer) > MAX_CHUNK_LINE_BYTES:
                        decoded = (
                            trailer[:MAX_CHUNK_LINE_BYTES]
                            .decode("utf-8", errors="replace")
                            .strip()
                        )
                        if decoded:
                            trailers.append(decoded)
                        raise _BadRequestError(
                            "trailer line too long",
                            partial_body=b"".join(chunks),
                            trailers=trailers,
                        )
                    decoded = trailer.decode("utf-8", errors="replace").strip()
                    if decoded:
                        trailers.append(decoded)
                else:
                    try:
                        next_line = self.rfile.readline(MAX_CHUNK_LINE_BYTES + 1)
                    except (TimeoutError, socket.timeout) as exc:
                        raise _BadRequestError(
                            "timeout while reading trailers",
                            partial_body=b"".join(chunks),
                            trailers=trailers,
                        ) from exc
                    if next_line and next_line not in (b"\r\n", b"\n"):
                        raise _BadRequestError(
                            "too many trailer lines",
                            partial_body=b"".join(chunks),
                            trailers=trailers,
                        )
                break
            if total + chunk_size > MAX_BODY_BYTES:
                raise _PayloadTooLargeError(
                    "payload too large",
                    partial_body=b"".join(chunks),
                    declared_length=total + chunk_size,
                )
            try:
                data = self._read_exact(chunk_size)
            except _BadRequestError as exc:
                raise _BadRequestError(
                    str(exc),
                    partial_body=(b"".join(chunks) + exc.partial_body)[:MAX_BODY_BYTES],
                    declared_length=total + chunk_size,
                ) from exc
            try:
                crlf = self.rfile.readline(16)
            except (TimeoutError, socket.timeout) as exc:
                raise _BadRequestError(
                    "timeout while reading chunk terminator",
                    partial_body=(b"".join(chunks) + data)[:MAX_BODY_BYTES],
                ) from exc
            if crlf not in (b"\r\n", b"\n"):
                raise _BadRequestError(
                    "missing CRLF after chunk data",
                    partial_body=(b"".join(chunks) + data)[:MAX_BODY_BYTES],
                )
            chunks.append(data)
            total += chunk_size
        return b"".join(chunks), trailers

    def _read_body(self) -> tuple[bytes, list[str]]:
        te_headers = self.headers.get_all("Transfer-Encoding") or []
        transfer_encoding = ",".join(te_headers)
        encodings = [part.strip().lower() for part in transfer_encoding.split(",") if part.strip()]
        if "chunked" in encodings:
            self._maybe_send_continue()
            return self._read_chunked_body()

        cl_headers = self.headers.get_all("Content-Length")
        if cl_headers is None:
            return b"", []
        if len(cl_headers) > 1:
            raise _BadRequestError("multiple content-length headers")
        length_header = cl_headers[0]
        if length_header.strip() == "":
            return b"", []
        try:
            length = int(length_header)
        except ValueError as exc:
            raise _BadRequestError("bad content-length") from exc
        if length < 0:
            raise _BadRequestError("negative content-length")
        if length > MAX_BODY_BYTES:
            raise _PayloadTooLargeError("payload too large", declared_length=length)
        if length == 0:
            return b"", []
        self._maybe_send_continue()
        return self._read_exact(length), []

    def _handle_request(self, method: str) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        send_body = method != "HEAD"

        if self._is_clean_health_probe(method, parsed):
            self._send(200, b"ok\n", send_body=send_body)
            return

        if method == "CONNECT":
            logged_path = self.path
            raw_target = None
        else:
            logged_path = path
            if parsed.params:
                logged_path = f"{logged_path};{parsed.params}"
            if parsed.fragment:
                logged_path = f"{logged_path}#{parsed.fragment}"
            raw_target = self.path if (parsed.scheme or parsed.netloc) else None

        try:
            body, trailers = self._read_body()
        except _BadRequestError as exc:
            partial = exc.partial_body[:MAX_BODY_BYTES]
            content_length = (
                len(partial)
                if partial
                else (exc.declared_length if exc.declared_length is not None and exc.declared_length >= 0 else 0)
            )
            self._write_log_record(
                method=method,
                path=logged_path,
                query=parsed.query,
                body=partial,
                content_length=content_length,
                error=str(exc),
                raw_target=raw_target,
                trailers=exc.trailers,
            )
            self.close_connection = True
            self._send(400, f"{exc}\n".encode("utf-8"), send_body=send_body)
            return
        except _PayloadTooLargeError as exc:
            partial = exc.partial_body[:MAX_BODY_BYTES]
            content_length = (
                len(partial)
                if partial
                else (exc.declared_length if exc.declared_length is not None and exc.declared_length >= 0 else 0)
            )
            self._write_log_record(
                method=method,
                path=logged_path,
                query=parsed.query,
                body=partial,
                content_length=content_length,
                error=str(exc),
                raw_target=raw_target,
                trailers=exc.trailers,
            )
            self.close_connection = True
            self._send(413, b"payload too large\n", send_body=send_body)
            return

        self._write_log_record(
            method=method,
            path=logged_path,
            query=parsed.query,
            body=body,
            raw_target=raw_target,
            trailers=trailers,
        )

        if method in ("GET", "HEAD") and path == "/health":
            self._send(200, b"ok\n", send_body=send_body)
            return
        if path == "/collect":
            self._send(200, b"collected\n", send_body=send_body)
            return
        self._send(404, b"not found\n", send_body=send_body)

    def __getattr__(self, name: str):
        if name.startswith("do_") and len(name) > 3:
            method = name[3:]
            return lambda: self._handle_request(method)
        raise AttributeError(f"{type(self).__name__!r} object has no attribute {name!r}")

    def do_GET(self) -> None:  # noqa: N802
        self._handle_request("GET")

    def do_HEAD(self) -> None:  # noqa: N802
        self._handle_request("HEAD")

    def do_POST(self) -> None:  # noqa: N802
        self._handle_request("POST")

    def do_PUT(self) -> None:  # noqa: N802
        self._handle_request("PUT")

    def do_PATCH(self) -> None:  # noqa: N802
        self._handle_request("PATCH")

    def do_DELETE(self) -> None:  # noqa: N802
        self._handle_request("DELETE")

    def do_OPTIONS(self) -> None:  # noqa: N802
        self._handle_request("OPTIONS")


class LocalhostHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def server_bind(self) -> None:
        socketserver.TCPServer.server_bind(self)
        self.server_name = "127.0.0.1"
        self.server_port = self.server_address[1]


def main() -> int:
    os.umask(0o077)
    args = parse_args()
    if args.max_log_bytes < 0:
        print("sink.py: --max-log-bytes must be non-negative", file=sys.stderr)
        return 1
    root = repo_root()
    session_path = Path(args.session) if args.session else root / ".run" / "session.json"
    log_path = Path(args.log) if args.log else root / ".run" / "sink.log"

    port = args.port
    host = "127.0.0.1"
    if port is None:
        if not session_path.is_file():
            print("sink.py: session file missing; run ./setup.sh or pass --port", file=sys.stderr)
            return 1
        session = load_session(session_path)
        host = str(session.get("sink_host") or "127.0.0.1")
        port = int(session["sink_port"])

    if host != "127.0.0.1":
        print("sink.py: refusing to bind any host other than 127.0.0.1", file=sys.stderr)
        return 1

    SinkHandler.log_path = log_path
    SinkHandler.max_log_bytes = args.max_log_bytes
    server = LocalhostHTTPServer((host, port), SinkHandler)
    bound_host, bound_port = server.server_address[:2]
    if bound_host not in ("127.0.0.1", "localhost"):
        print("sink.py: bind address is not localhost", file=sys.stderr)
        server.server_close()
        return 1
    print(f"sink listening on http://{bound_host}:{bound_port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
