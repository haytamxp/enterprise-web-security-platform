
"""
Local HTTP server exposing the P1 ARTEX bridge.

Endpoints:
    POST /preflight
    POST /complete
    POST /release

The server only binds to a loopback address.
It does not execute HTTP requests against target systems.
"""

from __future__ import annotations

import ipaddress
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlsplit

from artex_bridge import ArtexBridge, BridgeError


MAX_REQUEST_BYTES = 64 * 1024
MAX_RESPONSE_BYTES = 64 * 1024


class P1BridgeHTTPServer(ThreadingHTTPServer):
    """Threaded HTTP server restricted to loopback interfaces."""

    daemon_threads = True
    allow_reuse_address = True
    block_on_close = True

    def __init__(
        self,
        server_address: tuple[str, int],
        bridge: ArtexBridge,
        allow_docker: bool = False,
    ):
        host, port = server_address

        try:
            address = ipaddress.ip_address(host)
        except ValueError as exc:
            raise ValueError(
                "The P1 bridge server must bind to a loopback IP address."
            ) from exc

        if not address.is_loopback and not (
            allow_docker and address == ipaddress.ip_address("0.0.0.0")
        ):
            raise ValueError(
                "The P1 bridge server must bind to loopback, "
                "or use explicit Docker mode on 0.0.0.0."
            )

        if not isinstance(bridge, ArtexBridge):
            raise TypeError("bridge must be an ArtexBridge instance.")

        self.bridge = bridge

        handler = self._build_handler()
        super().__init__((host, port), handler)

    def _build_handler(self):
        bridge = self.bridge

        class RequestHandler(BaseHTTPRequestHandler):

            protocol_version = "HTTP/1.1"
            server_version = "P1Bridge/1.0"
            sys_version = ""

            def log_message(
                self,
                format_string: str,
                *args: Any,
            ) -> None:
                # Never log request headers, tokens or payloads.
                return

            def _send_json(
                self,
                status: int,
                payload: dict,
            ) -> None:
                """Send a complete JSON response and close the connection."""

                self.close_connection = True

                try:
                    body = json.dumps(
                        payload,
                        ensure_ascii=True,
                        allow_nan=False,
                    ).encode("utf-8")
                except (TypeError, ValueError):
                    status = 500
                    body = b'{"error":"Internal response error."}'

                if len(body) > MAX_RESPONSE_BYTES:
                    status = 500
                    body = b'{"error":"Response too large."}'

                try:
                    self.send_response(status)
                    self.send_header(
                        "Content-Type",
                        "application/json; charset=utf-8",
                    )
                    self.send_header(
                        "Content-Length",
                        str(len(body)),
                    )
                    self.send_header("Cache-Control", "no-store")
                    self.send_header(
                        "X-Content-Type-Options",
                        "nosniff",
                    )
                    self.send_header("Connection", "close")
                    self.end_headers()

                    self.wfile.write(body)
                    self.wfile.flush()

                except (
                    BrokenPipeError,
                    ConnectionResetError,
                    ConnectionAbortedError,
                    OSError,
                ):
                    self.close_connection = True

            def _discard_request_body(self) -> None:
                """
                Consume a bounded request body before closing the connection.

                This avoids Windows socket resets when a rejected request
                still has unread body bytes.
                """

                raw_length = self.headers.get("Content-Length")

                if raw_length is None:
                    return

                try:
                    length = int(raw_length)
                except (TypeError, ValueError):
                    self.close_connection = True
                    return

                if length < 0 or length > MAX_REQUEST_BYTES:
                    self.close_connection = True
                    return

                remaining = length

                try:
                    while remaining:
                        chunk = self.rfile.read(
                            min(remaining, 8192)
                        )

                        if not chunk:
                            self.close_connection = True
                            return

                        remaining -= len(chunk)

                except (OSError, TimeoutError):
                    self.close_connection = True

            def _read_json(self) -> dict:
                content_type = self.headers.get(
                    "Content-Type",
                    "",
                ).split(";", 1)[0].strip().lower()

                if content_type != "application/json":
                    raise ValueError(
                        "Content-Type must be application/json."
                    )

                raw_length = self.headers.get("Content-Length")

                if raw_length is None:
                    raise ValueError(
                        "Content-Length is required."
                    )

                try:
                    length = int(raw_length)
                except ValueError as exc:
                    raise ValueError(
                        "Invalid Content-Length."
                    ) from exc

                if length <= 0 or length > MAX_REQUEST_BYTES:
                    raise ValueError(
                        "Invalid request body size."
                    )

                raw_body = self.rfile.read(length)

                if len(raw_body) != length:
                    raise ValueError(
                        "Incomplete request body."
                    )

                try:
                    payload = json.loads(
                        raw_body.decode("utf-8")
                    )
                except (
                    UnicodeDecodeError,
                    json.JSONDecodeError,
                ) as exc:
                    raise ValueError(
                        "Invalid JSON body."
                    ) from exc

                if not isinstance(payload, dict):
                    raise ValueError(
                        "JSON body must be an object."
                    )

                return payload

            def _get_token(self) -> str:
                authorization = self.headers.get(
                    "Authorization",
                    "",
                ).strip()

                scheme, separator, token = authorization.partition(" ")

                if (
                    not separator
                    or scheme.lower() != "bearer"
                    or not token.strip()
                ):
                    raise PermissionError(
                        "Authentication required."
                    )

                return token.strip()

            def do_POST(self) -> None:
                path = urlsplit(self.path).path

                endpoints = {
                    "/preflight": bridge.preflight,
                    "/complete": bridge.complete,
                    "/release": bridge.release,
                }

                operation = endpoints.get(path)

                # Unknown endpoint
                if operation is None:
                    self._discard_request_body()
                    self._send_json(
                        404,
                        {"error": "Endpoint not found."},
                    )
                    return

                # Authentication
                try:
                    token = self._get_token()

                except PermissionError:
                    self._discard_request_body()
                    self._send_json(
                        401,
                        {"error": "Authentication required."},
                    )
                    return

                # Request body
                try:
                    payload = self._read_json()

                except ValueError as exc:
                    self._discard_request_body()
                    self._send_json(
                        400,
                        {"error": str(exc)},
                    )
                    return

                # Execute bridge operation
                try:
                    result = operation(payload, token)

                except BridgeError:
                    self._send_json(
                        403,
                        {"error": "P1 refused the operation."},
                    )
                    return

                except Exception:
                    self._send_json(
                        500,
                        {"error": "Internal P1 bridge error."},
                    )
                    return

                self._send_json(200, result)

            def _method_not_allowed(self) -> None:
                self._send_json(
                    405,
                    {"error": "Method not allowed."},
                )

            def do_GET(self) -> None:
                self._method_not_allowed()

            def do_PUT(self) -> None:
                self._method_not_allowed()

            def do_DELETE(self) -> None:
                self._method_not_allowed()

            def do_PATCH(self) -> None:
                self._method_not_allowed()

        return RequestHandler


def create_server(
    bridge: ArtexBridge,
    host: str = "127.0.0.1",
    port: int = 8765,
    allow_docker: bool = False,
) -> P1BridgeHTTPServer:
    """Create the local P1 bridge server."""

    if isinstance(port, bool) or not isinstance(port, int):
        raise ValueError("Port must be an integer.")

    if not 0 <= port <= 65535:
        raise ValueError(
            "Port must be between 0 and 65535."
        )

    return P1BridgeHTTPServer(
        (host, port),
        bridge,
        allow_docker=allow_docker,
    )


def serve(
    bridge: ArtexBridge,
    host: str = "127.0.0.1",
    port: int = 8765,
) -> None:
    """Run the local HTTP service until interrupted."""

    server = create_server(
        bridge,
        host,
        port,
    )

    try:
        print(
            f"P1 ARTEX bridge listening on "
            f"http://{server.server_address[0]}:{server.server_address[1]}"
        )

        server.serve_forever()

    except KeyboardInterrupt:
        pass

    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    raise SystemExit(
        "The bridge server must be started with a configured ArtexBridge "
        "instance. Use create_server() from the P1 application."
    )
