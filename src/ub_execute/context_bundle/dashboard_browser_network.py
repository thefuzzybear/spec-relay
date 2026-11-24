"""Fixture-only HTTP proxy for the isolated dashboard browser."""

from http import client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import socket
import threading
from urllib.parse import urlsplit

from .errors import ValidationError

_MAX_BODY = 1024 * 1024


class _IPv4Server(ThreadingHTTPServer):
    allow_reuse_address = False
    daemon_threads = True

    def server_bind(self):
        # macOS SDK: IP_BOUND_IF=25 and IPV6_BOUND_IF=125. The wildcard binds
        # reserve loopback aliases while the interface pin rejects other links.
        loopback = socket.if_nametoindex("lo0")
        level, option = ((socket.IPPROTO_IPV6, 125) if self.address_family == socket.AF_INET6
                         else (socket.IPPROTO_IP, 25))
        self.socket.setsockopt(level, option, loopback)
        super().server_bind()


class _IPv6Server(_IPv4Server):
    address_family = socket.AF_INET6

    def server_bind(self):
        self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        super().server_bind()


class FixtureOnlyProxy:
    """Reserve both wildcard address families and forward only one fixture."""

    def __init__(self, fixture_host, fixture_port):
        if fixture_host != "127.0.0.1" or type(fixture_port) is not int or not 1 <= fixture_port <= 65535:
            raise ValidationError("The browser proxy requires an exact IPv4 loopback fixture.")
        self.fixture_host, self.fixture_port = fixture_host, fixture_port
        self.servers, self.threads = [], []

    def start(self):
        proxy = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format, *args):
                pass

            def do_CONNECT(self):
                self.send_error(403)

            def do_GET(self): self._forward()
            def do_POST(self): self._forward()
            def do_PATCH(self): self._forward()

            def _forward(self):
                try:
                    peer = ipaddress.ip_address(self.client_address[0])
                    target = urlsplit(self.path)
                    length_header = self.headers.get("Content-Length", "0")
                    if (not peer.is_loopback or target.scheme != "http" or target.hostname != proxy.fixture_host
                            or target.port != proxy.fixture_port or target.username is not None or target.password is not None
                            or target.fragment or not length_header.isdecimal()
                            or int(length_header) > _MAX_BODY or self.headers.get("Transfer-Encoding") is not None):
                        self.send_error(403)
                        return
                    length = int(length_header)
                    body = self.rfile.read(length) if length else None
                    if body is not None and len(body) != length:
                        self.send_error(400)
                        return
                    path = target.path or "/"
                    if target.query:
                        path += "?" + target.query
                    headers = {key: value for key, value in self.headers.items()
                               if key.lower() not in {"host", "connection", "proxy-connection", "content-length"}}
                    connection = client.HTTPConnection(proxy.fixture_host, proxy.fixture_port, timeout=5)
                    try:
                        connection.request(self.command, path, body=body, headers=headers)
                        response = connection.getresponse()
                        payload = response.read(_MAX_BODY + 1)
                        if len(payload) > _MAX_BODY:
                            self.send_error(502)
                            return
                        self.send_response(response.status)
                        for key, value in response.getheaders():
                            if key.lower() not in {"connection", "transfer-encoding", "content-length", "server", "date"}:
                                self.send_header(key, value)
                        self.send_header("Content-Length", str(len(payload)))
                        self.send_header("Connection", "close")
                        self.end_headers()
                        self.wfile.write(payload)
                        self.close_connection = True
                    finally:
                        connection.close()
                except (OSError, ValueError, client.HTTPException):
                    self.close_connection = True

        try:
            ipv4 = _IPv4Server(("0.0.0.0", 0), Handler)
            self.servers.append(ipv4)
            self.port = ipv4.server_address[1]
            self.servers.append(_IPv6Server(("::", self.port), Handler))
            for server in self.servers:
                thread = threading.Thread(target=server.serve_forever, name="dashboard-fixture-proxy", daemon=True)
                thread.start()
                self.threads.append(thread)
        except BaseException:
            self.close()
            raise
        return self

    def close(self):
        for server in self.servers[:len(self.threads)]:
            server.shutdown()
        for server in self.servers:
            server.server_close()
        for thread in self.threads:
            thread.join(timeout=3)
        self.servers.clear()
        self.threads.clear()
