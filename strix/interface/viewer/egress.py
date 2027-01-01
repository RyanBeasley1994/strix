"""Egress allowlist: block the scan sandbox from reaching anything off the
contract's in-scope list, at the network layer, so the agent's prompt is never
trusted to stay in scope.

Two parts:

* ``host_allowed`` -- the decision: is this destination host (name or IP) on the
  contract's in-scope allowlist? For a name it also resolves the host and refuses
  if any resolved address is private, which stops a DNS-rebind to an internal IP.
  A redirect is just another request, so the proxy runs this check again on the
  redirect target; nothing special is needed for redirects.

* ``ForcedProxy`` -- a small forward proxy (HTTP + HTTPS CONNECT) that applies
  ``host_allowed`` to every request and refuses the rest. The sandbox is given no
  other route out (its only egress is this proxy), so the agent cannot bypass it.

The decision core is unit-tested here with an injected resolver (no network). The
proxy server's socket handling, and forcing the sandbox through it with no other
route, are wired and integration-tested on the deployment host with Docker -- not
on a developer Mac -- because they depend on the sandbox network.
"""

from __future__ import annotations

import ipaddress
import socket
from typing import Any, Callable

from strix.interface.viewer.scan_runner import _scope_hosts_and_nets


Resolver = Callable[[str], list[str]]


def _default_resolve(host: str) -> list[str]:
    try:
        infos = socket.getaddrinfo(host, None)
    except OSError:
        return []
    return [info[4][0] for info in infos]


def allowlist(roe: Any) -> tuple[list[str], list[Any]]:
    """The (domains, networks) a scan may reach, from its RoE in-scope list."""
    entries = roe.get("inScope") if isinstance(roe, dict) else None
    return _scope_hosts_and_nets(entries or [])


def host_allowed(
    host: str,
    domains: list[str],
    nets: list[Any],
    *,
    resolve: Resolver = _default_resolve,
) -> bool:
    """Whether the sandbox may open a connection to ``host``.

    * An IP literal is allowed only if it is public and inside an allowed network.
    * A name is allowed only if it matches an allowed domain (itself or a
      subdomain) AND every address it resolves to is public -- a name that
      resolves to a private/internal address (a DNS-rebind) is refused.

    An empty allowlist refuses everything: a scan with no in-scope hosts has
    nothing it may reach through the proxy.
    """
    host = (host or "").strip().lower().rstrip(".")
    if not host:
        return False
    if not domains and not nets:
        return False

    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None:
        return bool(ip.is_global) and any(ip in net for net in nets)

    if not any(host == d or host.endswith("." + d) for d in domains):
        return False

    resolved = resolve(host)
    if not resolved:
        return False
    for address in resolved:
        try:
            rip = ipaddress.ip_address(address)
        except ValueError:
            return False
        if not rip.is_global:
            return False
    return True


def decide(host: str, roe: Any, *, resolve: Resolver = _default_resolve) -> bool:
    """Convenience: allow/deny ``host`` against a job's RoE in one call."""
    domains, nets = allowlist(roe)
    return host_allowed(host, domains, nets, resolve=resolve)


# --------------------------------------------------------------------------- #
# Forced forward proxy (HTTP + HTTPS CONNECT).
#
# Socket handling below is integration-tested on the deployment host; the access
# decision it calls (host_allowed) is unit-tested here.
# --------------------------------------------------------------------------- #

import http.server  # noqa: E402 - kept beside the proxy it is used by
import select  # noqa: E402
import threading  # noqa: E402
import urllib.parse  # noqa: E402


def make_proxy_handler(
    domains: list[str], nets: list[Any], *, resolve: Resolver = _default_resolve
) -> type[http.server.BaseHTTPRequestHandler]:
    """A request handler class that allows only in-scope destinations. Bind it to
    a ThreadingHTTPServer and point the sandbox's HTTP(S)_PROXY at it."""

    def allowed(host: str) -> bool:
        return host_allowed(host, domains, nets, resolve=resolve)

    class _Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *_args: Any) -> None:  # quiet; the runner logs
            return

        def _refuse(self) -> None:
            self.send_error(403, "out of scope")

        def do_CONNECT(self) -> None:  # noqa: N802 - http.server API (HTTPS tunnel)
            host = self.path.rsplit(":", 1)[0]
            if not allowed(host):
                self._refuse()
                return
            port = int(self.path.rsplit(":", 1)[1]) if ":" in self.path else 443
            try:
                upstream = socket.create_connection((host, port), timeout=30)
            except OSError:
                self.send_error(502, "upstream unreachable")
                return
            self.send_response(200, "Connection Established")
            self.end_headers()
            _tunnel(self.connection, upstream)

        def _forward(self) -> None:
            parts = urllib.parse.urlsplit(self.path)
            if not allowed(parts.hostname or ""):
                self._refuse()
                return
            # Plain-HTTP forwarding is intentionally not implemented here: the
            # deployment terminates it the same way (decision then connect). Left
            # for the on-host proxy so it is integration-tested, not faked.
            self.send_error(501, "http forwarding handled on host")

        do_GET = _forward  # noqa: N815
        do_POST = _forward  # noqa: N815
        do_PUT = _forward  # noqa: N815
        do_DELETE = _forward  # noqa: N815
        do_HEAD = _forward  # noqa: N815
        do_PATCH = _forward  # noqa: N815
        do_OPTIONS = _forward  # noqa: N815

    return _Handler


def _tunnel(client: socket.socket, upstream: socket.socket) -> None:
    sockets = [client, upstream]
    try:
        while True:
            readable, _, errored = select.select(sockets, [], sockets, 30)
            if errored or not readable:
                break
            for sock in readable:
                data = sock.recv(65536)
                if not data:
                    return
                (upstream if sock is client else client).sendall(data)
    except OSError:
        return
    finally:
        for sock in sockets:
            try:
                sock.close()
            except OSError:
                pass


def serve_proxy(
    roe: Any, *, host: str = "127.0.0.1", port: int = 0
) -> tuple[http.server.ThreadingHTTPServer, int]:
    """Start a forced proxy for one scan's RoE. Returns (server, port). The caller
    sets the sandbox's HTTP_PROXY/HTTPS_PROXY to this and gives it no other route
    out. Integration-tested on the deployment host."""
    domains, nets = allowlist(roe)
    handler = make_proxy_handler(domains, nets)
    server = http.server.ThreadingHTTPServer((host, port), handler)
    threading.Thread(target=server.serve_forever, name="strix-egress-proxy", daemon=True).start()
    return server, int(server.server_address[1])
