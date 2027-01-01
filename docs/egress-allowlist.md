# Egress allowlist (stage 2) — design and host wiring

Goal: the scan sandbox can reach only the contract's in-scope hosts and IP
ranges, enforced in code at the network layer, so a redirect, a DNS rebind, or
the agent simply choosing another host cannot leave scope. The agent's prompt is
never trusted for this.

## What is built and tested

`strix/interface/viewer/egress.py`:

- `host_allowed(host, domains, nets, resolve=...)` — the decision. An IP literal
  is allowed only if public and inside an allowed network; a name is allowed only
  if it matches an in-scope domain and every address it resolves to is public
  (so a rebind to an internal IP is refused). An empty allowlist refuses all.
- `ForcedProxy` (`make_proxy_handler` / `serve_proxy`) — a forward proxy that runs
  that decision on every HTTPS `CONNECT`, and on every HTTP request, refusing the
  rest with 403. A redirect is just the next request, so it is re-checked; nothing
  special is needed for redirects.

Unit tests (`tests/test_viewer_egress.py`) cover the decision, including the
DNS-rebind refusal and redirect-equivalence, with an injected resolver (no
network). The socket-serving path is integration-tested on the host, below.

## What is wired in the runner (opt-in, off by default)

`scan_runner.run_job` now starts a per-scan forced proxy and points the sandbox
at it — but only when `STRIX_EGRESS_PROXY` is set, and only for a web scan that
carries an in-scope allowlist (`_maybe_start_egress`). It is off by default
because, without the network isolation in step 3 below, a proxy that is
unreachable would break every scan and a sandbox with its own route out would
make the proxy pointless. Enable it on the host once the isolation is in place.

- `STRIX_EGRESS_PROXY` — set (to `1`) to turn the proxy on.
- `STRIX_EGRESS_PROXY_HOST` — the address the sandbox container reaches the host
  on (default `172.17.0.1`, the docker bridge gateway). The proxy binds
  `0.0.0.0`; the sandbox's `HTTP_PROXY`/`HTTPS_PROXY` are set to this host:port.

The proxy is stopped when the scan ends (a `finally` in `run_job`).

## What remains — on the Linux host (the Latitude), with Docker

1. **Reachable from the sandbox, nowhere else.** Confirm `STRIX_EGRESS_PROXY_HOST`
   is the gateway the sandbox network actually reaches; the proxy already binds
   `0.0.0.0` and is passed per scan.
2. **No other route out.** The sandbox must have no direct egress, so the proxy is
   its only path. Either:
   - an internal docker network plus the proxy as the one gateway with outbound
     access, or
   - a `DOCKER-USER` iptables rule that drops the sandbox's outbound traffic
     except to the proxy. (This replaces the public-internet firewall coding-env
     set up on `strix-web`.)
3. **Respect the existing split.** A code-only scan stays on the no-egress network
   (`NET_CODE`); only web scans get the proxy (the runner already skips non-web
   scans).
4. **Log blocked attempts** to the run's log, so an out-of-scope attempt is
   visible in the report and audit.

## Verify on the host

- A request to an in-scope host succeeds; to an off-list host gets 403 and is
  logged.
- A redirect (302) from an in-scope host to an off-list host is blocked at the
  redirect.
- A name that is in scope but resolves to a private IP is blocked (rebind).
- With the proxy stopped, the sandbox has no egress at all (proves the proxy is
  the only route, not a parallel one).
- A normal in-scope scan completes end to end with the proxy in place (no
  legitimate traffic wrongly blocked).
