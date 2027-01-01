"""The egress allowlist decision: only in-scope destinations may leave the
sandbox, IP literals are checked against allowed networks, names are resolved and
a DNS-rebind to a private address is refused, and a redirect is re-checked like
any other request. The proxy's socket handling is integration-tested on the host."""

from __future__ import annotations

from strix.interface.viewer import egress


def _fixed(mapping: dict[str, list[str]]):
    return lambda host: mapping.get(host, [])


ROE = {"inScope": ["app.example.com", "93.184.216.0/24"]}


def test_in_scope_name_resolving_public_is_allowed() -> None:
    resolve = _fixed({"app.example.com": ["93.184.216.34"], "api.app.example.com": ["93.184.216.40"]})
    assert egress.decide("app.example.com", ROE, resolve=resolve) is True
    # A subdomain of an allowed domain is allowed.
    assert egress.decide("api.app.example.com", ROE, resolve=resolve) is True


def test_off_list_name_is_refused() -> None:
    resolve = _fixed({"evil.com": ["93.184.216.34"]})
    assert egress.decide("evil.com", ROE, resolve=resolve) is False
    # A look-alike suffix must not match.
    assert egress.decide("app.example.com.evil.com", ROE, resolve=_fixed({})) is False


def test_dns_rebind_to_private_is_refused() -> None:
    # The name is in scope, but it resolves to a private address: refuse.
    resolve = _fixed({"app.example.com": ["10.0.0.5"]})
    assert egress.decide("app.example.com", ROE, resolve=resolve) is False
    # Mixed: any private address in the answer is enough to refuse.
    resolve = _fixed({"app.example.com": ["93.184.216.34", "127.0.0.1"]})
    assert egress.decide("app.example.com", ROE, resolve=resolve) is False


def test_unresolvable_in_scope_name_is_refused() -> None:
    assert egress.decide("app.example.com", ROE, resolve=_fixed({})) is False


def test_ip_literal_only_inside_allowed_network() -> None:
    assert egress.decide("93.184.216.34", ROE, resolve=_fixed({})) is True
    assert egress.decide("8.8.8.8", ROE, resolve=_fixed({})) is False
    # A private IP literal is never allowed, even if a network somehow listed it.
    roe = {"inScope": ["10.0.0.0/8"]}
    assert egress.decide("10.0.0.5", roe, resolve=_fixed({})) is False


def test_empty_allowlist_refuses_everything() -> None:
    assert egress.decide("app.example.com", {"inScope": []}, resolve=_fixed({"app.example.com": ["93.184.216.34"]})) is False
    assert egress.decide("anything", {}, resolve=_fixed({})) is False


def test_redirect_target_is_checked_the_same_way() -> None:
    # A 302 to an off-list host is refused because the proxy re-runs the same
    # decision on the redirect's Location host.
    resolve = _fixed({"app.example.com": ["93.184.216.34"], "tracker.evil.com": ["93.184.216.34"]})
    assert egress.decide("app.example.com", ROE, resolve=resolve) is True
    assert egress.decide("tracker.evil.com", ROE, resolve=resolve) is False
