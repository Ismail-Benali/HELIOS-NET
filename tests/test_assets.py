"""Tests for scope-bound asset discovery.

The rules pinned here are the ones that decide whether the loop is safe and
useful: a name never authorizes its resolved addresses, wildcards and malformed
CT entries are dropped, every request is budgeted, and a virtual host is only
claimed when its response actually differs from the address default.
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

import modules.registry as registry
from core.planner import PlanStep
from core.scope import ScopeEnforcer, ScopeError
from engine.dns_resolution import AAAAResult, AResult, DNSOutcome, DNSResolution
from modules.discovery.assets import (
    decode_certificate,
    discover_assets,
    probe_http,
)
from modules.discovery.ct import fetch_ct_names, parse_ct_payload


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def do_GET(self) -> None:  # noqa: N802 - stdlib handler name
        host = self.headers.get("Host", "")
        if getattr(self.server, "vhost_mode", False) and "vhost.test" in host:
            status = getattr(self.server, "vhost_status", 200)
            title = getattr(self.server, "vhost_title", "Vhost App")
            server = getattr(self.server, "vhost_server", "vhost-edge")
            powered = ""
        else:
            status = getattr(self.server, "default_status", 404)
            title = getattr(self.server, "default_title", "Default")
            server = getattr(self.server, "default_server", "default-edge")
            powered = getattr(self.server, "powered", "")
        body = (
            f"<html><head><title>{title}</title></head><body>ok</body></html>"
        ).encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html")
        self.send_header("Server", server)
        if getattr(self.server, "security_headers", False):
            self.send_header("Strict-Transport-Security", "max-age=31536000")
            self.send_header("Set-Cookie", "session=abc; HttpOnly")
        if powered:
            self.send_header("X-Powered-By", powered)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        return


@pytest.fixture()
def make_server():
    servers: list[ThreadingHTTPServer] = []

    def factory(**attributes: object) -> int:
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        for name, value in attributes.items():
            setattr(httpd, name, value)
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        servers.append(httpd)
        return int(httpd.server_address[1])

    yield factory
    for httpd in servers:
        httpd.shutdown()
        httpd.server_close()


# --------------------------------------------------------------------------- #
# Certificate Transparency
# --------------------------------------------------------------------------- #


def test_ct_payload_keeps_valid_names_and_drops_wildcards_and_junk():
    payload = json.dumps(
        [
            {"name_value": "*.Example.test\nwww.example.test"},
            {"name_value": "WWW.example.test."},
            {"name_value": "bad name\r\nHost: evil"},
            {"name_value": "a..example.test"},
            {"name_value": "api.example.test"},
        ]
    )

    names = parse_ct_payload(payload)

    assert names == ["api.example.test", "example.test", "www.example.test"]


def test_ct_payload_tolerates_a_malformed_or_html_response():
    assert parse_ct_payload("<html>rate limited</html>") == []
    assert parse_ct_payload(b"\xff\xfe") == []
    assert parse_ct_payload("{}") == []


def test_ct_fetch_uses_the_injected_fetcher_and_encodes_the_domain():
    seen: list[str] = []

    def fetcher(url: str) -> bytes:
        seen.append(url)
        return b'[{"name_value": "api.example.test"}]'

    names = fetch_ct_names("example.test", fetcher=fetcher)

    assert names == ["api.example.test"]
    assert seen and "example.test" in seen[0]


def test_ct_fetch_returns_empty_when_the_log_fails():
    def broken(url: str) -> bytes:
        raise OSError("network down")

    assert fetch_ct_names("example.test", fetcher=broken) == []


# --------------------------------------------------------------------------- #
# Scope gating before any socket
# --------------------------------------------------------------------------- #


def test_a_name_is_not_permission_to_reach_its_addresses():
    def exploding_probe(*args: object, **kwargs: object) -> dict:
        raise AssertionError("an out-of-scope address must never be probed")

    summary = discover_assets(
        ScopeEnforcer(allowed_cidrs=["127.0.0.1/32"], allowed_domains=["example.test"]),
        ["internal.example.test"],
        resolve=lambda name: ["8.8.8.8"],
        probe=exploding_probe,
    )

    assert summary["findings"] == []
    assert summary["blocked"] == [
        {
            "host": "internal.example.test",
            "reason": "resolved-outside-scope",
            "addresses": ["8.8.8.8"],
        }
    ]


def test_an_out_of_scope_name_is_never_resolved():
    resolved: list[str] = []

    def resolve(name: str) -> list[str]:
        resolved.append(name)
        return ["127.0.0.1"]

    summary = discover_assets(
        ScopeEnforcer(allowed_cidrs=["127.0.0.1/32"]),
        ["not-authorized.test"],
        resolve=resolve,
        probe=lambda *a, **k: {"open": False},
    )

    assert resolved == []
    assert summary["blocked"][0]["reason"] == "name-outside-scope"


# --------------------------------------------------------------------------- #
# HTTP metadata and virtual hosts
# --------------------------------------------------------------------------- #


def test_http_metadata_reports_status_title_server_and_technology(make_server):
    port = make_server(default_status=200, default_title="Admin", powered="PHP/8.2")

    meta = probe_http("app.test", "127.0.0.1", port, timeout=1.0)

    assert meta["open"] is True
    assert meta["status"] == 200
    assert meta["title"] == "Admin"
    assert "default-edge" in meta["server"]
    assert "php" in meta["technologies"]


def test_a_refused_port_is_reported_as_closed_not_raised():
    meta = probe_http("app.test", "127.0.0.1", 1, timeout=0.2)

    assert meta["open"] is False
    assert "error" in meta


def test_tls_metadata_is_absent_for_plain_http(make_server):
    port = make_server(default_status=200)

    meta = probe_http("app.test", "127.0.0.1", port, timeout=1.0)

    assert "tls" not in meta


def test_certificate_decoding_degrades_to_empty_on_garbage():
    assert decode_certificate(b"not a certificate") == {}


def test_a_host_specific_response_is_recorded_as_a_vhost(make_server):
    port = make_server(
        vhost_mode=True,
        default_status=404,
        default_title="Default",
        default_server="default-edge",
    )

    summary = discover_assets(
        ScopeEnforcer(
            allowed_cidrs=["127.0.0.1/32"],
            allowed_domains=["vhost.test"],
            ports=[port],
        ),
        ["vhost.test"],
        resolve=lambda name: ["127.0.0.1"],
        web_ports=[port],
        max_requests=10,
        timeout=1.0,
    )

    assert summary["assets"] == 1
    finding = summary["findings"][0]
    assert finding["vhost"] is True
    assert finding["status"] == 200
    assert finding["title"] == "Vhost App"
    assert finding["service"] == "http"
    assert summary["graph_skipped"] == 0
    assert summary["graph"]["schema_version"] == "1.0"
    asset_types = {asset["type"] for asset in summary["graph"]["assets"]}
    assert {"host", "ip", "service", "url"} <= asset_types
    relation_types = {edge["type"] for edge in summary["graph"]["relationships"]}
    assert {"resolves_to", "hosts_service", "hosted_on"} <= relation_types


def test_an_identical_response_is_not_labelled_a_vhost(make_server):
    port = make_server(
        vhost_mode=True,
        default_status=200,
        default_title="Same",
        default_server="default-edge",
        vhost_title="Same",
        vhost_server="default-edge",
    )

    summary = discover_assets(
        ScopeEnforcer(
            allowed_cidrs=["127.0.0.1/32"],
            allowed_domains=["vhost.test"],
            ports=[port],
        ),
        ["vhost.test"],
        resolve=lambda name: ["127.0.0.1"],
        web_ports=[port],
        max_requests=10,
        timeout=1.0,
    )

    assert summary["findings"][0].get("vhost") is not True


def test_security_headers_and_cookies_are_reported(make_server):
    port = make_server(default_status=200, security_headers=True)

    meta = probe_http("app.test", "127.0.0.1", port, timeout=1.0)

    assert meta["security_headers_count"] >= 1
    assert "strict-transport-security" in {
        name.lower() for name in meta["security_headers"]
    }
    assert meta["cookies"] == ["session"]


def test_an_in_scope_redirect_is_followed_and_recorded():
    seen: list[tuple[str, str]] = []

    def probe(host: str, ip: str, port: int, **kwargs: object) -> dict:
        path = str(kwargs.get("path", "/"))
        host_header = str(kwargs.get("host_header", ""))
        seen.append((host, path))
        if host_header:
            return {"open": True, "scheme": "http", "status": 200, "title": "same"}
        if path == "/":
            return {
                "open": True,
                "scheme": "http",
                "status": 302,
                "title": "moved",
                "location": "https://app.lab.test/login",
            }
        return {"open": True, "scheme": "https", "status": 200, "title": "login"}

    summary = discover_assets(
        ScopeEnforcer(allowed_domains=["lab.test"], allowed_cidrs=["127.0.0.1/32"]),
        ["app.lab.test"],
        resolve=lambda name: ["127.0.0.1"],
        probe=probe,
        web_ports=[80],
        max_requests=10,
    )

    finding = summary["findings"][0]
    assert finding["redirects"] == [
        {
            "from": "http://app.lab.test:80",
            "to": "https://app.lab.test:443/login",
            "status": 200,
        }
    ]
    assert ("app.lab.test", "/login") in seen


@pytest.mark.parametrize(
    "location",
    [
        "http://app.lab.test:not-a-port/admin",
        "http://app.lab.test:0/admin",
        "ftp://app.lab.test/admin",
    ],
)
def test_malformed_or_unsupported_redirect_is_blocked_without_crashing(location):
    probed: list[tuple[str, int]] = []

    def probe(host: str, ip: str, port: int, **kwargs: object) -> dict:
        probed.append((host, port))
        return {
            "open": True,
            "scheme": "http",
            "status": 302,
            "location": location,
        }

    summary = discover_assets(
        ScopeEnforcer(
            allowed_domains=["lab.test"],
            allowed_cidrs=["127.0.0.1/32"],
            ports=[80],
        ),
        ["app.lab.test"],
        resolve=lambda name: ["127.0.0.1"],
        probe=probe,
        web_ports=[80],
        max_requests=10,
    )

    assert probed == [("app.lab.test", 80), ("app.lab.test", 80)]
    assert any(
        entry["reason"] == "redirect-unparseable" for entry in summary["blocked"]
    )


def test_a_redirect_outside_the_scope_is_blocked_and_not_followed():
    probed: list[str] = []

    def probe(host: str, ip: str, port: int, **kwargs: object) -> dict:
        probed.append(host)
        path = str(kwargs.get("path", "/"))
        if path == "/":
            return {
                "open": True,
                "scheme": "http",
                "status": 301,
                "location": "https://outside.test/",
            }
        return {"open": True, "scheme": "https", "status": 200}

    summary = discover_assets(
        ScopeEnforcer(allowed_domains=["lab.test"], allowed_cidrs=["127.0.0.1/32"]),
        ["app.lab.test"],
        resolve=lambda name: ["127.0.0.1"],
        probe=probe,
        web_ports=[80],
        max_requests=10,
    )

    assert "outside.test" not in probed
    assert any(
        entry["reason"] == "redirect-outside-scope" for entry in summary["blocked"]
    )


def test_discovery_rejects_requested_web_ports_outside_scope():
    resolved: list[str] = []

    with pytest.raises(ScopeError, match="outside the authorized scope"):
        discover_assets(
            ScopeEnforcer(
                allowed_domains=["lab.test"],
                allowed_cidrs=["127.0.0.1/32"],
                ports=[80],
            ),
            ["app.lab.test"],
            resolve=lambda name: resolved.append(name) or ["127.0.0.1"],
            probe=lambda *args, **kwargs: {"open": True},
            web_ports=[8080],
        )

    assert resolved == []


def test_redirect_to_disallowed_port_is_blocked_before_probe():
    probed: list[tuple[str, int]] = []

    def probe(host: str, ip: str, port: int, **kwargs: object) -> dict:
        probed.append((host, port))
        if str(kwargs.get("path", "/")) == "/":
            return {
                "open": True,
                "scheme": "http",
                "status": 302,
                "location": "http://app.lab.test:8080/admin",
            }
        return {"open": True, "scheme": "http", "status": 200}

    summary = discover_assets(
        ScopeEnforcer(
            allowed_domains=["lab.test"],
            allowed_cidrs=["127.0.0.1/32"],
            ports=[80],
        ),
        ["app.lab.test"],
        resolve=lambda name: ["127.0.0.1"],
        probe=probe,
        web_ports=[80],
        max_requests=10,
    )

    assert probed == [("app.lab.test", 80), ("app.lab.test", 80)]
    assert any(
        entry["reason"] == "redirect-port-outside-scope"
        and entry["target_port"] == 8080
        for entry in summary["blocked"]
    )


def test_deep_mode_collects_well_known_documents():
    def probe(host: str, ip: str, port: int, **kwargs: object) -> dict:
        path = str(kwargs.get("path", "/"))
        if path == "/.well-known/security.txt":
            return {
                "open": True,
                "status": 200,
                "content_type": "text/plain",
                "body_excerpt": "Contact: mailto:security@lab.test",
            }
        if path == "/robots.txt":
            return {"open": True, "status": 200, "content_type": "text/plain"}
        return {"open": True, "scheme": "http", "status": 200, "title": "root"}

    summary = discover_assets(
        ScopeEnforcer(allowed_domains=["lab.test"], allowed_cidrs=["127.0.0.1/32"]),
        ["app.lab.test"],
        resolve=lambda name: ["127.0.0.1"],
        probe=probe,
        web_ports=[80],
        max_requests=10,
        deep=True,
    )

    documents = summary["findings"][0]["documents"]
    assert documents["/.well-known/security.txt"]["contacts"] == [
        "mailto:security@lab.test"
    ]
    assert documents["/robots.txt"]["status"] == 200


# --------------------------------------------------------------------------- #
# Bounded expansion
# --------------------------------------------------------------------------- #


def test_expansion_honours_the_host_and_request_budgets():
    many = json.dumps([{"name_value": f"h{i}.example.test"} for i in range(20)])

    calls: list[tuple[str, str, int]] = []

    def probe(host: str, ip: str, port: int, **kwargs: object) -> dict:
        calls.append((host, ip, port))
        return {
            "open": True,
            "scheme": "http",
            "status": 200,
            "server": "s",
            "title": "t",
        }

    summary = discover_assets(
        ScopeEnforcer(allowed_domains=["example.test"]),
        ["seed.example.test"],
        ct=True,
        fetcher=lambda url: many.encode(),
        depth=3,
        max_hosts=3,
        max_requests=5,
        web_ports=[80],
        resolve=lambda name: ["127.0.0.1"],
        probe=probe,
    )

    assert len(summary["hosts"]) <= 3
    assert summary["requests"] <= 5
    assert len(calls) <= 5


def test_exhausted_work_queue_is_reported_complete():
    summary = discover_assets(
        ScopeEnforcer(
            allowed_domains=["example.test"],
            allowed_cidrs=["127.0.0.1/32"],
        ),
        ["app.example.test"],
        resolve=lambda name: ["127.0.0.1"],
        probe=lambda *args, **kwargs: {"open": False},
        web_ports=[80],
        max_requests=4,
    )

    assert summary["requests"] == 1
    assert summary["completeness"] == "complete"
    assert summary["complete"] is True
    assert summary["termination_reasons"] == []


def test_request_budget_exhaustion_is_explicitly_partial():
    summary = discover_assets(
        ScopeEnforcer(
            allowed_domains=["example.test"],
            allowed_cidrs=["127.0.0.1/32"],
        ),
        ["app.example.test"],
        resolve=lambda name: ["127.0.0.1"],
        probe=lambda *args, **kwargs: {
            "open": True,
            "scheme": "http",
            "status": 200,
        },
        web_ports=[80],
        max_requests=1,
    )

    assert summary["requests"] == 1
    assert summary["completeness"] == "partial"
    assert summary["complete"] is False
    assert "http_request_budget_exhausted" in summary["termination_reasons"]


def test_host_budget_exhaustion_is_explicitly_partial():
    summary = discover_assets(
        ScopeEnforcer(
            allowed_domains=["example.test"],
            allowed_cidrs=["127.0.0.1/32"],
        ),
        ["seed.example.test"],
        ct=True,
        fetcher=lambda url: b"[]",
        depth=1,
        max_hosts=1,
        max_requests=10,
        web_ports=[80],
        resolve=lambda name: ["127.0.0.1"],
        probe=lambda *args, **kwargs: {"open": False},
    )

    assert summary["completeness"] == "partial"
    assert "host_budget_exhausted" in summary["termination_reasons"]


def test_unresolved_targets_are_explicitly_partial():
    summary = discover_assets(
        ScopeEnforcer(allowed_domains=["example.test"]),
        ["missing.example.test"],
        resolve=lambda name: [],
        probe=lambda *args, **kwargs: {"open": False},
        web_ports=[80],
        max_requests=10,
    )

    assert summary["completeness"] == "partial"
    assert "unresolved_seed_or_child" in summary["termination_reasons"]


def test_depth_zero_disables_ct_expansion():
    fetched: list[str] = []

    def fetcher(url: str) -> bytes:
        fetched.append(url)
        return b'[{"name_value": "child.example.test"}]'

    summary = discover_assets(
        ScopeEnforcer(allowed_domains=["example.test"]),
        ["seed.example.test"],
        ct=True,
        fetcher=fetcher,
        depth=0,
        max_requests=5,
        web_ports=[80],
        resolve=lambda name: [],
        probe=lambda *a, **k: {"open": False},
    )

    assert fetched == []
    assert summary["hosts"] == []
    assert summary["blocked"][0]["reason"] == "unresolved"


def test_ct_children_outside_the_scope_are_blocked_not_queued():
    payload = b'[{"name_value": "ok.example.test"}, {"name_value": "other.test"}]'

    summary = discover_assets(
        ScopeEnforcer(allowed_domains=["example.test"]),
        ["seed.example.test"],
        ct=True,
        fetcher=lambda url: payload,
        depth=1,
        max_requests=5,
        web_ports=[80],
        resolve=lambda name: [],
        probe=lambda *a, **k: {"open": False},
    )

    blocked = {entry["host"]: entry["reason"] for entry in summary["blocked"]}
    assert blocked["other.test"] == "name-outside-scope"
    assert blocked["ok.example.test"] == "unresolved"


# --------------------------------------------------------------------------- #
# Registry wiring
# --------------------------------------------------------------------------- #


def test_asset_runner_refuses_to_run_without_a_scope():
    result = registry.asset_runner(
        PlanStep(step_id=1, module="asset", action="discover", target="app.test"), {}
    )

    assert result["assets"] == 0
    assert "scope unavailable" in result["error"]


def test_asset_runner_merges_findings_into_the_context(make_server):
    port = make_server(default_status=200, default_title="Service")

    ctx = {
        "scope": ScopeEnforcer(allowed_cidrs=["127.0.0.1/32"], ports=[port]),
        "scope_ports": [port],
    }
    step = PlanStep(
        step_id=1,
        module="asset",
        action="discover",
        target="127.0.0.1",
        params={"web_ports": [port], "max_requests": 4},
    )

    result = registry.asset_runner(step, ctx)

    assert result["module"] == "asset"
    assert result["assets"] >= 1
    assert ctx["discovered_hosts"] == ["127.0.0.1"]
    assert any(f.get("title") == "Service" for f in ctx["findings"])


def test_asset_runner_uses_typed_dual_stack_dns(make_server, monkeypatch):
    port = make_server(default_status=200, default_title="Typed DNS")
    calls: list[str] = []

    class FakeResolver:
        async def resolve_typed(self, name, *, deadline, clock):
            calls.append(name)
            assert deadline > clock()
            return DNSResolution(
                hostname=name,
                observed_at="2026-12-16T12:00:00Z",
                resolver_id="test-elite-dns",
                a=AResult(DNSOutcome.RESOLVED, ("127.0.0.1",), ttl_seconds=60),
                aaaa=AAAAResult(DNSOutcome.NODATA),
            )

    monkeypatch.setattr(registry, "_ASSET_DNS_RESOLVER", FakeResolver())
    ctx = {
        "scope": ScopeEnforcer(
            allowed_domains=["app.example.test"],
            allowed_cidrs=["127.0.0.1/32"],
            ports=[port],
        ),
        "scope_ports": [port],
    }
    step = PlanStep(
        step_id=1,
        module="asset",
        action="discover",
        target="app.example.test",
        params={"web_ports": [port], "max_requests": 4},
    )

    result = registry.asset_runner(step, ctx)

    assert calls == ["app.example.test"]
    assert (
        result["dns_observations"]["app.example.test"]["resolver_id"]
        == "test-elite-dns"
    )
    assert result["dns_observations"]["app.example.test"]["a"]["addresses"] == [
        "127.0.0.1"
    ]
    assert result["complete"] is True
    assert any(f.get("title") == "Typed DNS" for f in ctx["findings"])


def test_asset_runner_marks_partial_family_failure_incomplete(make_server, monkeypatch):
    port = make_server(default_status=200, default_title="IPv4 only")

    class FakeResolver:
        async def resolve_typed(self, name, *, deadline, clock):
            return DNSResolution(
                hostname=name,
                observed_at="2026-12-16T12:00:00Z",
                resolver_id="test-elite-dns",
                a=AResult(DNSOutcome.RESOLVED, ("127.0.0.1",), ttl_seconds=60),
                aaaa=AAAAResult(
                    DNSOutcome.TIMEOUT,
                    error_code="timeout",
                    stale_addresses=("2001:db8::5",),
                    stale_observed_at="2026-12-16T11:59:00Z",
                    stale_ttl_seconds=60,
                ),
            )

    monkeypatch.setattr(registry, "_ASSET_DNS_RESOLVER", FakeResolver())
    ctx = {
        "scope": ScopeEnforcer(
            allowed_domains=["app.example.test"],
            allowed_cidrs=["127.0.0.1/32", "2001:db8::/32"],
            ports=[port],
        ),
        "scope_ports": [port],
    }
    step = PlanStep(
        step_id=1,
        module="asset",
        action="discover",
        target="app.example.test",
        params={"web_ports": [port], "max_requests": 4},
    )

    result = registry.asset_runner(step, ctx)

    observation = result["dns_observations"]["app.example.test"]
    assert observation["aaaa"]["outcome"] == "timeout"
    assert observation["aaaa"]["stale_addresses"] == ["2001:db8::5"]
    assert result["complete"] is False
    assert result["completeness"] == "partial"
    assert "dns_resolution_incomplete" in result["termination_reasons"]
    assert result["resolved_hosts"][0]["addresses"] == ["127.0.0.1"]


def test_asset_runner_treats_terminal_nxdomain_as_complete_absence(monkeypatch):
    class FakeResolver:
        async def resolve_typed(self, name, *, deadline, clock):
            return DNSResolution(
                hostname=name,
                observed_at="2026-12-16T12:00:00Z",
                resolver_id="test-elite-dns",
                a=AResult(DNSOutcome.NXDOMAIN),
                aaaa=AAAAResult(DNSOutcome.NXDOMAIN),
            )

    monkeypatch.setattr(registry, "_ASSET_DNS_RESOLVER", FakeResolver())
    ctx = {
        "scope": ScopeEnforcer(allowed_domains=["missing.example.test"]),
        "scope_ports": [],
    }
    step = PlanStep(
        step_id=1,
        module="asset",
        action="discover",
        target="missing.example.test",
        params={"web_ports": [80], "max_requests": 4},
    )

    result = registry.asset_runner(step, ctx)

    assert result["complete"] is True
    assert result["termination_reasons"] == []
    assert result["blocked"] == [
        {
            "host": "missing.example.test",
            "reason": "dns-no-address",
            "outcome": "nxdomain",
        }
    ]


def test_tls_info_records_sha256_of_presented_certificate():
    import hashlib

    from modules.discovery.assets import _tls_info

    class FakeSocket:
        def cipher(self):
            return ("TLS_AES_128_GCM_SHA256", "TLSv1.3", 128)

        def version(self):
            return "TLSv1.3"

        def getpeercert(self, *, binary_form=False):
            assert binary_form is True
            return b"test-certificate-der"

    class FakeConnection:
        sock = FakeSocket()

    info = _tls_info(FakeConnection())

    assert (
        info["sha256_fingerprint"]
        == hashlib.sha256(b"test-certificate-der").hexdigest()
    )
    assert info["verified"] is False


def test_collection_deadline_stops_before_next_probe():
    clock_state = {"value": 0.0}
    probe_calls: list[str] = []

    def clock():
        return clock_state["value"]

    def resolve(name: str) -> list[str]:
        return ["10.0.0.5"]

    def pace() -> None:
        clock_state["value"] += 2.0

    def probe(*args, **kwargs):
        probe_calls.append("probe")
        return {"open": False}

    summary = discover_assets(
        ScopeEnforcer(
            allowed_domains=["example.test"],
            allowed_cidrs=["10.0.0.0/8"],
            ports=[80],
        ),
        ["app.example.test"],
        resolve=resolve,
        probe=probe,
        pace=pace,
        web_ports=[80],
        deadline=1.0,
        clock=clock,
    )

    assert probe_calls == []
    assert summary["requests"] == 0
    assert summary["complete"] is False
    assert "collection_deadline_exceeded" in summary["termination_reasons"]


def test_collection_deadline_caps_each_probe_timeout():
    clock_state = {"value": 0.0}
    timeouts: list[float] = []

    def clock():
        return clock_state["value"]

    def probe(*args, timeout, **kwargs):
        timeouts.append(timeout)
        clock_state["value"] += timeout
        return {"open": False}

    summary = discover_assets(
        ScopeEnforcer(
            allowed_domains=["example.test"],
            allowed_cidrs=["10.0.0.0/8"],
            ports=[80],
        ),
        ["app.example.test"],
        resolve=lambda name: ["10.0.0.6"],
        probe=probe,
        pace=lambda: None,
        web_ports=[80],
        timeout=3.0,
        deadline=0.5,
        clock=clock,
    )

    assert timeouts == [0.5]
    assert summary["requests"] == 1
    assert summary["complete"] is False
    assert "collection_deadline_exceeded" in summary["termination_reasons"]
