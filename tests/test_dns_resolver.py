"""Tests for the DNS wire-format code and the resolver's failover and cache.

The query builder and the response parser are pure byte manipulation, so they
are verified against packets constructed independently here rather than against
a live nameserver. Responses in this file are assembled by hand from the DNS
layout, which means a shared misreading of that layout would have to be
reproduced in two places to hide a bug.

The resolver's network path is exercised by replacing the thread offload, so
failover order and cache behaviour are checked without touching the network.
"""

from __future__ import annotations

import asyncio
import struct

import pytest

from modules.discovery.dns_resolver import EliteDNSResolver

# --------------------------------------------------------------------------- #
# helpers that build DNS packets the long way round
# --------------------------------------------------------------------------- #


def encode_name(domain: str) -> bytes:
    out = bytearray()
    for label in domain.split("."):
        if label:
            out.append(len(label))
            out += label.encode("ascii")
    out.append(0)
    return bytes(out)


def build_response(
    domain: str,
    addresses: list[str],
    rcode: int = 0,
    ancount: int | None = None,
    qdcount: int = 1,
    truncation: bytes = b"",
    *,
    tx_id: int = 0x1234,
    question_name: str | None = None,
    qtype: int = 1,
    qclass: int = 1,
    flags: int | None = None,
) -> bytes:
    """A minimal DNS response with configurable identity fields."""
    response_flags = 0x8180 | (rcode & 0x000F) if flags is None else flags
    count = len(addresses) if ancount is None else ancount
    header = struct.pack("!HHHHHH", tx_id, response_flags, qdcount, count, 0, 0)
    body = (
        encode_name(question_name or domain) + struct.pack("!HH", qtype, qclass)
        if qdcount
        else b""
    )

    for address in addresses:
        body += b"\xc0\x0c"  # pointer to the question name
        body += struct.pack("!HHIH", 1, 1, 300, 4)  # A, IN, TTL 300, rdlength 4
        body += bytes(int(octet) for octet in address.split("."))
    return header + body + truncation


# --------------------------------------------------------------------------- #
# query construction
# --------------------------------------------------------------------------- #


def test_query_header_declares_one_question_and_one_additional():
    resolver = EliteDNSResolver()
    packet = resolver._build_edns_query("example.test")

    tx_id, flags, qdcount, ancount, nscount, arcount = struct.unpack(
        "!HHHHHH", packet[:12]
    )
    assert 0 <= tx_id <= 0xFFFF
    assert flags & 0x0100, "the recursion-desired bit must be set"
    assert qdcount == 1
    assert arcount == 1, "one additional record: the EDNS0 OPT pseudo-record"
    assert nscount == 0 and ancount == 0


def test_query_name_is_length_prefixed_and_terminated():
    packet = EliteDNSResolver()._build_edns_query("www.example.test")

    assert packet[12] == 3, "first label length"
    assert packet[13:16] == b"www"
    assert packet[16] == 7, "second label length"
    assert packet[17:24] == b"example"
    assert packet[24] == 4
    assert packet[25:29] == b"test"
    assert packet[29] == 0, "the name must be zero terminated"

    offset = 12 + len(encode_name("www.example.test"))
    qtype, qclass = struct.unpack("!HH", packet[offset : offset + 4])
    assert qtype == 1 and qclass == 1, "default is an A query in the IN class"


def test_query_type_is_configurable():
    resolver = EliteDNSResolver()
    packet = resolver._build_edns_query("example.test", qtype=28)
    offset = 12 + len(encode_name("example.test"))
    qtype, qclass = struct.unpack("!HH", packet[offset : offset + 4])
    assert qtype == 28, "AAAA is type 28"
    assert qclass == 1


def test_edns_opt_record_advertises_a_4096_byte_buffer():
    packet = EliteDNSResolver()._build_edns_query("example.test")
    opt = packet[-(1 + 10) :]

    assert opt[0] == 0, "the OPT owner name is the root"
    # OPT is NAME(1) TYPE(2) CLASS(2) TTL(4) RDLENGTH(2) = 11 bytes. The TTL
    # field carries extended-rcode, version and flags, so it is read as one
    # 32-bit value rather than three separate ones.
    opt_type, udp_size, ttl, rdlength = struct.unpack("!HHIH", opt[1:11])
    assert opt_type == 41, "OPT pseudo-record type"
    assert udp_size == 4096, "the class field carries the advertised UDP payload size"
    assert rdlength == 0, "no EDNS0 options are attached"
    assert ttl == 0, "extended rcode, version and flags are all zero"


def test_empty_dns_labels_are_rejected():
    """Doubled dots are invalid DNS labels and must not be silently collapsed."""
    with pytest.raises(ValueError, match="DNS name must be valid IDNA|invalid label"):
        EliteDNSResolver()._build_edns_query("a..b")


# --------------------------------------------------------------------------- #
# response parsing
# --------------------------------------------------------------------------- #


def test_a_valid_a_response_yields_its_addresses():
    resolver = EliteDNSResolver()
    packet = build_response("example.test", ["93.184.216.34", "93.184.216.35"])
    assert resolver._parse_response(packet) == ["93.184.216.34", "93.184.216.35"]


def test_response_identity_requires_the_query_transaction_and_question():
    resolver = EliteDNSResolver()
    expected = {
        "expected_id": 0x1234,
        "expected_name": "example.test",
        "expected_qtype": 1,
        "expected_qclass": 1,
    }
    valid = build_response("example.test", ["10.0.0.7"])
    assert resolver.parse_records(valid, **expected)

    wrong_id = build_response("example.test", ["10.0.0.7"], tx_id=0x1235)
    wrong_name = build_response(
        "example.test", ["10.0.0.7"], question_name="other.test"
    )
    wrong_type = build_response("example.test", ["10.0.0.7"], qtype=28)
    wrong_class = build_response("example.test", ["10.0.0.7"], qclass=3)

    for packet in (wrong_id, wrong_name, wrong_type, wrong_class):
        assert resolver.parse_records(packet, **expected) == []


def test_truncated_dns_response_is_rejected():
    resolver = EliteDNSResolver()
    packet = build_response(
        "example.test", ["10.0.0.7"], flags=0x8380
    )  # QR + TC + RD + RA
    assert (
        resolver.parse_records(
            packet,
            expected_id=0x1234,
            expected_name="example.test",
            expected_qtype=1,
        )
        == []
    )


def test_response_from_a_different_nameserver_is_rejected(monkeypatch):
    import socket

    resolver = EliteDNSResolver(nameservers=["192.0.2.53"])
    query = resolver._build_edns_query("example.test")
    tx_id = struct.unpack("!H", query[:2])[0]
    response = build_response("example.test", ["10.0.0.7"], tx_id=tx_id)

    class FakeSocket:
        def __init__(self, *args):
            self.destination = None

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return None

        def settimeout(self, timeout):
            self.timeout = timeout

        def sendto(self, payload, destination):
            self.destination = destination

        def recvfrom(self, size):
            return response, ("192.0.2.54", 53)

    monkeypatch.setattr(socket, "socket", FakeSocket)
    assert resolver._query_sync("192.0.2.53", query, "example.test", 1) == []


def test_response_from_the_configured_nameserver_is_accepted(monkeypatch):
    import socket

    resolver = EliteDNSResolver(nameservers=["192.0.2.53"])
    query = resolver._build_edns_query("example.test")
    tx_id = struct.unpack("!H", query[:2])[0]
    response = build_response("example.test", ["10.0.0.7"], tx_id=tx_id)

    class FakeSocket:
        def __init__(self, *args):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return None

        def settimeout(self, timeout):
            self.timeout = timeout

        def sendto(self, payload, destination):
            self.destination = destination

        def recvfrom(self, size):
            return response, ("192.0.2.53", 53)

    monkeypatch.setattr(socket, "socket", FakeSocket)
    assert resolver._query_sync("192.0.2.53", query, "example.test", 1) == ["10.0.0.7"]


def test_a_truncated_packet_is_rejected_not_crashed():
    resolver = EliteDNSResolver()
    for length in range(0, 12):
        assert resolver._parse_response(b"\x00" * length) == []


def test_a_nonzero_rcode_yields_nothing():
    resolver = EliteDNSResolver()
    # NXDOMAIN is rcode 3; a refusal (5) must behave the same way.
    assert (
        resolver._parse_response(build_response("example.test", ["1.2.3.4"], rcode=3))
        == []
    )
    assert (
        resolver._parse_response(build_response("example.test", ["1.2.3.4"], rcode=5))
        == []
    )


def test_a_response_with_no_answers_yields_nothing():
    resolver = EliteDNSResolver()
    assert resolver._parse_response(build_response("example.test", [], ancount=0)) == []


def test_a_aaaa_only_answer_yields_no_a_records():
    """Only A records are collected, and the record walk must still land on the
    end of the message rather than misreading AAAA rdata as IPv4."""
    resolver = EliteDNSResolver()
    header = struct.pack("!HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0)
    body = encode_name("example.test") + struct.pack("!HH", 28, 1)
    body += b"\xc0\x0c" + struct.pack("!HHIH", 28, 1, 300, 16)
    body += bytes(16)
    assert resolver._parse_response(header + body) == []


def test_a_compressed_owner_name_is_followed():
    """0xC0-prefixed labels are pointers, not lengths, and must not be treated
    as a 192-byte label."""
    resolver = EliteDNSResolver()
    packet = build_response("example.test", ["10.0.0.7"])
    assert resolver._parse_response(packet) == ["10.0.0.7"]


def test_truncated_rdata_does_not_produce_a_phantom_address():
    resolver = EliteDNSResolver()
    # Header and question are complete; the answer is cut off mid-record.
    packet = build_response("example.test", ["1.2.3.4"])[:20]
    assert resolver._parse_response(packet) == []


def test_parsing_is_deterministic_for_the_same_packet():
    resolver = EliteDNSResolver()
    packet = build_response("example.test", ["8.8.8.8", "8.8.4.4"])
    assert resolver._parse_response(packet) == resolver._parse_response(packet)


# --------------------------------------------------------------------------- #
# failover and caching
# --------------------------------------------------------------------------- #


def _with_fake_transport(monkeypatch, answers: dict[str, list[str]], calls: list[str]):
    """Replace the bounded async transport with deterministic DNS responses."""

    async def fake_exchange(resolver, nameserver, query, *, timeout):
        calls.append(nameserver)
        addresses = answers.get(nameserver, [])
        if not addresses:
            raise OSError("simulated nameserver failure")

        tx_id = struct.unpack("!H", query[:2])[0]
        _, question_offset = resolver._decode_name(query, 12)
        qtype = struct.unpack("!H", query[question_offset : question_offset + 2])[0]
        if qtype == 1:
            return build_response("example.test", [addresses[0]], tx_id=tx_id)

        # The legacy cache test also issues AAAA. Return a valid IPv6 answer
        # rather than reusing an IPv4 fixture for the wrong record family.
        question = encode_name("example.test") + struct.pack("!HH", 28, 1)
        packed = bytes.fromhex("20010db8000000000000000000000001")
        answer = b"\\xc0\\x0c" + struct.pack("!HHIH", 28, 1, 120, len(packed)) + packed
        header = struct.pack("!HHHHHH", tx_id, 0x8180, 1, 1, 0, 0)
        return header + question + answer

    monkeypatch.setattr(EliteDNSResolver, "_exchange_bounded", fake_exchange)


def test_the_first_nameserver_is_tried_first(monkeypatch):
    resolver = EliteDNSResolver(nameservers=["1.1.1.1", "8.8.8.8", "9.9.9.9"])
    calls: list[str] = []
    _with_fake_transport(monkeypatch, {"1.1.1.1": ["1.2.3.4"]}, calls)

    assert asyncio.run(resolver.resolve("example.test")) == ["1.2.3.4"]
    assert calls == ["1.1.1.1"], "no failover is needed once an answer arrives"


def test_failover_moves_to_the_next_nameserver(monkeypatch):
    resolver = EliteDNSResolver(nameservers=["1.1.1.1", "8.8.8.8", "9.9.9.9"])
    calls: list[str] = []
    _with_fake_transport(monkeypatch, {"8.8.8.8": ["5.6.7.8"]}, calls)

    assert asyncio.run(resolver.resolve("example.test")) == ["5.6.7.8"]
    assert calls == ["1.1.1.1", "8.8.8.8"], (
        "must try in order and stop at the first answer"
    )


def test_all_nameservers_failing_returns_nothing(monkeypatch):
    resolver = EliteDNSResolver(nameservers=["1.1.1.1", "8.8.8.8"])
    calls: list[str] = []
    _with_fake_transport(monkeypatch, {}, calls)

    assert asyncio.run(resolver.resolve("example.test")) == []
    # The default retry budget is one extra pass: every nameserver is tried
    # once per pass before the resolver gives up.
    assert calls == ["1.1.1.1", "8.8.8.8", "1.1.1.1", "8.8.8.8"]


def test_failed_or_unvalidated_answers_are_not_cached(monkeypatch):
    resolver = EliteDNSResolver(nameservers=["192.0.2.53"])
    calls: list[str] = []
    _with_fake_transport(monkeypatch, {}, calls)

    async def scenario() -> None:
        await resolver.resolve("example.test")
        await resolver.resolve("example.test")

    asyncio.run(scenario())
    # Each failed lookup exhausts the single nameserver including its default
    # retry, and nothing is cached, so the second lookup starts from scratch.
    assert calls == ["192.0.2.53", "192.0.2.53", "192.0.2.53", "192.0.2.53"]


def test_a_repeat_lookup_is_served_from_the_cache(monkeypatch):
    resolver = EliteDNSResolver(nameservers=["1.1.1.1"])
    calls: list[str] = []
    _with_fake_transport(monkeypatch, {"1.1.1.1": ["1.2.3.4"]}, calls)

    async def scenario() -> list[list[str]]:
        first = await resolver.resolve("example.test")
        second = await resolver.resolve("example.test")
        return [first, second]

    first, second = asyncio.run(scenario())
    assert first == second == ["1.2.3.4"]
    assert calls == ["1.1.1.1"], "the second lookup must not hit the transport again"


def test_the_cache_is_keyed_by_query_type(monkeypatch):
    resolver = EliteDNSResolver(nameservers=["1.1.1.1"])
    calls: list[str] = []
    _with_fake_transport(monkeypatch, {"1.1.1.1": ["1.2.3.4"]}, calls)

    async def scenario() -> None:
        await resolver.resolve("example.test", qtype=1)
        await resolver.resolve("example.test", qtype=28)

    asyncio.run(scenario())
    assert calls == ["1.1.1.1", "1.1.1.1"], "A and AAAA are different questions"


def test_an_expired_cache_entry_is_re_resolved(monkeypatch):
    resolver = EliteDNSResolver(nameservers=["1.1.1.1"])
    calls: list[str] = []
    _with_fake_transport(monkeypatch, {"1.1.1.1": ["1.2.3.4"]}, calls)

    clock = {"now": 1000.0}
    monkeypatch.setattr(
        "modules.discovery.dns_resolver.time.time", lambda: clock["now"]
    )

    async def scenario() -> tuple[list[str], list[str]]:
        first = await resolver.resolve("example.test")
        # The fixture answer advertises TTL 300 and the legacy cache honours
        # the response TTL (capped at 300s), so 301s is past the window.
        clock["now"] += 301
        second = await resolver.resolve("example.test")
        return first, second

    first, second = asyncio.run(scenario())
    assert first == second == ["1.2.3.4"]
    assert calls == ["1.1.1.1", "1.1.1.1"], "an expired entry must be refetched"


def test_default_nameservers_are_public_resolvers():
    assert EliteDNSResolver().nameservers == ["8.8.8.8", "1.1.1.1", "8.8.4.4"]


def build_typed_response(
    domain: str, rtype: int, rdata: bytes, ttl: int = 300
) -> bytes:
    question = encode_name(domain) + struct.pack("!HH", rtype, 1)
    answer = b"\xc0\x0c" + struct.pack("!HHIH", rtype, 1, ttl, len(rdata)) + rdata
    return struct.pack("!HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0) + question + answer


def test_parse_records_preserves_aaaa_owner_and_ttl():
    import ipaddress

    resolver = EliteDNSResolver()
    packet = build_typed_response(
        "v6.example.test", 28, ipaddress.ip_address("2001:db8::10").packed, ttl=120
    )
    assert resolver.parse_records(packet) == [
        {
            "name": "v6.example.test",
            "type": "AAAA",
            "value": "2001:db8::10",
            "ttl": 120,
        }
    ]
    assert resolver._parse_response(packet) == []  # legacy API remains A-only


def test_parse_records_decodes_compressed_cname_target():
    resolver = EliteDNSResolver()
    # CNAME RDATA points at the question's encoded qname.
    packet = build_typed_response("alias.example.test", 5, b"\xc0\x0c", ttl=45)
    assert resolver.parse_records(packet) == [
        {
            "name": "alias.example.test",
            "type": "CNAME",
            "value": "alias.example.test",
            "ttl": 45,
        }
    ]


def test_parse_records_decodes_srv_fields_and_target():
    resolver = EliteDNSResolver()
    target = encode_name("app.example.test")
    rdata = struct.pack("!HHH", 10, 5, 8443) + target
    packet = build_typed_response("_https._tcp.example.test", 33, rdata, ttl=90)
    records = resolver.parse_records(packet)
    assert records == [
        {
            "name": "_https._tcp.example.test",
            "type": "SRV",
            "value": {
                "priority": 10,
                "weight": 5,
                "port": 8443,
                "target": "app.example.test",
                "protocol": "tcp",
            },
            "ttl": 90,
        }
    ]


def test_parse_records_rejects_compression_pointer_loops():
    resolver = EliteDNSResolver()
    packet = build_typed_response("example.test", 5, b"\xc0\x0c")
    # Point the CNAME answer's RDATA back to its own compression pointer.
    mutable = bytearray(packet)
    mutable[-2:] = b"\xc0\xff"
    assert resolver.parse_records(bytes(mutable)) == []


def test_aaaa_query_returns_ipv6_records_instead_of_filtering_for_a(monkeypatch):
    import ipaddress
    import socket

    resolver = EliteDNSResolver(nameservers=["192.0.2.53"])
    packet = build_typed_response(
        "v6.example.test", 28, ipaddress.ip_address("2001:db8::10").packed
    )

    class FakeSocket:
        def __init__(self, *args):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return None

        def settimeout(self, timeout):
            self.timeout = timeout

        def sendto(self, payload, destination):
            self.destination = destination

        def recvfrom(self, size):
            return packet, ("192.0.2.53", 53)

    monkeypatch.setattr(socket, "socket", FakeSocket)
    monkeypatch.setattr(
        resolver,
        "_build_edns_query",
        lambda domain, qtype=1: struct.pack("!H", 0x1234) + b"query",
    )

    assert resolver._query_sync(
        "192.0.2.53",
        resolver._build_edns_query("v6.example.test", qtype=28),
        "v6.example.test",
        28,
    ) == ["2001:db8::10"]


# --------------------------------------------------------------------------- #
# Typed dual-stack resolution and bounded asynchronous transport
# --------------------------------------------------------------------------- #


def _question_type(resolver: EliteDNSResolver, query: bytes) -> int:
    _, offset = resolver._decode_name(query, 12)
    return struct.unpack("!H", query[offset : offset + 2])[0]


def test_tcp_exchange_uses_length_prefix_and_reads_fragmented_response(monkeypatch):
    import socket

    resolver = EliteDNSResolver(nameservers=["192.0.2.53"], timeout=0.5)
    query = resolver._build_edns_query("tcp.example.test")
    response = build_response("tcp.example.test", ["192.0.2.47"])
    framed = struct.pack("!H", len(response)) + response
    chunks = [framed[:1], framed[1:2], framed[2:9], framed[9:]]
    sent = []
    fake_socket = type(
        "FakeSocket",
        (),
        {
            "setblocking": lambda self, value: None,
            "close": lambda self: setattr(self, "closed", True),
            "closed": False,
        },
    )()

    async def fake_connect(sock, address):
        assert address == ("192.0.2.53", 53)

    async def fake_sendall(sock, payload):
        sent.append(payload)

    async def fake_recv(sock, size):
        chunk = chunks.pop(0)
        return chunk[:size]

    async def scenario():
        # Patch the loop *instance*: patching the class would pass the loop as
        # an implicit first argument to the fakes.
        loop = asyncio.get_running_loop()
        monkeypatch.setattr(socket, "socket", lambda *args: fake_socket)
        monkeypatch.setattr(loop, "sock_connect", fake_connect)
        monkeypatch.setattr(loop, "sock_sendall", fake_sendall)
        monkeypatch.setattr(loop, "sock_recv", fake_recv)
        return await resolver._exchange_tcp_bounded("192.0.2.53", query)

    result = asyncio.run(scenario())

    assert sent == [struct.pack("!H", len(query)) + query]
    assert result == response
    assert fake_socket.closed


def test_truncated_udp_response_falls_back_to_tcp_with_same_query(monkeypatch):
    resolver = EliteDNSResolver(nameservers=["192.0.2.53"], timeout=0.5)
    query = resolver._build_edns_query("fallback.example.test")
    truncated = build_response("fallback.example.test", [], ancount=0, flags=0x8380)
    complete = build_response("fallback.example.test", ["192.0.2.44"])
    calls = []

    async def fake_udp(nameserver, sent_query):
        calls.append(("udp", nameserver, sent_query))
        return truncated

    async def fake_tcp(nameserver, sent_query):
        calls.append(("tcp", nameserver, sent_query))
        return complete

    monkeypatch.setattr(resolver, "_exchange_udp_bounded", fake_udp)
    monkeypatch.setattr(resolver, "_exchange_tcp_bounded", fake_tcp)

    response = asyncio.run(resolver._exchange_bounded("192.0.2.53", query, timeout=0.5))

    assert response == complete
    assert calls == [
        ("udp", "192.0.2.53", query),
        ("tcp", "192.0.2.53", query),
    ]


def test_complete_udp_response_does_not_open_tcp(monkeypatch):
    resolver = EliteDNSResolver(nameservers=["192.0.2.53"], timeout=0.5)
    complete = build_response("direct.example.test", ["192.0.2.45"])
    tcp_called = False

    async def fake_udp(nameserver, query):
        return complete

    async def unexpected_tcp(nameserver, query):
        nonlocal tcp_called
        tcp_called = True
        raise AssertionError("TCP must only be used for truncated UDP replies")

    monkeypatch.setattr(resolver, "_exchange_udp_bounded", fake_udp)
    monkeypatch.setattr(resolver, "_exchange_tcp_bounded", unexpected_tcp)

    response = asyncio.run(
        resolver._exchange_bounded(
            "192.0.2.53", resolver._build_edns_query("direct.example.test"), timeout=0.5
        )
    )

    assert response == complete
    assert not tcp_called


def test_truncated_udp_response_uses_only_remaining_attempt_budget(monkeypatch):
    resolver = EliteDNSResolver(nameservers=["192.0.2.53"], timeout=0.5)
    truncated = build_response("budget.example.test", [], ancount=0, flags=0x8380)

    async def fake_udp(nameserver, query):
        await asyncio.sleep(0.03)
        return truncated

    async def stalled_tcp(nameserver, query):
        await asyncio.sleep(0.2)
        return build_response("budget.example.test", ["192.0.2.46"])

    monkeypatch.setattr(resolver, "_exchange_udp_bounded", fake_udp)
    monkeypatch.setattr(resolver, "_exchange_tcp_bounded", stalled_tcp)

    async def scenario():
        started = asyncio.get_running_loop().time()
        with pytest.raises(TimeoutError):
            await resolver._exchange_bounded(
                "192.0.2.53",
                resolver._build_edns_query("budget.example.test"),
                timeout=0.1,
            )
        return asyncio.get_running_loop().time() - started

    elapsed = asyncio.run(scenario())
    assert elapsed < 0.16


def test_udp_timeout_prevents_tcp_fallback(monkeypatch):
    resolver = EliteDNSResolver(nameservers=["192.0.2.53"], timeout=0.5)
    tcp_called = False

    async def stalled_udp(nameserver, query):
        await asyncio.Event().wait()

    async def unexpected_tcp(nameserver, query):
        nonlocal tcp_called
        tcp_called = True
        return b""

    monkeypatch.setattr(resolver, "_exchange_udp_bounded", stalled_udp)
    monkeypatch.setattr(resolver, "_exchange_tcp_bounded", unexpected_tcp)

    with pytest.raises(TimeoutError):
        asyncio.run(
            resolver._exchange_bounded(
                "192.0.2.53",
                resolver._build_edns_query("timeout.example.test"),
                timeout=0.01,
            )
        )
    assert not tcp_called


def test_typed_resolution_preserves_a_aaaa_ttl_and_provenance(monkeypatch):
    import ipaddress

    resolver = EliteDNSResolver(nameservers=["192.0.2.53"], timeout=0.5)
    monkeypatch.setattr(
        "modules.discovery.dns_resolver.secrets.randbits", lambda bits: 0x1234
    )

    async def fake_exchange(nameserver, query, *, timeout):
        qtype = _question_type(resolver, query)
        address = (
            ipaddress.ip_address("192.0.2.10").packed
            if qtype == 1
            else ipaddress.ip_address("2001:db8::10").packed
        )
        return build_typed_response("dual.example.test", qtype, address, ttl=75)

    monkeypatch.setattr(resolver, "_exchange_bounded", fake_exchange)
    result = asyncio.run(resolver.resolve_typed("dual.example.test"))

    assert result.a.addresses == ("192.0.2.10",)
    assert result.aaaa.addresses == ("2001:db8::10",)
    assert result.a.ttl_seconds == result.aaaa.ttl_seconds == 75
    assert result.is_complete
    assert result.resolver_id == "elite-dns:192.0.2.53"


def test_typed_resolution_classifies_nxdomain_for_both_families(monkeypatch):
    resolver = EliteDNSResolver(nameservers=["192.0.2.53"], timeout=0.5)
    monkeypatch.setattr(
        "modules.discovery.dns_resolver.secrets.randbits", lambda bits: 0x1234
    )

    async def fake_exchange(nameserver, query, *, timeout):
        qtype = _question_type(resolver, query)
        return build_response(
            "missing.example.test",
            [],
            rcode=3,
            ancount=0,
            qtype=qtype,
            tx_id=0x1234,
        )

    monkeypatch.setattr(resolver, "_exchange_bounded", fake_exchange)
    result = asyncio.run(resolver.resolve_typed("missing.example.test"))

    from engine.dns_resolution import DNSOutcome

    assert result.a.outcome is DNSOutcome.NXDOMAIN
    assert result.aaaa.outcome is DNSOutcome.NXDOMAIN
    assert result.is_complete
    assert not result.has_any_address


def test_typed_resolution_fails_over_after_servfail(monkeypatch):
    import ipaddress

    resolver = EliteDNSResolver(
        nameservers=["192.0.2.53", "192.0.2.54"],
        timeout=0.8,
        retries=0,
    )
    monkeypatch.setattr(
        "modules.discovery.dns_resolver.secrets.randbits", lambda bits: 0x1234
    )
    calls: list[tuple[str, int]] = []

    async def fake_exchange(nameserver, query, *, timeout):
        qtype = _question_type(resolver, query)
        calls.append((nameserver, qtype))
        if nameserver == "192.0.2.53":
            return build_response(
                "retry.example.test",
                [],
                rcode=2,
                ancount=0,
                qtype=qtype,
                tx_id=0x1234,
            )
        packed = (
            ipaddress.ip_address("192.0.2.11").packed
            if qtype == 1
            else ipaddress.ip_address("2001:db8::11").packed
        )
        return build_typed_response("retry.example.test", qtype, packed)

    monkeypatch.setattr(resolver, "_exchange_bounded", fake_exchange)
    result = asyncio.run(resolver.resolve_typed("retry.example.test"))

    from engine.dns_resolution import DNSOutcome

    assert result.a.outcome is DNSOutcome.RESOLVED
    assert result.aaaa.outcome is DNSOutcome.RESOLVED
    assert result.retry_count == 2
    assert calls.count(("192.0.2.53", 1)) == 1
    assert calls.count(("192.0.2.54", 1)) == 1
    assert calls.count(("192.0.2.53", 28)) == 1
    assert calls.count(("192.0.2.54", 28)) == 1


def test_typed_resolution_enforces_one_absolute_deadline(monkeypatch):
    from engine.dns_resolution import DNSOutcome

    resolver = EliteDNSResolver(nameservers=["192.0.2.53"], timeout=0.1)

    async def stalled_exchange(nameserver, query, *, timeout):
        await asyncio.Event().wait()

    monkeypatch.setattr(resolver, "_exchange_bounded", stalled_exchange)
    result = asyncio.run(resolver.resolve_typed("slow.example.test"))

    assert result.a.outcome is DNSOutcome.DEADLINE_EXCEEDED
    assert result.aaaa.outcome is DNSOutcome.DEADLINE_EXCEEDED
    assert not result.is_complete


def test_typed_resolution_preserves_explicit_cancellation(monkeypatch):
    from engine.dns_resolution import DNSOutcome

    resolver = EliteDNSResolver(nameservers=["192.0.2.53"], timeout=1.0)

    async def stalled_exchange(nameserver, query, *, timeout):
        await asyncio.Event().wait()

    monkeypatch.setattr(resolver, "_exchange_bounded", stalled_exchange)

    async def scenario():
        task = asyncio.create_task(resolver.resolve_typed("cancel.example.test"))
        await asyncio.sleep(0)
        task.cancel()
        return await task

    result = asyncio.run(scenario())
    assert result.a.outcome is DNSOutcome.CANCELLED
    assert result.aaaa.outcome is DNSOutcome.CANCELLED
    assert not result.is_complete


def test_typed_resolution_keeps_ipv4_when_aaaa_times_out(monkeypatch):
    import ipaddress

    from engine.dns_resolution import DNSOutcome

    resolver = EliteDNSResolver(nameservers=["192.0.2.53"], timeout=0.1)
    monkeypatch.setattr(
        "modules.discovery.dns_resolver.secrets.randbits", lambda bits: 0x1234
    )

    async def fake_exchange(nameserver, query, *, timeout):
        qtype = _question_type(resolver, query)
        if qtype == 28:
            await asyncio.Event().wait()
        return build_typed_response(
            "partial.example.test",
            1,
            ipaddress.ip_address("192.0.2.12").packed,
        )

    monkeypatch.setattr(resolver, "_exchange_bounded", fake_exchange)
    result = asyncio.run(resolver.resolve_typed("partial.example.test"))

    assert result.a.outcome is DNSOutcome.RESOLVED
    assert result.a.addresses == ("192.0.2.12",)
    assert result.aaaa.outcome is DNSOutcome.DEADLINE_EXCEEDED
    assert not result.is_complete


def test_typed_resolution_does_not_treat_malformed_answers_as_nodata(monkeypatch):
    from engine.dns_resolution import DNSOutcome

    resolver = EliteDNSResolver(nameservers=["192.0.2.53"], timeout=0.5)
    monkeypatch.setattr(
        "modules.discovery.dns_resolver.secrets.randbits", lambda bits: 0x1234
    )

    async def malformed_exchange(nameserver, query, *, timeout):
        qtype = _question_type(resolver, query)
        packet = build_typed_response(
            "malformed.example.test",
            qtype,
            b"\\x0a\\x00\\x00\\x01" if qtype == 1 else bytes(16),
        )
        return packet[:-1]

    monkeypatch.setattr(resolver, "_exchange_bounded", malformed_exchange)
    result = asyncio.run(resolver.resolve_typed("malformed.example.test"))

    assert result.a.outcome is DNSOutcome.RESOLVER_ERROR
    assert result.aaaa.outcome is DNSOutcome.RESOLVER_ERROR
    assert not result.is_complete


def test_typed_resolution_classifies_refused_as_incomplete(monkeypatch):
    from engine.dns_resolution import DNSOutcome

    resolver = EliteDNSResolver(nameservers=["192.0.2.53"], timeout=0.5, retries=0)
    monkeypatch.setattr(
        "modules.discovery.dns_resolver.secrets.randbits", lambda bits: 0x1234
    )

    async def refused_exchange(nameserver, query, *, timeout):
        qtype = _question_type(resolver, query)
        return build_response(
            "refused.example.test",
            [],
            rcode=5,
            ancount=0,
            qtype=qtype,
            tx_id=0x1234,
        )

    monkeypatch.setattr(resolver, "_exchange_bounded", refused_exchange)
    result = asyncio.run(resolver.resolve_typed("refused.example.test"))

    assert result.a.outcome is DNSOutcome.REFUSED
    assert result.aaaa.outcome is DNSOutcome.REFUSED
    assert not result.is_complete


def test_typed_resolution_normalizes_unicode_domain_to_idna(monkeypatch):
    import ipaddress

    resolver = EliteDNSResolver(nameservers=["192.0.2.53"], timeout=0.5)
    monkeypatch.setattr(
        "modules.discovery.dns_resolver.secrets.randbits", lambda bits: 0x1234
    )

    async def fake_exchange(nameserver, query, *, timeout):
        domain, _ = resolver._decode_name(query, 12)
        qtype = _question_type(resolver, query)
        assert domain == "xn--bcher-kva.example"
        if qtype == 1:
            return build_typed_response(
                domain, qtype, ipaddress.ip_address("192.0.2.13").packed
            )
        return build_response(domain, [], ancount=0, qtype=qtype, tx_id=0x1234)

    monkeypatch.setattr(resolver, "_exchange_bounded", fake_exchange)
    result = asyncio.run(resolver.resolve_typed("bücher.example"))

    assert result.hostname == "xn--bcher-kva.example"
    assert result.a.addresses == ("192.0.2.13",)


def test_typed_resolution_respects_external_collection_deadline(monkeypatch):
    import time

    from engine.dns_resolution import DNSOutcome

    resolver = EliteDNSResolver(nameservers=["192.0.2.53"], timeout=2.0)

    async def stalled_exchange(nameserver, query, *, timeout):
        await asyncio.Event().wait()

    monkeypatch.setattr(resolver, "_exchange_bounded", stalled_exchange)
    result = asyncio.run(
        resolver.resolve_typed("budget.example.test", deadline=time.monotonic() + 0.05)
    )

    assert result.a.outcome is DNSOutcome.DEADLINE_EXCEEDED
    assert result.aaaa.outcome is DNSOutcome.DEADLINE_EXCEEDED
    assert not result.is_complete


def test_typed_resolver_retains_last_success_only_as_stale_context(monkeypatch):
    import ipaddress

    resolver = EliteDNSResolver(
        nameservers=["192.0.2.53"],
        timeout=0.5,
        stale_retention_seconds=60,
    )
    monkeypatch.setattr(
        "modules.discovery.dns_resolver.secrets.randbits", lambda bits: 0x1234
    )
    mode = {"timeout": False}

    async def fake_exchange(nameserver, query, *, timeout):
        if mode["timeout"]:
            raise TimeoutError
        qtype = _question_type(resolver, query)
        address = (
            ipaddress.ip_address("192.0.2.21").packed
            if qtype == 1
            else ipaddress.ip_address("2001:db8::21").packed
        )
        return build_typed_response("stale.example.test", qtype, address, ttl=75)

    monkeypatch.setattr(resolver, "_exchange_bounded", fake_exchange)
    first = asyncio.run(resolver.resolve_typed("stale.example.test"))
    assert first.addresses == ("192.0.2.21", "2001:db8::21")

    mode["timeout"] = True
    second = asyncio.run(resolver.resolve_typed("stale.example.test"))

    assert second.addresses == ()
    assert second.a.stale_addresses == ("192.0.2.21",)
    assert second.aaaa.stale_addresses == ("2001:db8::21",)
    assert second.a.stale_observed_at == first.observed_at
    assert second.aaaa.stale_observed_at == first.observed_at
    assert second.a.stale_ttl_seconds == 75
    assert second.aaaa.stale_ttl_seconds == 75
    assert second.stale_addresses == ("192.0.2.21", "2001:db8::21")
    assert not second.is_complete


def test_typed_resolver_expires_stale_history_after_retention(monkeypatch):
    import ipaddress

    resolver = EliteDNSResolver(
        nameservers=["192.0.2.53"],
        timeout=0.5,
        stale_retention_seconds=1,
    )
    monkeypatch.setattr(
        "modules.discovery.dns_resolver.secrets.randbits", lambda bits: 0x1234
    )
    clock_state = {"value": 0.0}
    mode = {"timeout": False}

    def clock():
        return clock_state["value"]

    async def fake_exchange(nameserver, query, *, timeout):
        if mode["timeout"]:
            raise TimeoutError
        qtype = _question_type(resolver, query)
        packed = (
            ipaddress.ip_address("192.0.2.22").packed
            if qtype == 1
            else ipaddress.ip_address("2001:db8::22").packed
        )
        return build_typed_response("expiry.example.test", qtype, packed, ttl=30)

    monkeypatch.setattr(resolver, "_exchange_bounded", fake_exchange)
    asyncio.run(resolver.resolve_typed("expiry.example.test", clock=clock))
    mode["timeout"] = True
    clock_state["value"] = 2.0
    result = asyncio.run(resolver.resolve_typed("expiry.example.test", clock=clock))

    assert result.addresses == ()
    assert result.stale_addresses == ()


def test_typed_resolution_preserves_completed_a_when_aaaa_is_cancelled(monkeypatch):
    import ipaddress

    from engine.dns_resolution import DNSOutcome

    resolver = EliteDNSResolver(nameservers=["192.0.2.53"], timeout=5.0)
    monkeypatch.setattr(
        "modules.discovery.dns_resolver.secrets.randbits", lambda bits: 0x1234
    )
    a_completed = asyncio.Event()

    async def fake_exchange(nameserver, query, *, timeout):
        qtype = _question_type(resolver, query)
        if qtype == 28:
            await asyncio.Event().wait()
        packet = build_typed_response(
            "cancel-family.example.test",
            1,
            ipaddress.ip_address("192.0.2.23").packed,
        )
        a_completed.set()
        return packet

    monkeypatch.setattr(resolver, "_exchange_bounded", fake_exchange)

    async def scenario():
        task = asyncio.create_task(resolver.resolve_typed("cancel-family.example.test"))
        await a_completed.wait()
        await asyncio.sleep(0.01)
        task.cancel()
        return await task

    result = asyncio.run(scenario())
    assert result.a.outcome is DNSOutcome.RESOLVED
    assert result.a.addresses == ("192.0.2.23",)
    assert result.aaaa.outcome is DNSOutcome.CANCELLED
    assert not result.is_complete


@pytest.mark.asyncio
async def test_legacy_resolve_uses_bounded_transport_and_keeps_list_api(monkeypatch):
    from engine.dns_resolution import AResult, DNSOutcome

    resolver = EliteDNSResolver(nameservers=["192.0.2.53"], timeout=2.0)
    calls = []

    async def bounded(domain, qtype, *, deadline, clock):
        calls.append((domain, qtype, deadline, clock))
        return AResult(DNSOutcome.RESOLVED, ("192.0.2.44",), ttl_seconds=45), 0

    async def forbidden_sync(*args, **kwargs):
        raise AssertionError("legacy resolver must not use the blocking transport")

    monkeypatch.setattr(resolver, "_resolve_family_bounded", bounded)
    monkeypatch.setattr(resolver, "_query_sync", forbidden_sync)

    result = await resolver.resolve("Example.Test.", qtype=1)

    assert result == ["192.0.2.44"]
    assert len(calls) == 1
    assert calls[0][0:2] == ("example.test", 1)
    assert callable(calls[0][3])
    assert calls[0][2] > calls[0][3]()
    assert resolver._cache["example.test:1"][1] == ["192.0.2.44"]


@pytest.mark.asyncio
async def test_legacy_resolve_returns_empty_for_typed_negative_outcome(monkeypatch):
    from engine.dns_resolution import AResult, DNSOutcome

    resolver = EliteDNSResolver(nameservers=["192.0.2.53"])

    async def bounded(domain, qtype, *, deadline, clock):
        return AResult(DNSOutcome.NXDOMAIN), 0

    monkeypatch.setattr(resolver, "_resolve_family_bounded", bounded)

    assert await resolver.resolve("missing.example.test") == []
    assert "missing.example.test:1" not in resolver._cache


@pytest.mark.asyncio
async def test_legacy_resolve_rejects_unsupported_record_type():
    resolver = EliteDNSResolver()

    with pytest.raises(ValueError, match="qtype must be A"):
        await resolver.resolve("example.test", qtype=15)
