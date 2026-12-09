"""HELIOS-NET :: modules/discovery/dns_resolver.py
High-performance multiplexed async DNS resolver.

Features:
  - EDNS0 support for wide requests, avoiding reliance on plain UDP alone.
  - Automatic rotation and failover for nameservers.
  - Concurrent handling of dozens of queries over a single transport.
"""

from __future__ import annotations

import asyncio
import secrets
import struct
import time
from typing import Any


class EliteDNSResolver:
    """High-performance DNS resolver with failover and EDNS0."""

    def __init__(self, nameservers: list[str] | None = None, timeout: float = 1.5):
        self.nameservers = nameservers or ["8.8.8.8", "1.1.1.1", "8.8.4.4"]
        self.timeout = timeout
        self._cache: dict[str, tuple[float, list[str]]] = {}

    def _build_edns_query(self, domain: str, qtype: int = 1) -> bytes:
        # A transaction ID chosen by a predictable PRNG can be guessed, which
        # is what makes off-path response spoofing practical. This is the one
        # place in the module that needs unpredictability rather than a spread
        # of values, so it uses the system CSPRNG.
        tx_id = secrets.randbits(16)
        # header: QDCOUNT=1, ARCOUNT=1 (to add the EDNS0 OPT record)
        header = struct.pack("!HHHHHH", tx_id, 0x0100, 1, 0, 0, 1)

        qname = bytearray()
        for part in domain.split("."):
            if part:
                qname.append(len(part))
                qname.extend(part.encode("ascii"))
        qname.append(0)

        question = qname + struct.pack("!HH", qtype, 1)

        # EDNS0 OPT Pseudo-Record (Root name length=0, TYPE=41 [OPT], UDP Payload Size=4096, RCODE/Flags=0)
        edns_opt = b"\x00" + struct.pack("!HHIH", 41, 4096, 0, 0)

        return header + question + edns_opt

    @staticmethod
    def _decode_name(data: bytes, offset: int) -> tuple[str, int]:
        """Decode a DNS name, following compression pointers safely."""
        labels: list[str] = []
        cursor = offset
        consumed: int | None = None
        visited: set[int] = set()
        for _ in range(128):
            if cursor >= len(data):
                raise ValueError("truncated DNS name")
            length = data[cursor]
            if length & 0xC0 == 0xC0:
                if cursor + 1 >= len(data):
                    raise ValueError("truncated DNS compression pointer")
                pointer = ((length & 0x3F) << 8) | data[cursor + 1]
                if pointer >= len(data) or pointer in visited:
                    raise ValueError("invalid DNS compression pointer")
                visited.add(pointer)
                if consumed is None:
                    consumed = cursor + 2
                cursor = pointer
                continue
            if length & 0xC0:
                raise ValueError("unsupported DNS label encoding")
            cursor += 1
            if length == 0:
                return ".".join(
                    labels
                ).lower(), consumed if consumed is not None else cursor
            if length > 63 or cursor + length > len(data):
                raise ValueError("invalid or truncated DNS label")
            try:
                label = data[cursor : cursor + length].decode("ascii")
            except UnicodeDecodeError as exc:
                raise ValueError("non-ASCII DNS label") from exc
            labels.append(label)
            cursor += length
        raise ValueError("DNS compression pointer depth exceeded")

    def parse_records(
        self,
        data: bytes,
        *,
        expected_id: int | None = None,
        expected_name: str | None = None,
        expected_qtype: int | None = None,
        expected_qclass: int = 1,
    ) -> list[dict[str, object]]:
        """Parse answer records, optionally requiring an exact matching query."""
        if len(data) < 12:
            return []
        tx_id, flags, qdcount, ancount, _, _ = struct.unpack("!HHHHHH", data[:12])
        if expected_id is not None and tx_id != expected_id:
            return []
        # Only standard, successful, non-truncated DNS responses are accepted.
        if (
            not (flags & 0x8000)
            or (flags & 0x7800) != 0
            or (flags & 0x0200) != 0
            or (flags & 0x000F) != 0
            or ancount == 0
        ):
            return []
        if expected_name is not None and qdcount != 1:
            return []
        pos = 12
        try:
            for _ in range(qdcount):
                question_name, pos = self._decode_name(data, pos)
                if pos + 4 > len(data):
                    return []
                question_type, question_class = struct.unpack(
                    "!HH", data[pos : pos + 4]
                )
                pos += 4
                if (
                    expected_name is not None
                    and question_name != expected_name.lower().rstrip(".")
                ):
                    return []
                if expected_qtype is not None and question_type != expected_qtype:
                    return []
                if expected_name is not None and question_class != expected_qclass:
                    return []

            records: list[dict[str, object]] = []
            for _ in range(ancount):
                owner, pos = self._decode_name(data, pos)
                if pos + 10 > len(data):
                    return []
                rtype, rclass, ttl, rdlength = struct.unpack(
                    "!HHIH", data[pos : pos + 10]
                )
                pos += 10
                end = pos + rdlength
                if end > len(data):
                    return []
                if rclass == 1:
                    value: object | None = None
                    if (rtype == 1 and rdlength == 4) or (
                        rtype == 28 and rdlength == 16
                    ):
                        import ipaddress

                        value = str(ipaddress.ip_address(data[pos:end]))
                    elif rtype == 5:
                        target, consumed = self._decode_name(data, pos)
                        if consumed > end:
                            return []
                        value = target
                    elif rtype == 33 and rdlength >= 7:
                        priority, weight, port = struct.unpack(
                            "!HHH", data[pos : pos + 6]
                        )
                        target, consumed = self._decode_name(data, pos + 6)
                        if consumed > end:
                            return []
                        value = {
                            "priority": priority,
                            "weight": weight,
                            "port": port,
                            "target": target,
                            "protocol": "udp" if "._udp." in owner else "tcp",
                        }
                    if value is not None:
                        record_type = {
                            1: "A",
                            28: "AAAA",
                            5: "CNAME",
                            33: "SRV",
                        }[rtype]
                        records.append(
                            {
                                "name": owner,
                                "type": record_type,
                                "value": value,
                                "ttl": ttl,
                            }
                        )
                pos = end
            return records
        except (ValueError, struct.error, IndexError):
            return []

    def _parse_response(self, data: bytes) -> list[str]:
        """Backward-compatible A-record-only resolver result."""
        return [
            str(record["value"])
            for record in self.parse_records(data)
            if record["type"] == "A"
        ]

    def _query_sync(
        self, nameserver: str, query: bytes, domain: str, qtype: int
    ) -> list[str]:
        """Send one query and accept only a response from the selected server."""
        import ipaddress
        import socket

        candidates: list[tuple[int, int, int, str, tuple[Any, ...]]]
        try:
            server_ip = ipaddress.ip_address(nameserver.split("%", 1)[0])
        except ValueError:
            try:
                raw_candidates = socket.getaddrinfo(
                    nameserver,
                    53,
                    type=socket.SOCK_DGRAM,
                    proto=socket.IPPROTO_UDP,
                )
            except OSError:
                return []
            candidates = [
                (int(family), int(socktype), proto, canonname, tuple(sockaddr))
                for family, socktype, proto, canonname, sockaddr in raw_candidates
            ]
        else:
            family = int(socket.AF_INET6 if server_ip.version == 6 else socket.AF_INET)
            sockaddr: tuple[Any, ...] = (
                (str(server_ip), 53, 0, 0)
                if server_ip.version == 6
                else (str(server_ip), 53)
            )
            candidates = [
                (family, int(socket.SOCK_DGRAM), socket.IPPROTO_UDP, "", sockaddr)
            ]

        expected_id = struct.unpack("!H", query[:2])[0]
        for family, socktype, proto, _, destination in candidates:
            try:
                with socket.socket(family, socktype, proto) as sock:
                    sock.settimeout(self.timeout)
                    sock.sendto(query, destination)
                    response, sender = sock.recvfrom(4096)
                sender_ip = ipaddress.ip_address(str(sender[0]).split("%", 1)[0])
                destination_ip = ipaddress.ip_address(
                    str(destination[0]).split("%", 1)[0]
                )
                if sender_ip != destination_ip or int(sender[1]) != 53:
                    continue
                records = self.parse_records(
                    response,
                    expected_id=expected_id,
                    expected_name=domain,
                    expected_qtype=qtype,
                    expected_qclass=1,
                )
                expected_record_type = {1: "A", 28: "AAAA"}.get(qtype)
                if expected_record_type is None:
                    return []
                return [
                    str(record["value"])
                    for record in records
                    if record["type"] == expected_record_type
                ]
            except (OSError, ValueError, IndexError):
                continue
        return []

    async def resolve(self, domain: str, qtype: int = 1) -> list[str]:
        cache_key = f"{domain.lower().rstrip('.')}:{qtype}"
        now = time.time()
        if cache_key in self._cache:
            exp, cached_ips = self._cache[cache_key]
            if now < exp:
                return cached_ips

        query = self._build_edns_query(domain, qtype)

        # Try rotating through nameservers when the first one fails. Only a
        # validated positive answer enters the cache; malformed or unsolicited
        # responses are treated as failed attempts, not successful lookups.
        ips: list[str] = []
        for ns in self.nameservers:
            ips = await asyncio.to_thread(self._query_sync, ns, query, domain, qtype)
            if ips:
                break

        if ips:
            self._cache[cache_key] = (now + 120, ips)
        return ips
