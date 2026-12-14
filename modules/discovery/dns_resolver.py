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
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import replace
from datetime import UTC, datetime
from threading import Lock
from typing import Any, cast

from engine.dns_resolution import AAAAResult, AResult, DNSOutcome, DNSResolution


class EliteDNSResolver:
    """High-performance DNS resolver with failover and EDNS0."""

    def __init__(
        self,
        nameservers: list[str] | None = None,
        timeout: float = 1.5,
        *,
        retries: int = 1,
        backoff: float = 0.05,
        stale_retention_seconds: float = 86400.0,
        max_history_entries: int = 10000,
    ):
        self.nameservers = nameservers or ["8.8.8.8", "1.1.1.1", "8.8.4.4"]
        if (
            isinstance(timeout, bool)
            or not isinstance(timeout, (int, float))
            or not 0.1 <= timeout <= 30
        ):
            raise ValueError("timeout must be between 0.1 and 30 seconds")
        if (
            isinstance(retries, bool)
            or not isinstance(retries, int)
            or not 0 <= retries <= 3
        ):
            raise ValueError("retries must be between 0 and 3")
        if (
            isinstance(backoff, bool)
            or not isinstance(backoff, (int, float))
            or not 0 <= backoff <= 2
        ):
            raise ValueError("backoff must be between 0 and 2 seconds")
        self.timeout = float(timeout)
        self.retries = retries
        if (
            isinstance(stale_retention_seconds, bool)
            or not isinstance(stale_retention_seconds, (int, float))
            or not 0 <= stale_retention_seconds <= 604800
        ):
            raise ValueError("stale_retention_seconds must be between 0 and 604800")
        if (
            isinstance(max_history_entries, bool)
            or not isinstance(max_history_entries, int)
            or not 1 <= max_history_entries <= 100000
        ):
            raise ValueError("max_history_entries must be between 1 and 100000")
        self.backoff = float(backoff)
        self.stale_retention_seconds = float(stale_retention_seconds)
        self.max_history_entries = max_history_entries
        self._typed_history: OrderedDict[
            tuple[str, int], tuple[tuple[str, ...], str, int | None, float]
        ] = OrderedDict()
        self._history_lock = Lock()
        self._cache: dict[str, tuple[float, list[str]]] = {}

    def _build_edns_query(self, domain: str, qtype: int = 1) -> bytes:
        # A transaction ID chosen by a predictable PRNG can be guessed, which
        # is what makes off-path response spoofing practical. This is the one
        # place in the module that needs unpredictability rather than a spread
        # of values, so it uses the system CSPRNG.
        tx_id = secrets.randbits(16)
        # header: QDCOUNT=1, ARCOUNT=1 (to add the EDNS0 OPT record)
        header = struct.pack("!HHHHHH", tx_id, 0x0100, 1, 0, 0, 1)

        try:
            ascii_domain = domain.rstrip(".").encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise ValueError("DNS name must be valid IDNA") from exc
        labels = ascii_domain.split(".")
        if (
            not ascii_domain
            or len(ascii_domain) > 253
            or any(not label or len(label) > 63 for label in labels)
        ):
            raise ValueError("DNS name contains an invalid label")
        qname = bytearray()
        for part in labels:
            qname.append(len(part))
            qname.extend(part.encode("ascii"))
        qname.append(0)

        question = qname + struct.pack("!HH", qtype, 1)

        # EDNS0 OPT pseudo-record: root owner, type 41, 4096-byte UDP size.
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

    async def _exchange_udp_bounded(
        self, nameserver: str, query: bytes
    ) -> bytes:
        """Send one connected UDP query; the caller owns the attempt deadline."""
        import ipaddress
        import socket

        try:
            server_ip = ipaddress.ip_address(nameserver.split("%", 1)[0])
        except ValueError as exc:
            raise OSError("bounded DNS requires literal-IP nameservers") from exc
        family = socket.AF_INET6 if server_ip.version == 6 else socket.AF_INET
        destination: tuple[Any, ...] = (
            (str(server_ip), 53, 0, 0)
            if server_ip.version == 6
            else (str(server_ip), 53)
        )
        sock = socket.socket(family, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        sock.setblocking(False)
        try:
            sock.connect(destination)
            loop = asyncio.get_running_loop()
            await loop.sock_sendall(sock, query)
            return await loop.sock_recv(sock, 4096)
        finally:
            # Closing the connected socket aborts pending I/O on supported loops.
            sock.close()

    async def _recv_exact(self, sock: Any, size: int) -> bytes:
        """Read exactly size bytes from a nonblocking stream socket."""
        loop = asyncio.get_running_loop()
        chunks = bytearray()
        while len(chunks) < size:
            chunk = await loop.sock_recv(sock, size - len(chunks))
            if not chunk:
                raise OSError("truncated DNS-over-TCP stream")
            chunks.extend(chunk)
        return bytes(chunks)

    async def _exchange_tcp_bounded(
        self, nameserver: str, query: bytes
    ) -> bytes:
        """Retry a truncated UDP DNS response over a length-prefixed TCP stream."""
        import ipaddress
        import socket

        try:
            server_ip = ipaddress.ip_address(nameserver.split("%", 1)[0])
        except ValueError as exc:
            raise OSError("bounded DNS requires literal-IP nameservers") from exc
        family = socket.AF_INET6 if server_ip.version == 6 else socket.AF_INET
        destination: tuple[Any, ...] = (
            (str(server_ip), 53, 0, 0)
            if server_ip.version == 6
            else (str(server_ip), 53)
        )
        sock = socket.socket(family, socket.SOCK_STREAM, socket.IPPROTO_TCP)
        sock.setblocking(False)
        loop = asyncio.get_running_loop()
        try:
            await loop.sock_connect(sock, destination)
            await loop.sock_sendall(sock, struct.pack("!H", len(query)) + query)
            prefix = await self._recv_exact(sock, 2)
            response_length = struct.unpack("!H", prefix)[0]
            if response_length < 12:
                raise OSError("invalid DNS-over-TCP message length")
            response = await self._recv_exact(sock, response_length)
            response_flags = struct.unpack("!H", response[2:4])[0]
            if response_flags & 0x0200:
                raise OSError("DNS-over-TCP response remained truncated")
            return response
        finally:
            # Closing the stream socket aborts connect/read/write on cancellation.
            sock.close()

    async def _exchange_bounded(
        self, nameserver: str, query: bytes, *, timeout: float
    ) -> bytes:
        """Use TCP fallback for UDP truncation within one shared attempt budget."""
        loop = asyncio.get_running_loop()
        started = loop.time()
        response = await asyncio.wait_for(
            self._exchange_udp_bounded(nameserver, query), timeout=timeout
        )
        if len(response) < 4:
            return response
        flags = struct.unpack("!H", response[2:4])[0]
        if not flags & 0x0200:
            return response

        remaining = timeout - (loop.time() - started)
        if remaining <= 0:
            raise TimeoutError("DNS UDP attempt exhausted its deadline")
        return await asyncio.wait_for(
            self._exchange_tcp_bounded(nameserver, query), timeout=remaining
        )

    def _validate_response_header(
        self, data: bytes, *, expected_id: int, domain: str, qtype: int
    ) -> tuple[int, int] | None:
        """Validate response identity before trusting even its RCODE."""
        if len(data) < 12:
            return None
        tx_id, flags, qdcount, ancount, _, _ = struct.unpack("!HHHHHH", data[:12])
        if (
            tx_id != expected_id
            or not (flags & 0x8000)
            or (flags & 0x7800) != 0
            or (flags & 0x0200) != 0
            or qdcount != 1
        ):
            return None
        try:
            question_name, pos = self._decode_name(data, 12)
            if pos + 4 > len(data):
                return None
            question_type, question_class = struct.unpack("!HH", data[pos : pos + 4])
        except (ValueError, struct.error, IndexError):
            return None
        if (
            question_name != domain.lower().rstrip(".")
            or question_type != qtype
            or question_class != 1
        ):
            return None
        return flags & 0x000F, ancount

    async def _resolve_family_bounded(
        self,
        domain: str,
        qtype: int,
        *,
        deadline: float,
        clock: Callable[[], float],
    ) -> tuple[AResult | AAAAResult, int]:
        """Resolve one RR family through bounded nameserver failover."""

        result_type = AResult if qtype == 1 else AAAAResult
        record_type = "A" if qtype == 1 else "AAAA"
        started = clock()
        query = self._build_edns_query(domain, qtype)
        expected_id = struct.unpack("!H", query[:2])[0]
        last_result = result_type(
            DNSOutcome.RESOLVER_ERROR, error_code="no_valid_dns_response"
        )
        attempts = 0
        total_budget = max(0.0, deadline - started)
        per_server_budget = min(self.timeout, total_budget) / max(
            1, len(self.nameservers)
        )

        for retry in range(self.retries + 1):
            for nameserver in self.nameservers:
                remaining = deadline - clock()
                if remaining <= 0:
                    return (
                        result_type(
                            DNSOutcome.DEADLINE_EXCEEDED,
                            error_code="host_deadline_exceeded",
                            elapsed_seconds=max(0.0, clock() - started),
                        ),
                        max(0, attempts - 1),
                    )
                attempt_budget = min(per_server_budget, remaining)
                attempts += 1
                try:
                    # Enforce the per-attempt budget at this boundary as well as
                    # inside the socket transport. Injected transports may not
                    # implement their own timeout, so a stalled exchange must
                    # never hold the resolver beyond its deadline.
                    response = await asyncio.wait_for(
                        self._exchange_bounded(
                            nameserver, query, timeout=attempt_budget
                        ),
                        timeout=attempt_budget,
                    )
                except asyncio.CancelledError:
                    return (
                        result_type(
                            DNSOutcome.CANCELLED,
                            error_code="query_cancelled",
                            elapsed_seconds=max(0.0, clock() - started),
                        ),
                        max(0, attempts - 1),
                    )
                except TimeoutError:
                    outcome = (
                        DNSOutcome.DEADLINE_EXCEEDED
                        if remaining <= per_server_budget
                        else DNSOutcome.TIMEOUT
                    )
                    last_result = result_type(
                        outcome,
                        error_code="dns_query_timeout",
                        elapsed_seconds=max(0.0, clock() - started),
                    )
                    if outcome is DNSOutcome.DEADLINE_EXCEEDED:
                        return last_result, max(0, attempts - 1)
                    continue
                except (OSError, ValueError) as exc:
                    last_result = result_type(
                        DNSOutcome.RESOLVER_ERROR,
                        error_code=type(exc).__name__,
                        elapsed_seconds=max(0.0, clock() - started),
                    )
                    continue

                identity = self._validate_response_header(
                    response,
                    expected_id=expected_id,
                    domain=domain,
                    qtype=qtype,
                )
                if identity is None:
                    last_result = result_type(
                        DNSOutcome.RESOLVER_ERROR,
                        error_code="invalid_or_mismatched_response",
                        elapsed_seconds=max(0.0, clock() - started),
                    )
                    continue

                rcode, answer_count = identity
                outcome_by_rcode = {
                    2: DNSOutcome.SERVFAIL,
                    3: DNSOutcome.NXDOMAIN,
                    5: DNSOutcome.REFUSED,
                }
                if rcode in outcome_by_rcode:
                    outcome = outcome_by_rcode[rcode]
                    current = result_type(
                        outcome,
                        error_code=f"dns_rcode_{rcode}",
                        elapsed_seconds=max(0.0, clock() - started),
                    )
                    if outcome is DNSOutcome.NXDOMAIN:
                        return current, max(0, attempts - 1)
                    last_result = current
                    continue
                if rcode != 0:
                    last_result = result_type(
                        DNSOutcome.RESOLVER_ERROR,
                        error_code=f"dns_rcode_{rcode}",
                        elapsed_seconds=max(0.0, clock() - started),
                    )
                    continue
                if answer_count == 0:
                    return (
                        result_type(
                            DNSOutcome.NODATA,
                            elapsed_seconds=max(0.0, clock() - started),
                        ),
                        max(0, attempts - 1),
                    )

                records = self.parse_records(
                    response,
                    expected_id=expected_id,
                    expected_name=domain,
                    expected_qtype=qtype,
                    expected_qclass=1,
                )
                addresses = [
                    str(record["value"])
                    for record in records
                    if record["type"] == record_type
                    and isinstance(record.get("value"), str)
                ]
                if addresses:
                    ttls = [
                        ttl
                        for record in records
                        if record["type"] == record_type
                        and isinstance((ttl := record.get("ttl")), int)
                    ]
                    return (
                        result_type(
                            DNSOutcome.RESOLVED,
                            tuple(addresses),
                            ttl_seconds=min(ttls) if ttls else None,
                            elapsed_seconds=max(0.0, clock() - started),
                        ),
                        max(0, attempts - 1),
                    )
                return (
                    result_type(
                        DNSOutcome.RESOLVER_ERROR,
                        error_code="no_matching_address_record",
                        elapsed_seconds=max(0.0, clock() - started),
                    ),
                    max(0, attempts - 1),
                )

            if retry < self.retries:
                remaining = deadline - clock()
                if remaining <= 0:
                    break
                delay = min(self.backoff * (2**retry), remaining)
                if delay:
                    await asyncio.sleep(delay)

        if deadline - clock() <= 0:
            return (
                result_type(
                    DNSOutcome.DEADLINE_EXCEEDED,
                    error_code="host_deadline_exceeded",
                    elapsed_seconds=max(0.0, clock() - started),
                ),
                max(0, attempts - 1),
            )
        return (
            result_type(
                last_result.outcome,
                last_result.addresses,
                ttl_seconds=last_result.ttl_seconds,
                error_code=last_result.error_code,
                elapsed_seconds=max(0.0, clock() - started),
            ),
            max(0, attempts - 1),
        )

    def _remember_typed_result(
        self,
        domain: str,
        qtype: int,
        result: AResult | AAAAResult,
        observed_at: str,
        now: float,
    ) -> None:
        if result.outcome is not DNSOutcome.RESOLVED or not result.addresses:
            return
        key = (domain, qtype)
        with self._history_lock:
            self._typed_history[key] = (
                result.addresses,
                observed_at,
                result.ttl_seconds,
                now,
            )
            self._typed_history.move_to_end(key)
            while len(self._typed_history) > self.max_history_entries:
                self._typed_history.popitem(last=False)

    def _attach_stale_history(
        self,
        domain: str,
        qtype: int,
        result: AResult | AAAAResult,
        now: float,
    ) -> AResult | AAAAResult:
        if result.outcome is DNSOutcome.RESOLVED:
            return result
        key = (domain, qtype)
        with self._history_lock:
            history = self._typed_history.get(key)
            if history is None:
                return result
            addresses, observed_at, ttl_seconds, stored_at = history
            age = now - stored_at
            if age < 0 or age > self.stale_retention_seconds:
                self._typed_history.pop(key, None)
                return result
            self._typed_history.move_to_end(key)
            return replace(
                result,
                stale_addresses=addresses,
                stale_observed_at=observed_at,
                stale_ttl_seconds=ttl_seconds,
            )

    async def resolve_typed(
        self,
        domain: str,
        *,
        deadline: float | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> DNSResolution:
        """Return immutable, independently classified A and AAAA observations.

        Both families share one absolute monotonic deadline. The async socket
        path is cancellable; no worker thread is left behind after a timeout.
        """
        raw_name = domain.strip().lower().rstrip(".") if isinstance(domain, str) else ""
        try:
            normalized = raw_name.encode("idna").decode("ascii")
        except UnicodeError:
            normalized = ""
        labels = normalized.split(".") if normalized else []
        if (
            not normalized
            or len(normalized) > 253
            or any(not label or len(label) > 63 for label in labels)
        ):
            normalized = ""
        observed_at = datetime.now(UTC).isoformat()
        resolver_id = "elite-dns:" + ",".join(self.nameservers)
        if not normalized:
            return DNSResolution(
                hostname="invalid.invalid",
                observed_at=observed_at,
                resolver_id=resolver_id,
                a=AResult(DNSOutcome.RESOLVER_ERROR, error_code="invalid_hostname"),
                aaaa=AAAAResult(
                    DNSOutcome.RESOLVER_ERROR, error_code="invalid_hostname"
                ),
            )

        host_deadline = clock() + self.timeout
        if deadline is not None:
            host_deadline = min(host_deadline, deadline)
        a_task = asyncio.create_task(
            self._resolve_family_bounded(
                normalized, 1, deadline=host_deadline, clock=clock
            )
        )
        aaaa_task = asyncio.create_task(
            self._resolve_family_bounded(
                normalized, 28, deadline=host_deadline, clock=clock
            )
        )
        try:
            (a_result, a_retries), (aaaa_result, aaaa_retries) = await asyncio.gather(
                a_task, aaaa_task
            )
        except asyncio.CancelledError:
            for task in (a_task, aaaa_task):
                if not task.done():
                    task.cancel()
            partial = await asyncio.gather(a_task, aaaa_task, return_exceptions=True)

            def unpack_cancelled(
                value: Any, result_type: type[AResult] | type[AAAAResult]
            ) -> tuple[AResult | AAAAResult, int]:
                if (
                    isinstance(value, tuple)
                    and len(value) == 2
                    and isinstance(value[1], int)
                ):
                    return value
                return (
                    result_type(
                        DNSOutcome.CANCELLED,
                        error_code="collection_cancelled",
                    ),
                    0,
                )

            (a_result, a_retries) = unpack_cancelled(partial[0], AResult)
            (aaaa_result, aaaa_retries) = unpack_cancelled(partial[1], AAAAResult)

        observed_at = datetime.now(UTC).isoformat()
        history_now = clock()
        self._remember_typed_result(
            normalized, 1, cast(AResult, a_result), observed_at, history_now
        )
        self._remember_typed_result(
            normalized, 28, cast(AAAAResult, aaaa_result), observed_at, history_now
        )
        a_result = self._attach_stale_history(
            normalized, 1, cast(AResult, a_result), history_now
        )
        aaaa_result = self._attach_stale_history(
            normalized, 28, cast(AAAAResult, aaaa_result), history_now
        )
        return DNSResolution(
            hostname=normalized,
            observed_at=observed_at,
            resolver_id=resolver_id,
            a=cast(AResult, a_result),
            aaaa=cast(AAAAResult, aaaa_result),
            retry_count=a_retries + aaaa_retries,
        )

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
        """Resolve one record family using the bounded, cancellable DNS transport.

        The list-returning API is retained for legacy callers. New monitoring
        code should use :meth:`resolve_typed` to preserve negative and partial
        outcomes, TTL, provenance, and per-family status.
        """
        if qtype not in (1, 28):
            raise ValueError("qtype must be A (1) or AAAA (28)")
        normalized = (
            domain.strip().lower().rstrip(".") if isinstance(domain, str) else ""
        )
        try:
            normalized = normalized.encode("idna").decode("ascii")
        except UnicodeError:
            return []
        labels = normalized.split(".") if normalized else []
        if (
            not normalized
            or len(normalized) > 253
            or any(not label or len(label) > 63 for label in labels)
        ):
            return []

        cache_key = f"{normalized}:{qtype}"
        wall_now = time.time()
        cached = self._cache.get(cache_key)
        if cached is not None:
            expires_at, cached_addresses = cached
            if wall_now < expires_at:
                return list(cached_addresses)

        started = time.monotonic()
        deadline = started + self.timeout
        family_result, _retries = await self._resolve_family_bounded(
            normalized, qtype, deadline=deadline, clock=time.monotonic
        )
        addresses = list(family_result.addresses)
        if family_result.outcome is DNSOutcome.RESOLVED and addresses:
            ttl = family_result.ttl_seconds
            cache_ttl = min(300, max(1, ttl if ttl is not None else 120))
            self._cache[cache_key] = (wall_now + cache_ttl, addresses)
            return addresses
        return []
