"""Backend-neutral request pacing and fleet-wide reservation providers.

The SQLite adapter coordinates only callers sharing one MonitoringStore ledger.
The optional Redis adapter requires an explicitly initialized coordinator epoch
and uses one atomic Lua script for global + per-host fixed-spacing reservations.
"""

from __future__ import annotations

import hashlib
import math
import re
from dataclasses import dataclass
from importlib import import_module
from typing import Any, Protocol, runtime_checkable

_HOST_LABEL_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.ASCII)
_NAMESPACE_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}", re.ASCII)
_RESERVATION_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{15,127}", re.ASCII)


class RequestGovernanceError(RuntimeError):
    """Base class for fail-closed request-governance failures."""


class RequestGovernanceUnavailable(RequestGovernanceError):
    """The configured reservation provider could not prove a reservation."""


class RequestGovernanceTimeout(RequestGovernanceError):
    """The reservation operation exceeded its bounded provider timeout."""


class RequestGovernanceConflict(RequestGovernanceError):
    """A reservation ID was reused for a different logical request."""


class RequestGovernanceStateError(RequestGovernanceError):
    """The coordinator is uninitialized, changed identity, or has uncertain time."""


class RequestGovernanceCapacityError(RequestGovernanceError):
    """The provider's bounded reservation capacity is exhausted."""


class RequestGovernanceConfigurationError(ValueError):
    """The requested policy cannot be enforced by the selected backend."""


@dataclass(frozen=True, slots=True)
class RequestBudget:
    """Fixed-spacing policy shared by all workers in one namespace."""

    namespace: str
    global_min_interval_seconds: float = 0.0
    host_min_interval_seconds: float = 0.1
    idempotency_retention_seconds: int = 3600

    def __post_init__(self) -> None:
        if not isinstance(self.namespace, str) or not _NAMESPACE_RE.fullmatch(
            self.namespace
        ):
            raise RequestGovernanceConfigurationError(
                "namespace must be 1-128 safe ASCII characters"
            )
        for name, value, minimum in (
            ("global_min_interval_seconds", self.global_min_interval_seconds, 0.0),
            ("host_min_interval_seconds", self.host_min_interval_seconds, 0.01),
        ):
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                raise RequestGovernanceConfigurationError(f"{name} must be finite")
            try:
                valid = math.isfinite(value) and minimum <= value <= 60.0
            except OverflowError:
                valid = False
            if not valid:
                raise RequestGovernanceConfigurationError(
                    f"{name} must be between {minimum} and 60 seconds"
                )
        if (
            isinstance(self.idempotency_retention_seconds, bool)
            or not isinstance(self.idempotency_retention_seconds, int)
            or not 60 <= self.idempotency_retention_seconds <= 86400
        ):
            raise RequestGovernanceConfigurationError(
                "idempotency_retention_seconds must be between 60 and 86400"
            )


@dataclass(frozen=True, slots=True)
class RequestReservation:
    reservation_id: str
    host_key: str
    scheduled_at: float
    wait_seconds: float
    backend: str
    replayed: bool = False


def normalize_host_key(host: str) -> str:
    """Normalize DNS names and IP addresses identically for every provider."""
    import ipaddress

    if not isinstance(host, str) or not host.strip() or len(host.strip()) > 253:
        raise ValueError("host must be a non-empty hostname or IP address")
    raw = host.strip().lower().rstrip(".")
    if not raw or any(char.isspace() for char in raw) or "%" in raw:
        raise ValueError("host must be a valid hostname or IP address")
    try:
        return str(ipaddress.ip_address(raw))
    except ValueError:
        try:
            normalized = raw.encode("idna").decode("ascii").lower()
        except UnicodeError as exc:
            raise ValueError("host must be a valid hostname or IP address") from exc
        if len(normalized) > 253 or any(
            _HOST_LABEL_RE.fullmatch(label) is None for label in normalized.split(".")
        ):
            raise ValueError("host must be a valid hostname or IP address")
        return normalized


def make_reservation_id(*parts: object) -> str:
    """Create a deterministic opaque ID for one logical worker request."""
    if not parts:
        raise ValueError("at least one reservation identity component is required")
    material = "\0".join(str(part) for part in parts)
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def _validate_reservation_id(value: str) -> str:
    if not isinstance(value, str) or _RESERVATION_RE.fullmatch(value) is None:
        raise ValueError("reservation_id must be 16-128 safe ASCII characters")
    return value


def _budget_fingerprint(budget: RequestBudget) -> str:
    material = "\0".join(
        (
            budget.namespace,
            format(float(budget.global_min_interval_seconds), ".17g"),
            format(float(budget.host_min_interval_seconds), ".17g"),
            str(budget.idempotency_retention_seconds),
        )
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def _sqlite_policy_fingerprint(budget: RequestBudget) -> str:
    material = "\0".join(
        (
            format(float(budget.host_min_interval_seconds), ".17g"),
            str(budget.idempotency_retention_seconds),
        )
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def _fingerprint(host_key: str, budget: RequestBudget) -> str:
    material = "\0".join(
        (
            budget.namespace,
            host_key,
            format(float(budget.global_min_interval_seconds), ".17g"),
            format(float(budget.host_min_interval_seconds), ".17g"),
        )
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


@runtime_checkable
class RequestGovernanceBackend(Protocol):
    """Atomic reservation contract. Implementations must fail closed."""

    def reserve(
        self,
        reservation_id: str,
        host: str,
        budget: RequestBudget,
        *,
        now_monotonic: float | None = None,
    ) -> RequestReservation: ...


class SQLiteRequestGovernance:
    """Idempotent local adapter; scope is exactly one SQLite ledger."""

    def __init__(self, store: Any) -> None:
        if not callable(getattr(store, "reserve_host_request_slot", None)):
            raise TypeError("store must expose reserve_host_request_slot")
        self._store = store

    def reserve(
        self,
        reservation_id: str,
        host: str,
        budget: RequestBudget,
        *,
        now_monotonic: float | None = None,
    ) -> RequestReservation:
        identifier = _validate_reservation_id(reservation_id)
        host_key = normalize_host_key(host)
        if budget.global_min_interval_seconds != 0:
            raise RequestGovernanceConfigurationError(
                "SQLite mode cannot enforce a namespace-wide global interval; "
                "select a distributed coordinator"
            )
        if now_monotonic is None:
            from time import monotonic

            now_monotonic = monotonic()
        try:
            delay = self._store.reserve_host_request_slot(
                host_key,
                now_monotonic=now_monotonic,
                min_interval_seconds=budget.host_min_interval_seconds,
                reservation_id=identifier,
                reservation_fingerprint=_fingerprint(host_key, budget),
                idempotency_retention_seconds=budget.idempotency_retention_seconds,
                policy_key="sqlite-ledger",
                policy_fingerprint=_sqlite_policy_fingerprint(budget),
            )
        except ValueError as exc:
            if "reservation ID was reused" in str(exc):
                raise RequestGovernanceConflict(str(exc)) from exc
            if "policy changed" in str(exc):
                raise RequestGovernanceConfigurationError(str(exc)) from exc
            raise
        except OverflowError as exc:
            raise RequestGovernanceCapacityError(str(exc)) from exc
        return RequestReservation(
            reservation_id=identifier,
            host_key=host_key,
            scheduled_at=float(now_monotonic) + delay,
            wait_seconds=delay,
            backend="sqlite-ledger",
        )


_REDIS_INITIALIZE_SCRIPT = r"""
local state = redis.call('GET', KEYS[1])
local policy = redis.call('GET', KEYS[2])
if not state and not policy then
  redis.call('SET', KEYS[1], ARGV[1])
  redis.call('SET', KEYS[2], ARGV[2])
  return 1
end
if state == ARGV[1] and policy == ARGV[2] then return 0 end
return -1
"""


_REDIS_RESERVE_SCRIPT = r"""
local state = redis.call('GET', KEYS[1])
if not state then return {'UNINITIALIZED', '0', '0'} end
if state ~= ARGV[1] then return {'STATE', '0', '0'} end
local policy = redis.call('GET', KEYS[6])
if not policy then return {'UNINITIALIZED', '0', '0'} end
if policy ~= ARGV[6] then return {'POLICY', '0', '0'} end

local t = redis.call('TIME')
local now_ms = (tonumber(t[1]) * 1000) + math.floor(tonumber(t[2]) / 1000)
local last_ms = tonumber(redis.call('GET', KEYS[2]) or '0')
if now_ms < last_ms then
  redis.call('SET', KEYS[1], 'uncertain:' .. ARGV[1])
  return {'CLOCK', tostring(now_ms), tostring(now_ms)}
end

local existing = redis.call('GET', KEYS[5])
if existing then
  local separator = string.find(existing, '|', 1, true)
  if not separator or string.sub(existing, 1, separator - 1) ~= ARGV[2] then
    return {'CONFLICT', '0', tostring(now_ms)}
  end
  local scheduled = tonumber(string.sub(existing, separator + 1))
  redis.call('SET', KEYS[2], tostring(now_ms))
  return {'REPLAY', tostring(scheduled), tostring(now_ms)}
end

local global_next = tonumber(redis.call('GET', KEYS[3]) or '0')
local host_next = tonumber(redis.call('GET', KEYS[4]) or '0')
local scheduled = math.max(now_ms, global_next, host_next)
local global_interval = tonumber(ARGV[3])
local host_interval = tonumber(ARGV[4])
local retention_ms = tonumber(ARGV[5])
local ttl_ms = math.max(retention_ms, scheduled - now_ms + retention_ms)
redis.call('PSETEX', KEYS[3], ttl_ms, tostring(scheduled + global_interval))
redis.call('PSETEX', KEYS[4], ttl_ms, tostring(scheduled + host_interval))
redis.call('PSETEX', KEYS[5], ttl_ms, ARGV[2] .. '|' .. tostring(scheduled))
redis.call('SET', KEYS[2], tostring(now_ms))
return {'NEW', tostring(scheduled), tostring(now_ms)}
"""


class RedisRequestGovernance:
    """Optional Redis single-primary adapter using atomic server-side admission.

    The namespace marker must be initialized explicitly by an operator. Missing
    markers, marker changes, time regression, and all provider errors fail closed.
    This adapter does not claim linearizable semantics across asynchronous
    replication/failover.
    """

    def __init__(
        self,
        client: Any,
        *,
        namespace: str,
        coordinator_epoch: str,
        timeout_seconds: float = 1.0,
    ) -> None:
        if not isinstance(namespace, str) or not _NAMESPACE_RE.fullmatch(namespace):
            raise RequestGovernanceConfigurationError("invalid Redis namespace")
        if (
            not isinstance(coordinator_epoch, str)
            or not 16 <= len(coordinator_epoch) <= 128
            or not coordinator_epoch.isascii()
        ):
            raise RequestGovernanceConfigurationError(
                "coordinator_epoch must be 16-128 ASCII characters"
            )
        if (
            isinstance(timeout_seconds, bool)
            or not isinstance(timeout_seconds, (int, float))
            or not math.isfinite(timeout_seconds)
            or not 0.05 <= timeout_seconds <= 5.0
        ):
            raise RequestGovernanceConfigurationError(
                "timeout_seconds must be between 0.05 and 5"
            )
        if not callable(getattr(client, "eval", None)):
            raise TypeError("client must expose Redis eval")
        self._client = client
        self.namespace = namespace
        self.coordinator_epoch = coordinator_epoch
        self.timeout_seconds = float(timeout_seconds)
        self._tag = hashlib.sha256(namespace.encode("utf-8")).hexdigest()[:24]

    @classmethod
    def from_url(
        cls,
        url: str,
        *,
        namespace: str,
        coordinator_epoch: str,
        timeout_seconds: float = 1.0,
    ) -> RedisRequestGovernance:
        try:
            redis_module: Any = import_module("redis")
        except ImportError as exc:
            raise RequestGovernanceConfigurationError(
                "install the 'distributed' extra to use Redis governance"
            ) from exc
        if not isinstance(url, str) or not url.startswith(("redis://", "rediss://")):
            raise RequestGovernanceConfigurationError(
                "Redis URL must use redis:// or rediss://"
            )
        client = redis_module.Redis.from_url(
            url,
            decode_responses=True,
            socket_timeout=timeout_seconds,
            socket_connect_timeout=timeout_seconds,
            retry_on_timeout=False,
            health_check_interval=15,
        )
        return cls(
            client,
            namespace=namespace,
            coordinator_epoch=coordinator_epoch,
            timeout_seconds=timeout_seconds,
        )

    def _key(self, suffix: str) -> str:
        return f"helios:request-governance:{{{self._tag}}}:{suffix}"

    def _validate_durability(self) -> None:
        """Require a durable standalone primary before any reservation is trusted."""
        try:
            persistence = self._client.info("persistence")
            replication = self._client.info("replication")
            append_configuration = self._client.config_get("appendfsync")
            memory_configuration = self._client.config_get("maxmemory-policy")
        except Exception as exc:
            raise RequestGovernanceUnavailable(
                "could not verify Redis persistence and primary role"
            ) from exc
        if (
            persistence.get("aof_enabled") not in (1, "1")
            or persistence.get("aof_last_write_status") != "ok"
            or append_configuration.get("appendfsync") != "always"
            or memory_configuration.get("maxmemory-policy") != "noeviction"
            or replication.get("role") != "master"
        ):
            raise RequestGovernanceStateError(
                "Redis requires a healthy AOF-backed primary, appendfsync=always, and noeviction"
            )

    def _current_marker(self) -> str:
        try:
            info = self._client.info("server")
            run_id = info.get("run_id")
        except Exception as exc:
            raise RequestGovernanceUnavailable(
                "could not read Redis coordinator identity"
            ) from exc
        if not isinstance(run_id, str) or not run_id:
            raise RequestGovernanceStateError(
                "Redis server did not expose a stable run_id"
            )
        return f"{self.coordinator_epoch}|{run_id}"

    def initialize_namespace(self, budget: RequestBudget) -> bool:
        """Explicitly bootstrap namespace identity and immutable pacing policy."""
        if budget.namespace != self.namespace:
            raise RequestGovernanceConfigurationError(
                "budget namespace does not match the Redis coordinator"
            )
        self._validate_durability()
        marker = self._current_marker()
        policy = _budget_fingerprint(budget)
        try:
            result = self._client.eval(
                _REDIS_INITIALIZE_SCRIPT,
                2,
                self._key("state"),
                self._key("policy"),
                marker,
                policy,
            )
        except RequestGovernanceError:
            raise
        except Exception as exc:
            raise RequestGovernanceUnavailable(
                "could not initialize Redis governance namespace and policy"
            ) from exc
        if int(result) == 1:
            return True
        if int(result) == 0:
            return False
        raise RequestGovernanceStateError(
            "Redis namespace is already initialized under another identity or policy"
        )

    def reconcile_namespace(self, *, operator_approval: bool = False) -> bool:
        """Acknowledge a Redis restart only after an operator verifies state continuity.

        This preserves all reservation keys and changes only the coordinator
        process-identity marker. It refuses missing or clock-uncertain state.
        """
        if operator_approval is not True:
            raise RequestGovernanceConfigurationError(
                "operator_approval=True is required for coordinator reconciliation"
            )
        self._validate_durability()
        marker = self._current_marker()
        try:
            current = self._client.get(self._key("state"))
            if not isinstance(current, str) or current.startswith("uncertain:"):
                raise RequestGovernanceStateError(
                    "missing or clock-uncertain Redis state requires manual recovery"
                )
            if not current.startswith(f"{self.coordinator_epoch}|"):
                raise RequestGovernanceStateError(
                    "operator epoch does not match the persisted Redis namespace"
                )
            if current == marker:
                return False
            changed = self._client.eval(
                "if redis.call('GET', KEYS[1]) == ARGV[1] then "
                "redis.call('SET', KEYS[1], ARGV[2]); return 1 else return 0 end",
                1,
                self._key("state"),
                current,
                marker,
            )
        except RequestGovernanceError:
            raise
        except Exception as exc:
            raise RequestGovernanceUnavailable(
                "could not reconcile Redis coordinator identity"
            ) from exc
        if int(changed) != 1:
            raise RequestGovernanceStateError(
                "Redis namespace changed during operator reconciliation"
            )
        return True

    def reserve(
        self,
        reservation_id: str,
        host: str,
        budget: RequestBudget,
        *,
        now_monotonic: float | None = None,
    ) -> RequestReservation:
        del now_monotonic  # Redis TIME is the only scheduling authority.
        identifier = _validate_reservation_id(reservation_id)
        if budget.namespace != self.namespace:
            raise RequestGovernanceConfigurationError(
                "budget namespace does not match the Redis coordinator"
            )
        host_key = normalize_host_key(host)
        fingerprint = _fingerprint(host_key, budget)
        self._validate_durability()
        coordinator_marker = self._current_marker()
        host_hash = hashlib.sha256(host_key.encode("utf-8")).hexdigest()
        keys = [
            self._key("state"),
            self._key("last-now"),
            self._key("global-next"),
            self._key(f"host:{host_hash}"),
            self._key(f"reservation:{hashlib.sha256(identifier.encode()).hexdigest()}"),
            self._key("policy"),
        ]
        args = [
            coordinator_marker,
            fingerprint,
            str(math.ceil(float(budget.global_min_interval_seconds) * 1000)),
            str(math.ceil(float(budget.host_min_interval_seconds) * 1000)),
            str(budget.idempotency_retention_seconds * 1000),
            _budget_fingerprint(budget),
        ]
        try:
            result = self._client.eval(_REDIS_RESERVE_SCRIPT, len(keys), *keys, *args)
        except Exception as exc:
            message = str(exc).casefold()
            if "timeout" in message:
                raise RequestGovernanceTimeout(
                    "Redis reservation timed out; retry only with the same reservation ID"
                ) from exc
            raise RequestGovernanceUnavailable(
                "Redis reservation could not be proven; no network request is permitted"
            ) from exc
        if not isinstance(result, (list, tuple)) or len(result) != 3:
            raise RequestGovernanceUnavailable("Redis returned an invalid reservation")
        status, scheduled_text = str(result[0]), str(result[1])
        if status == "UNINITIALIZED":
            raise RequestGovernanceStateError(
                "Redis namespace is not initialized; operator action is required"
            )
        if status == "POLICY":
            raise RequestGovernanceConfigurationError(
                "Redis namespace pacing policy differs from its initialized policy"
            )
        if status in {"STATE", "CLOCK"}:
            raise RequestGovernanceStateError(
                "Redis coordinator identity or clock is uncertain; namespace is fail-closed"
            )
        if status == "CONFLICT":
            raise RequestGovernanceConflict(
                "reservation ID was reused for a different request or budget"
            )
        if status not in {"NEW", "REPLAY"}:
            raise RequestGovernanceUnavailable("Redis rejected the reservation")
        try:
            scheduled_ms = int(float(scheduled_text))
        except (ValueError, OverflowError) as exc:
            raise RequestGovernanceUnavailable(
                "Redis returned an invalid scheduled timestamp"
            ) from exc
        now_ms = int(float(result[2]))
        wait = max(0.0, (scheduled_ms - now_ms) / 1000.0)
        return RequestReservation(
            reservation_id=identifier,
            host_key=host_key,
            scheduled_at=scheduled_ms / 1000.0,
            wait_seconds=wait,
            backend="redis-single-primary",
            replayed=status == "REPLAY",
        )
