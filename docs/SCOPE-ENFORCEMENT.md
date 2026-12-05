# Scope Enforcement and Authorization Boundary

## Purpose

HELIOS-NET is intended for assets that the operator owns or is explicitly
authorized to assess. The scope configuration is an allowlist, not a target
discovery mechanism. A target is denied when the scope cannot be loaded or
validated.

## Scope file

The supported configuration shape is a single top-level `scope` mapping with
these keys:

- `domains`: exact domains and their subdomains.
- `cidrs`: IPv4/IPv6 network ranges.
- `ports`: permitted TCP ports.
- `rate_limit`: numeric pacing/concurrency settings consumed by the relevant
  execution paths.

Unknown keys, malformed values, wildcard entries, invalid ports, duplicate
keys in the supported YAML subset, and unreadable files are rejected. JSON
scope files use the same validation rules.

The shipped configuration is an example, not a grant of permission to scan
those assets. Operators must replace it with the written scope for their own
engagement.

## Enforcement sequence

1. The CLI loads the configured scope. A load or validation error refuses the
   command.
2. Every primary network entry point checks the requested target before
   resolution. A domain must match the domain allowlist.
3. For `probe`, `judge`, `recon`, and `daemon`, the target is resolved
   through `ScopeEnforcer.resolve_authorized_ips()`. Only addresses inside
   the configured IPv4/IPv6 CIDRs are returned. A domain allowlist entry alone
   does not authorize connecting to arbitrary DNS answers; a domain-only
   scope with no authorized CIDRs cannot initiate an IP connection. Asset
   discovery uses its own resolver and applies the same CIDR filter before
   connecting.
4. The returned IP addresses are passed to the network engine and used as the
   actual dial destinations. The hostname must not be resolved again between
   authorization and connection, preventing DNS rebinding from changing the
   destination after the scope check.
5. The orchestrator stores the pinned addresses in the current campaign
   context, checks every planned step target, and validates explicit
   `ports`, `web_ports`, and `port` parameters before any step runs.
   Mutable findings, reports, and metadata are reset for each campaign so
   results from an earlier scope cannot be reused by a later campaign.
6. Discovery runners recheck the scope and port allowlist before scanning.
   Findings retain both the logical hostname and the actual authorized IP.
   Recon banner probes recheck the finding's IP and port and connect only to
   that pinned IP.
7. The autonomous daemon resolves and filters addresses on each mission
   cycle. Its default port set is intersected with the configured port
   allowlist; it never attempts a port excluded by the scope.
8. Asset discovery checks a candidate name before resolution, checks every
   resolved address before connecting, and keeps redirects inside the same
   authorized boundary. Every redirect destination port is checked against
   the same TCP port allowlist before the next request is made.
9. Out-of-scope requests are rejected; they must not be converted into a
   permissive fallback.

The CLI's direct `probe` and `judge` paths validate the target, resolve only
authorized IPs, and pass those IPs to the scanner. The `recon` path uses the
orchestrator's pinned campaign addresses. The in-process `discover_assets()`
API repeats its address and port checks itself; it does not rely on the CLI as
its only caller. Redirects are subject to the same port policy.

A non-empty `web_ports` argument containing any unauthorized port is rejected
before DNS resolution or probing. A redirect to a disallowed port is recorded
as `redirect-port-outside-scope` and is never followed.

## Port semantics

A non-empty `ports` list is an explicit TCP port allowlist. Any requested port
outside it is rejected.

For backward compatibility, an empty port list currently means that any TCP
port may be requested for an otherwise authorized target. This is less
restrictive than a least-privilege engagement policy. Production scope files
should therefore enumerate the approved ports explicitly. An empty domain and
CIDR allowlist still denies every target.

## Important boundary

The scope enforcer is an application-level policy boundary. It is not an OS
sandbox, network firewall, or guarantee that arbitrary third-party plugins are
safe. Code that opens sockets outside the orchestrator/approved discovery
runners must accept and enforce the campaign scope explicitly. Do not treat
registration as proof of authorization.

## Native Go scanner and tunnel boundary

The Go scanner is an internal worker behind the Python scope boundary. The
supported Python bridge APIs require an explicit `ScopeEnforcer`, accept only
pre-resolved IP literals, and validate the requested TCP ports before starting
or writing to the worker. The Go dial boundary independently rejects hostnames
and malformed target strings; it does not perform DNS resolution.

The bridge does not replace scope resolution: callers must resolve hostnames
through `ScopeEnforcer.resolve_authorized_ips()` and invoke the bridge once per
authorized IP. Do not call the Go binary directly as a substitute for an
authorized campaign.

Tunneled scanning requires an explicit scope for both the proxy endpoint and
the final destination. The proxy is resolved and pinned before connecting, the
target must be an IP literal already authorized by the same scope, and both
proxy and target ports are checked. CIDR tunnel sweeps must authorize the whole
network before host expansion and remain under the configured host, task, and
concurrency budgets. No tunnel helper may infer authorization from the proxy
being local or from the destination being described as an internal subnet.

## Transparent rate control

Retry pacing uses deterministic, bounded exponential backoff. For a given
attempt number and configuration, the delay is fixed and never exceeds the
configured maximum. The purpose is to limit request bursts and reduce load on
authorized systems; it is not intended to conceal traffic, evade monitoring, or
bypass security controls. Operators should configure pacing to match the
engagement's approved rate limits.

## Required regression coverage

Changes to scope handling must cover:

- allowed and denied IPv4/IPv6 targets;
- exact domain and subdomain matching, including lookalike-domain rejection;
- malformed, missing, wildcard, and unreadable scope files;
- allowed and denied ports, including direct discovery API calls;
- redirects to disallowed ports, including same-host redirects;
- planned `ports`, `web_ports`, and singular `port` values;
- DNS answers outside the authorized CIDR;
- redirects that leave the authorized scope;
- proof that a denied target produces no network connection.

Run the scope, asset-discovery, planner, orchestrator, and end-to-end suites
after changing this boundary.
