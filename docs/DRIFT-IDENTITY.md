# Attack Surface Drift Identity

HELIOS-NET compares discovered network endpoints using this identity:

`(logical host, resolved IP, port, transport protocol)`

- **Logical host** is normalized to lowercase without a trailing dot.
- **Resolved IP** is included when present. If a historical finding has no
  `ip` field but its `host` is itself an IP literal, that literal is used as
  the resolved address. A historical hostname-only finding retains a null IP.
- **Port** is normalized to an integer when possible.
- **Transport protocol** is normalized to lowercase and defaults to `tcp`
  for historical scanner findings that predate protocol metadata.

Service names and banner fingerprints are deliberately excluded from endpoint
identity. They are mutable observations about a service, not a distinct
network endpoint; a fingerprint change should be reported by service analysis,
not as a new or removed host/port endpoint. Transport protocol is included
because TCP and UDP on the same host, address, and numeric port are distinct
network endpoints.

This preserves deterministic comparison for historical findings without an
`ip` field while detecting address changes and tracking multiple authorized
IP addresses for one logical hostname independently. Drift result lists are
sorted by normalized identity for stable reports.
