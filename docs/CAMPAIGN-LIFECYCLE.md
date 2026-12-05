# Campaign Lifecycle State Machine

Campaign state is persisted as a validated schema. Required fields are
`campaign_id`, `target`, `status`, `meta`, `created_at`, `updated_at`,
and `completed_at`. Identifiers must follow the UUID-hex format documented in
[State Store](STATE-STORE.md); timestamps must be finite numeric values; and
`meta` must be an object. Terminal states require a completion timestamp,
while active states must not carry one.

## Supported transitions

```text
idle -> planning -> scanning -> analyzing -> executing -> done
  |        |           |           |             |
  +------> aborted     +---------->+-----------> failed
```

The implementation also permits direct completion or failure from scanning
and direct completion/failure/abort from the intermediate analysis/execution
states. A campaign may be aborted from idle or any active state. `done`,
`failed`, and `aborted` are terminal: `transition()` cannot move them back
into an active state.

Retries are explicit. Only `failed` and `aborted` campaigns may call
`CampaignState.retry()`; that method resets completion and returns the
campaign to `planning`, incrementing `meta.retry_count`. A completed campaign
cannot be retried in place.

Loading validates the persisted schema without rewriting the source file.
Saving validates the in-memory state before replacing an existing record.
Malformed states therefore fail closed instead of silently entering the
orchestrator.
