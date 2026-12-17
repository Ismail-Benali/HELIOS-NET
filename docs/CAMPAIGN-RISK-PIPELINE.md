# Campaign-to-Risk Report Pipeline

The campaign orchestrator can assemble an evidence-backed risk report after its
collection steps finish. The analysis stage is offline: it consumes observations
already gathered by campaign runners and does not resolve names, open sockets,
or contact targets.

## Runner contract

Runners may append normalized findings to `context["findings"]` and provide
observation bundles in `context["observation_summaries"]`. Each bundle has this
shape:

```json
{
  "observed_at": "2026-01-01T00:00:00Z",
  "reference": "collector-run:42",
  "summary": {
    "source": "service-collector",
    "findings": [
      {
        "host": "app.example.test",
        "ip": "10.2.3.4",
        "port": 443,
        "service": "https",
        "open": true,
        "source": "service-collector"
      }
    ]
  }
}
```

Timestamps must be timezone-aware ISO-8601 values. Each summary describes
already-collected evidence. The pipeline checks each supplied host, IP address,
and port against the campaign ScopeEnforcer before ingesting it. Incomplete
observations are skipped by the graph-ingest adapter and counted.

## Analysis stages

1. Preserve campaign findings and module reports in the campaign state.
2. Merge the collected summaries into the canonical typed asset graph, retaining
   evidence IDs, source labels, timestamps, and references.
3. Derive behavioral observations from graph evidence and run the deterministic
   anomaly engine.
4. Correlate evidence provenance on each already-identified typed asset or
   relationship. The correlation engine reports cross-source corroboration,
   same-time contradictions, and exact evidence reuse; it never joins assets
   based only on a hostname, timestamp, source label, or banner.
5. Pass endpoint-matched anomalies into RiskScorer. Unmatched endpoints do not
   receive those anomaly-derived factors.
6. Store the JSON-serializable result in
   `CampaignState.meta["risk_report"]`.

Correlation is descriptive and does not increase risk scores by itself.
Different collector source labels do not prove statistical independence.
Conflicting observations remain visible rather than being silently reconciled.
Exact evidence IDs reused across graph subjects are reported as provenance
reuse, not counted as independent observations.

The campaign lifecycle advances through `analyzing` before it reaches `done`.
If the analysis rejects invalid or out-of-scope evidence, the campaign is
persisted as failed instead of silently emitting a partial risk report.

## Report and limitations

The report contains graph counts, observation diagnostics, anomaly records,
evidence-correlation links, risk scores, severity, factor rationale, anomaly
IDs, and evidence references. It is included in the normal campaign JSON export:

```bash
helios export <campaign-id> --format json
```

Risk scores are deterministic prioritization heuristics, not calibrated
probabilities. Results only describe the evidence supplied to the campaign.


## Monitoring-to-campaign integration coverage

The offline integration scenario in `tests/test_monitoring_worker.py` carries
baseline, parent collection, and child verification observations into the
existing `build_campaign_risk_report()` pipeline. It checks service-state
flapping, evidence-correlation records, anomaly-linked risk rationale, and
JSON serialization. The parent verification summary remains `UNRESOLVED`;
this is a test of the existing offline report API, not automatic report
generation or conflict adjudication by the monitoring worker.
