# Recent Alert Index A/B — 2026-12-08

## Executive result

The candidate covering index removes SQLite's temporary sort for the existing deterministic alert ordering and preserves the exact 100 returned rows. In this single-run synthetic microbenchmark, median query latency decreased from **0.1572 ms** to **0.1340 ms** (**14.78% lower**, **1.17×** speedup). P95 decreased from **0.1709 ms** to **0.1413 ms**.

This is a query-level result, not an end-to-end monitoring performance claim.

## Method

- GitHub Actions `ubuntu-24.04`; SQLite 3.45.1.
- 10,000 synthetic alert rows; 100 result rows per query.
- 100 measured rounds per index, with 10 warm-up rounds.
- Both index plans queried the same table and SQLite connection; execution order alternated between rounds.
- Exact ordered-result parity was checked before timing.
- No network access or production data.

## Results

| Metric | Existing index | Covering index |
|---|---:|---:|
| Median | 0.157215 ms | 0.133977 ms |
| P95 | 0.170874 ms | 0.141258 ms |
| Mean | 0.159300 ms | 0.135239 ms |
| Samples | 100 | 100 |

<svg xmlns="http://www.w3.org/2000/svg" width="900" height="260" viewBox="0 0 900 260" role="img" aria-label="Median recent-alert query latency A/B">
<rect width="900" height="260" fill="#fff"/>
<text x="28" y="30" font-family="Arial" font-size="18" font-weight="bold" fill="#172033">Median alert query latency (ms)</text>
<g font-family="Arial" font-size="13" fill="#526078"><text x="28" y="94">Existing index</text><text x="28" y="154">Covering index</text></g>
<g fill="#64748b"><rect x="190" y="72" width="471" height="30" rx="4"/></g>
<g fill="#0f766e"><rect x="190" y="132" width="402" height="30" rx="4"/></g>
<g font-family="Arial" font-size="13" fill="#172033"><text x="672" y="93">0.157215</text><text x="603" y="153">0.133977</text></g>
<text x="28" y="220" font-family="Arial" font-size="12" fill="#64748b">100 rounds per index · 10,000 rows · same SQLite connection</text>
</svg>

## Query plan difference

Existing index:

```text
SEARCH alerts USING INDEX idx_alerts_recent (monitoring_id=?)
USE TEMP B-TREE FOR RIGHT PART OF ORDER BY
```

Candidate index:

```text
SEARCH alerts USING INDEX idx_alerts_recent_v2 (monitoring_id=?)
```

The new key order is `(monitoring_id ASC, last_seen_sequence DESC, alert_id ASC)`, matching the query's filter and complete `ORDER BY`. The temporary sort is no longer reported.

## Correctness and trade-offs

- The 100 returned rows are identical and in the same order under both plans.
- The schema migration changes only the recent-alert index; it does not rewrite or delete alert rows.
- The added `alert_id` key increases index key width. Index size, write amplification, and insert/update cost have not yet been measured.
- The benchmark uses a warm connection/cache and excludes connection setup, index construction, durable writes, fsync, and concurrent writers.
- One CI run is not enough to establish production-level gains.

## Next validation

1. Run the migration tests against a version-3 database and verify persisted alerts remain intact.
2. Confirm the complete test suite on Windows and Ubuntu.
3. Measure index size and alert write/update cost before accepting the read-side trade-off.
4. Retain `synchronous=FULL` and current transaction boundaries.

---

# Résumé français

L'index couvrant supprime le tri temporaire de SQLite pour l'ordre déterministe des alertes et conserve exactement les 100 lignes retournées. Sur un jeu synthétique de 10 000 alertes, la latence médiane passe de **0,1572 ms** à **0,1340 ms**, soit une baisse de **14,78 %** (accélération de **1,17×**). Le p95 passe de 0,1709 ms à 0,1413 ms.

Cette mesure porte uniquement sur l'exécution de la requête et la récupération des résultats, avec une connexion/cache chaud. Elle n'inclut ni les écritures durables, ni le coût de construction et de stockage de l'index, ni la concurrence. Le résultat ne représente donc pas une garantie de performance en production.

# English summary

The covering index removes SQLite's temporary sort for deterministic alert ordering and returns the exact same 100 rows. On a synthetic 10,000-alert dataset, median query latency fell from **0.1572 ms** to **0.1340 ms**, a **14.78% reduction** (**1.17×** speedup). P95 fell from 0.1709 ms to 0.1413 ms.

This measures query execution and result fetching only, with a warm connection/cache. It excludes durable writes, index build/storage cost, and concurrent writers. It is not an end-to-end or production performance guarantee.
