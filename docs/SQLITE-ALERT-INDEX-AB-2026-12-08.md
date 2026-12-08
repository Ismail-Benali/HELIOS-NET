# Recent Alert Index A/B — 2026-12-08

## Executive result

The candidate covering index removes SQLite's temporary sort for the existing deterministic alert ordering and preserves the exact 100 returned rows. Across two CI runs on the same runner class (SQLite 3.45.1), the candidate delivered **1.17×–1.21× median query speedup**, or **14.78%–17.22% lower median latency**.

This is a query-level result, not an end-to-end monitoring performance claim.

## Method

- GitHub Actions `ubuntu-24.04`; SQLite 3.45.1.
- 10,000 synthetic alert rows; 100 result rows per query.
- 100 measured rounds per index, with 10 warm-up rounds.
- Both index plans queried the same table and SQLite connection; execution order alternated between rounds.
- Exact ordered-result parity was checked before timing.
- No network access or production data.
- Two CI runs were kept separate rather than pooling samples. They used the same runner class, not a guaranteed identical physical host.

## Results

| Run | Index | Median | P95 | Mean |
|---|---|---:|---:|---:|
| #47961487944 | Existing | 0.157215 ms | 0.170874 ms | 0.159300 ms |
| #47961487944 | Covering | 0.133977 ms | 0.141258 ms | 0.135239 ms |
| #47961742844 | Existing | 0.102802 ms | 0.109052 ms | 0.103924 ms |
| #47961742844 | Covering | 0.086309 ms | 0.092143 ms | 0.087003 ms |
| #47961924016 | Existing | 0.149120 ms | 0.169801 ms | 0.152384 ms |
| #47961924016 | Covering | 0.123447 ms | 0.138845 ms | 0.126350 ms |

<text>Median latency reduction: 14.78%, 16.04%, and 17.22% across the three runs. Every run returned the same 100 rows in identical order for both index definitions.</text>

![Median recent-alert query latency A/B](assets/performance/sqlite-alert-index-ab.svg)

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
- Three same-runner-class CI runs support repeatability of the relative result, but do not establish production-level gains.

## Next validation

1. Run migration tests against a version-3 database and verify persisted alerts remain intact.
2. Confirm the complete test suite on Windows and Ubuntu.
3. Measure index size and alert write/update cost before accepting the read-side trade-off.
4. Retain `synchronous=FULL` and current transaction boundaries.

---

# Résumé français

L'index couvrant supprime le tri temporaire de SQLite pour l'ordre déterministe des alertes et conserve exactement les 100 lignes retournées. Sur trois exécutions CI avec la même classe de runner (SQLite 3.45.1), le gain médian est de **1,17× à 1,21×**, soit une réduction de latence de **14,78 % à 17,22 %**.

Les deux mesures utilisent 10 000 alertes synthétiques, 100 répétitions par index et une connexion SQLite chaude. Elles mesurent uniquement l'exécution de la requête et la récupération des résultats. Elles n'incluent ni les écritures durables, ni le coût de stockage de l'index, ni la concurrence. Il ne s'agit pas d'une garantie de performance en production.

# English summary

The covering index removes SQLite's temporary sort for deterministic alert ordering and preserves the exact same 100 rows. Across three CI runs on the same runner class (SQLite 3.45.1), median query speedup was **1.17×–1.21×**, corresponding to a **14.78%–17.22% median latency reduction**.

Both runs used 10,000 synthetic alerts, 100 repetitions per index, and a warm SQLite connection. They measure query execution and result fetching only. Durable writes, index storage cost, and concurrent writers are excluded. This is not a production performance guarantee.
