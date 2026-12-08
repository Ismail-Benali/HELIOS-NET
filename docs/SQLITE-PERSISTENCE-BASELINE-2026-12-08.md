# SQLite Persistence Baseline — 2026-12-08

**Scope:** baseline only; no production persistence behavior or SQLite durability settings changed.

## Executive result

The first 50-cycle offline run identifies two leading costs in this fixture:

1. Temporal projection persistence: **6.89 ms median / 11.69 ms p95**.
2. Full temporal recovery: **101.52 ms**; raw verified recovery-record loading accounts for **30.19 ms** of that path.

Cycle commit measured **3.68 ms median / 4.06 ms p95**. Audit reads measured **3.11 ms median / 5.74 ms p95**. This is an initial profile, not yet a before/after optimization claim.

## Measurement conditions

- GitHub Actions AWS Linux x86_64 runner; Python 3.12.16; SQLite 3.45.1.
- 50 sequential snapshots; 3 assets and 2 relationships per snapshot.
- Six deterministic diff events per cycle, exercising alert and audit writes.
- 49 steady-state samples per operation after the baseline.
- Synthetic authorized fixtures only: `example.test` and RFC1918 `10.0.0.0/8`.
- No DNS, sockets, probing, or external network collection.

## Results

| Operation | Median | p95 | Samples |
|---|---:|---:|---:|
| Store initialization | 3.25 ms | — | 1 |
| Baseline creation | 1.39 ms | — | 1 |
| First temporal projection | 1.16 ms | — | 1 |
| Cycle commit | 3.68 ms | 4.06 ms | 49 |
| Temporal projection save | 6.89 ms | 11.69 ms | 49 |
| Checkpoint read | 0.29 ms | 0.31 ms | 49 |
| Audit read | 3.11 ms | 5.74 ms | 49 |
| Recovery-record load | 30.19 ms | — | 1 |
| Full temporal recovery | 101.52 ms | — | 1 |

![Median SQLite persistence latency](assets/performance/sqlite-persistence-latency.svg)

![SQLite recovery latency](assets/performance/sqlite-recovery-latency.svg)

![SQLite storage profile](assets/performance/sqlite-storage-profile.svg)

## Storage and durability settings observed

- `journal_mode=DELETE`; WAL and SHM files were absent at measurement time.
- `synchronous=FULL` (SQLite numeric value 2).
- 224 database pages × 4,096 bytes = 917,504 bytes.
- No change to journal mode, synchronous setting, transaction boundaries, or schema was made.

## Bottleneck interpretation

- Projection saves cost more than cycle commits in this small workload. Candidate contributors include canonical JSON serialization of the growing temporal projection, validation, transaction acquisition, and writing the materialized projection plus cycle marker and audit event. This profile does **not** isolate those sub-costs yet.
- Full recovery is about 3.36× raw record loading. The additional cost is consistent with replaying every snapshot into the temporal graph and comparing the rebuilt projection; profiling is needed before attributing the full delta to a specific function.
- Checkpoint reads are comparatively cheap in this workload.
- Audit reads become more expensive as the audit ledger grows; this is a 49-cycle profile, not an index-quality conclusion.

## Next experiments

1. Add bounded concurrent-writer contention measurements and capture busy-timeout outcomes.
2. Profile projection serialization/validation separately from SQLite transaction and disk-write time.
3. Inspect query plans and index usage for audit, alerts, queue, and recovery reads at larger row counts.
4. Profile recovery replay separately from SQL row loading and JSON verification.
5. Only then select one narrow optimization and rerun this exact workload on the same runner class.

No durability, atomicity, audit retention, recovery validation, or authorization guarantee may be weakened to improve these numbers.

---

# Résumé français

Le profil initial de 50 cycles, entièrement hors ligne, montre que l'enregistrement de la projection temporelle coûte **6,89 ms en médiane** (p95 : 11,69 ms). La récupération complète prend **101,52 ms**, contre **30,19 ms** pour le chargement et la vérification des enregistrements. La validation du cycle prend **3,68 ms en médiane** et la lecture de l'audit **3,11 ms**.

SQLite utilise `journal_mode=DELETE` et `synchronous=FULL`. La base occupe 917 504 octets; aucun fichier WAL n'était présent. Aucune optimisation ni modification des garanties de durabilité n'a été appliquée. Les résultats proviennent d'un seul exécuteur CI et d'un jeu synthétique; ils ne constituent pas une mesure de production.

La prochaine étape consiste à mesurer la contention entre écrivains, à séparer le coût de sérialisation de celui des transactions, puis à profiler la relecture temporelle avant de choisir une optimisation limitée.

# English summary

The initial 50-cycle offline profile shows temporal projection persistence at **6.89 ms median** (11.69 ms p95). Full recovery takes **101.52 ms**, compared with **30.19 ms** for verified recovery-record loading. Cycle commits measure **3.68 ms median**, and audit reads **3.11 ms median**.

SQLite is using `journal_mode=DELETE` and `synchronous=FULL`. The database is 917,504 bytes; no WAL file was present. No optimization or durability change has been made. These results come from one CI runner and a synthetic workload; they are not production performance claims.

Next: measure bounded concurrent-writer contention, isolate serialization from transaction cost, and profile temporal replay before selecting a narrowly scoped optimization.
