# Temporal Projection & Recovery Scaling — 2026-12-08

## Executive summary

The offline scale benchmark passed at **50, 250 and 500 temporal cycles**. Recovery preserved the exact persisted projection, contiguous sequence order, all replayed records, and every synthetic evidence ID.

At 500 cycles, median full recovery was **326.31 ms**; the isolated graph rebuild was **260.86 ms**. The recovery-record load median was **62.85 ms**. Projection persistence had a **20.05 ms median** and a **112.85 ms p95**. The dominant measured cost is graph replay/rebuild, not the SQLite index lookup itself.

The workload deliberately grows the subject set: each cycle introduces a distinct host while retaining common IP/service subjects. Complete-snapshot reconciliation therefore exercises disappearance handling as the graph grows. This is a controlled stress profile, not a claim about every production workload.

![Temporal recovery scaling benchmark](assets/performance/temporal-recovery-scale-2026-12-08.svg)

## Measured results

Environment: GitHub Actions Ubuntu 24.04 runner, Python 3.12.16, SQLite 3.45.1. Synthetic local data only; network access disabled. Five samples for load/decode/rebuild/full recovery; projection-save statistics use 49/249/499 per-cycle samples (the first baseline save is reported separately). Wall-clock timings run without tracemalloc; peak Python allocations are measured in a separate pass.

| Cycles | Save projection median / p95 (ms) | Recovery-record load median (ms) | Snapshot JSON read+decode median (ms) | Projection JSON decode median (ms) | Graph rebuild median / p95 (ms) | Full recovery median / p95 (ms) | Peak Python allocations (MiB) | DB size (MiB) |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 50 | 3.05 / 5.83 | 6.20 | 0.81 | 0.81 | 16.21 / 16.79 | 23.08 / 30.18 | 1.49 | 1.07 |
| 250 | 9.79 / 36.53 | 30.21 | 4.11 | 4.33 | 101.52 / 120.47 | 131.77 / 149.20 | 7.52 | 5.10 |
| 500 | 20.05 / 112.85 | 62.85 | 9.49 | 9.17 | 260.86 / 324.25 | 326.31 / 407.42 | 14.71 | 10.01 |

Additional data:
- Persisted projection JSON: 0.18 / 0.91 / 1.74 MiB at 50 / 250 / 500 cycles.
- Snapshot rows and temporal-cycle markers: exactly 50 / 250 / 500.
- SQLite settings: DELETE journal, synchronous=FULL, 4096-byte pages.
- Correctness gates passed at every size: exact projection equality, contiguous ordered records, complete replay, checkpoint reached, and evidence IDs preserved.

## Interpretation and next engineering action

1. **Graph rebuild is the main recovery cost.** At 500 cycles, standalone rebuild median is 260.86 ms versus 326.31 ms for end-to-end recovery.
2. **Record loading scales approximately with the number of persisted snapshots.** The 500-cycle load median is 62.85 ms.
3. **Projection saving has a long tail at larger sizes.** At 500 cycles, median is 20.05 ms but p95 reaches 112.85 ms; this warrants a separate save-path profile before changing persistence.
4. The fixture creates a growing population of subjects and complete-snapshot disappearance transitions. The current temporal ingestion path scans known subjects when reconciling a complete snapshot. Profile this reconciliation loop before considering a data-structure change (for example, maintaining an explicit active-subject set). Preserve deterministic ordering, reappearance semantics, history bounds, and evidence provenance.

No optimization is included in this benchmark PR. Do not weaken SQLite durability, remove completeness checks, or introduce retries to improve the numbers.

## Limitations

- Synthetic, deterministic, single-process, local-filesystem workload; not a production performance guarantee.
- One monitoring identity, one target, three assets and two relationships per snapshot, with a new host identity per cycle.
- Python tracemalloc peak is not process RSS and excludes native allocations.
- Five recovery samples are suitable for an initial profile but not a full statistical characterization.
- Results depend on the hosted runner and SQLite build; compare only under matching conditions.

---

## العربية

### الخلاصة

اجتاز اختبار التوسع دون اتصال عند **50 و250 و500 دورة زمنية**. حافظت الاستعادة على تطابق الإسقاط المحفوظ تماماً، وترتيب التسلسلات المتصل، واستعادة جميع السجلات، ومعرّفات الأدلة الاصطناعية.

عند 500 دورة، بلغ وسيط الاستعادة الكاملة **326.31 ms**، ووسيط إعادة بناء الرسم وحدها **260.86 ms**، بينما بلغ وسيط تحميل سجلات الاستعادة **62.85 ms**. حفظ الإسقاط سجّل وسيطاً قدره **20.05 ms** وp95 قدره **112.85 ms**.

### ماذا تعني النتائج؟

- إعادة بناء Temporal Graph هي أكبر تكلفة ظاهرة في مسار الاستعادة.
- تحميل السجلات ينمو تقريباً مع عدد اللقطات المخزنة.
- حفظ الإسقاط يُظهر ذيلاً زمنياً مرتفعاً عند 500 دورة؛ يجب تحليل مسار الحفظ منفصلاً قبل تغييره.
- ينشئ الاختبار مضيفاً جديداً في كل دورة، ما يوسّع مجموعة العناصر ويختبر انتقالات الاختفاء في اللقطات الكاملة. لذلك فهو اختبار ضغط مضبوط وليس تمثيلاً لكل أنماط الإنتاج.

### الخطوة الهندسية التالية

تحليل حلقة المصالحة داخل Temporal Graph التي تفحص العناصر المعروفة عند وصول لقطة كاملة. يمكن دراسة مجموعة صريحة للعناصر النشطة، لكن لا يُنفّذ أي تغيير قبل إثبات التحسن واختبار ترتيب الأحداث، وإعادة الظهور، وحدود السجل، ومصدر الأدلة.

لم يتضمن هذا التغيير أي تحسين تخميني، ولم يخفّض ضمانات SQLite أو يضف retries.

---

## Français

### Résumé

Le benchmark hors ligne a réussi à **50, 250 et 500 cycles temporels**. La récupération conserve exactement la projection persistée, l'ordre contigu des séquences, tous les enregistrements rejoués et les identifiants d'évidence synthétiques.

À 500 cycles, la médiane de récupération complète est de **326,31 ms**; la reconstruction isolée du graphe est de **260,86 ms** et le chargement du journal de récupération de **62,85 ms**. La sauvegarde de projection présente une médiane de **20,05 ms** et un p95 de **112,85 ms**.

### Interprétation

- La reconstruction du Temporal Graph constitue le coût principal observé.
- Le chargement des enregistrements évolue approximativement avec le nombre d'instantanés persistés.
- La sauvegarde de projection présente une latence de queue élevée à 500 cycles; son chemin doit être profilé séparément avant toute modification.
- Le scénario ajoute un nouvel hôte à chaque cycle et teste donc la croissance des sujets ainsi que les transitions de disparition lors d'instantanés complets. Il s'agit d'un profil de stress contrôlé, pas d'une représentation de tous les workloads de production.

### Prochaine étape technique

Profiler la boucle de réconciliation du Temporal Graph qui parcourt les sujets connus lors d'un instantané complet. Une structure explicite des sujets actifs peut être étudiée, mais toute modification doit préserver l'ordre déterministe, la réapparition, les limites d'historique et la provenance des preuves.

Cette PR ne contient aucune optimisation spéculative et ne réduit ni la durabilité SQLite ni les contrôles de complétude.

---

## English

### Summary

The offline benchmark passed at **50, 250 and 500 temporal cycles**. Recovery preserved exact projection equality, contiguous ordered sequences, all replayed records, and synthetic evidence identifiers.

At 500 cycles, median end-to-end recovery was **326.31 ms**; isolated graph rebuild was **260.86 ms**; recovery-record loading was **62.85 ms**. Projection saving had a **20.05 ms median** and **112.85 ms p95**.

### Interpretation

- Temporal graph rebuild is the largest measured recovery cost.
- Recovery-record loading scales approximately with persisted snapshot count.
- Projection saving has a high tail at 500 cycles and should be profiled independently before changing persistence.
- The fixture adds a distinct host on each cycle, deliberately growing the subject set and exercising disappearance transitions for complete snapshots. It is a controlled stress workload, not a universal production workload.

### Next engineering step

Profile the Temporal Graph reconciliation loop that scans known subjects on each complete snapshot. An explicit active-subject set may be evaluated, but any change must preserve deterministic event ordering, reappearance behavior, history bounds, and evidence provenance.

This benchmark PR makes no speculative optimization and does not weaken SQLite durability or completeness checks.
