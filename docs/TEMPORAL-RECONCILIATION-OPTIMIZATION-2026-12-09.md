# Temporal Reconciliation Optimization — 2026-12-09

This report compares the original full historical-subject scan with the active-subject index introduced in PR #147. The benchmark is deterministic, synthetic, offline, and uses the same profiler/workload shapes before and after the change.

- Baseline profiler: PR #146, workflow run [48070200396](https://github.com/Ismail-Benali/HELIOS-NET/actions/runs/48070200396).
- Optimized profiler: PR #147, workflow run [48327119947](https://github.com/Ismail-Benali/HELIOS-NET/actions/runs/48327119947).
- Environment: GitHub Actions Ubuntu 24.04, Python 3.12, five repetitions per workload.
- Workloads: stable subject population and growing subject population; 50, 250, and 500 complete snapshots.
- No DNS, sockets, probing, or network collection is performed.

![Temporal reconciliation before/after chart](assets/performance/temporal-reconciliation-optimization-2026-12-09.svg)

## العربية

### المنهجية

قارن الاختبار بين الخوارزمية السابقة التي تفحص جميع السجلات التاريخية، والخوارزمية الجديدة التي تحتفظ بمجموعة مفاتيح العناصر الموجودة حالياً (\`present\`). في كل دورة مكتملة، تتم مراجعة العناصر النشطة فقط لتحديد ما اختفى منها. تبقى السجلات التاريخية والأدلة والأحداث محفوظة.

### النتائج

زمن التنفيذ التراكمي لدالة \`_reconcile_disappearances\`:

| الدورات | نمو العناصر قبل | بعد | التحسن | استقرار العناصر قبل | بعد |
|---:|---:|---:|---:|---:|---:|
| 50 | 2.008 ms | 1.581 ms | 21.3% | 0.064 ms | 0.083 ms |
| 250 | 22.582 ms | 8.084 ms | 64.2% | 0.281 ms | 0.418 ms |
| 500 | 78.480 ms | 15.963 ms | 79.7% | 0.567 ms | 0.867 ms |

عند 500 دورة في سيناريو النمو، انخفض متوسط زمن \`ingest\` من 0.373 ms إلى 0.251 ms، أي تحسن بنسبة 32.8%. وانخفضت قيمة p95 من 0.557 ms إلى 0.303 ms، أي 45.6%.

في سيناريو الاستقرار، ارتفع الزمن التراكمي لدالة المصالحة بمقدار صغير؛ نحو 0.300 ms عند 500 دورة. لذلك لا نخفي تكلفة مجموعة الفهرسة، بل نوضح أن فائدتها تظهر أساساً عندما يتراكم عدد كبير من السجلات التاريخية المختفية.

### ضمانات الصحة

- لا تُحذف السجلات التاريخية.
- لا تُعتبر اللقطات الجزئية دليلاً على الاختفاء.
- يُعاد إدراج الأصل عند ظهوره مجدداً.
- يبقى ترتيب الأحداث حتمياً.
- تبقى مراجع الأدلة وبنية الإسقاط المتسلسل دون تغيير.
- اختبارات المصالحة ودورة الحياة نجحت في تشغيل القياس.

## Français

### Méthodologie

Le benchmark compare l'ancien parcours de tous les sujets historiques avec le nouvel index des sujets actuellement \`present\`. Lors d'un instantané complet, seuls les sujets actifs sont examinés pour détecter les disparitions. Les enregistrements historiques, les événements et les références de preuve sont conservés.

### Résultats

Temps cumulatif de \`_reconcile_disappearances\` :

| Cycles | Population croissante avant | Après | Réduction | Population stable avant | Après |
|---:|---:|---:|---:|---:|---:|
| 50 | 2.008 ms | 1.581 ms | 21.3% | 0.064 ms | 0.083 ms |
| 250 | 22.582 ms | 8.084 ms | 64.2% | 0.281 ms | 0.418 ms |
| 500 | 78.480 ms | 15.963 ms | 79.7% | 0.567 ms | 0.867 ms |

À 500 cycles, dans le scénario de croissance, la médiane de \`ingest\` passe de 0.373 ms à 0.251 ms, soit une amélioration de 32.8 %. Le p95 passe de 0.557 ms à 0.303 ms, soit une réduction de 45.6 %.

Le scénario stable présente un léger coût supplémentaire pour la réconciliation : environ 0.300 ms cumulés à 500 cycles. Cette limite est explicitement documentée ; le gain vise surtout les graphes où les sujets historiques disparus s'accumulent.

### Garanties

- Les sujets historiques ne sont pas supprimés.
- Un instantané partiel ne déclenche aucune disparition.
- Un sujet réapparu rejoint à nouveau l'ensemble actif.
- L'ordre des événements reste déterministe.
- Les références de preuve et la projection sérialisée restent inchangées.
- Les tests de cycle de vie et le profileur ont réussi.

## English

### Method

The benchmark compares the original scan over every historical subject with the new index of subjects currently marked \`present\`. On a complete snapshot, reconciliation examines only active subjects to detect disappearance. Historical records, events, and evidence references remain retained.

### Results

Cumulative \`_reconcile_disappearances\` time:

| Cycles | Growing population before | After | Reduction | Stable population before | After |
|---:|---:|---:|---:|---:|---:|
| 50 | 2.008 ms | 1.581 ms | 21.3% | 0.064 ms | 0.083 ms |
| 250 | 22.582 ms | 8.084 ms | 64.2% | 0.281 ms | 0.418 ms |
| 500 | 78.480 ms | 15.963 ms | 79.7% | 0.567 ms | 0.867 ms |

At 500 cycles in the growing workload, median \`ingest\` time decreased from 0.373 ms to 0.251 ms (32.8% lower). p95 decreased from 0.557 ms to 0.303 ms (45.6% lower).

The stable workload incurs a small reconciliation overhead increase, approximately 0.300 ms cumulatively at 500 cycles. This trade-off is documented: the optimization is most valuable when many disappeared historical subjects accumulate.

### Correctness guarantees

- Historical subject records are retained.
- Partial snapshots never imply disappearance.
- Reappearing subjects are re-added to the active set.
- Event ordering remains deterministic.
- Evidence references and serialized projection shape remain unchanged.
- Lifecycle tests and the profiling workflow passed.

## Measurement limits

These are synthetic CI measurements, not production latency guarantees. The profiler uses five repetitions and \`cProfile\`; its cumulative function timings are useful for attribution but include profiler overhead. The before/after runs used the same workflow and workload definitions, but are separate CI executions. Stable-workload overhead is small in absolute terms and should be re-evaluated on larger real-world-like fixtures before generalizing.

## Reproducibility

\`\`\`bash
PYTHONPATH=. python tools/bench_temporal_reconciliation.py --cycles 50,250,500 --repeats 5 --output temporal-reconciliation-profile.json
\`\`\`

Machine-readable comparison: [temporal-reconciliation-optimization-2026-12-09.json](data/temporal-reconciliation-optimization-2026-12-09.json).


## CI follow-up — 2026-12-10

The full PR pipeline exposed two unrelated discovery regression failures inherited
from the updated base branch: seed resolution still used IPv4-only lookup and
whitespace-only hostnames were not rejected. The shared implementation has now
been corrected on `master` (commit
`18288edcd67132865dd3cdb311c80937ac097cd8`). This documentation update
synchronizes this stacked PR head so the full CI pipeline can validate against
the corrected base. No Temporal Graph algorithm or benchmark workload was
changed by this follow-up.


## Discovery CI follow-up — 2026-12-10

The full CI run identified a shared-base discovery defect: `resolve_host`
queried only AF_INET and accepted whitespace-only hostnames, while the
discovery caller passed an optional resolver directly and failed strict typing.
The shared implementation was corrected on master in commit
`cd6dc7822d4563dcab55ffec161e7f5630fdd483`: AF_UNSPEC dual-stack lookup,
IP normalization/deduplication, empty-host rejection, and a non-optional
resolver adapter passed through redirect handling. This documentation-only
commit synchronizes the stacked PR head; no Temporal Graph algorithm or
benchmark workload was changed.


CI revalidation trigger: the shared resolver correction is now on master; rerun the complete matrix against the updated base before merge.


CI follow-up: Ruff formatting on the shared dual-stack resolver regression test was corrected on master in commit `8d1690eed6fa9b19b9888c7338d5f54daaf8aa9f`. Re-run the full PR matrix against the updated base.


CI follow-up: trigger a fresh validation run after the shared resolver Ruff formatting correction on master (commit `8d1690eed6fa9b19b9888c7338d5f54daaf8aa9f`). This commit changes documentation only; no Temporal algorithm or benchmark inputs were modified.
