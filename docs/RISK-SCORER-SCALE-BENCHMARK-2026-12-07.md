# RiskScorer Scale Benchmark — 2026-12-07

## العربية

### النتيجة

اختُبر مسار التقييم الفردي المتكرر مقابل المسار الجماعي المفهرس عند 1,000 و5,000 و10,000 Finding. تحقّق تطابق كامل في مخرجات `RiskAssessment` قبل بدء التوقيت في كل حجم.

| Findings | Anomalies | Baseline median | Batch median | p95 baseline / batch | Speedup | Throughput baseline / batch |
|---:|---:|---:|---:|---:|---:|---:|
| 1,000 | 250 | 2,452.919 ms | 16.195 ms | 2,468.611 / 16.762 ms | 151.46× | 407.68 / 61,747.32 findings/s |
| 5,000 | 250 | 12,386.762 ms | 68.260 ms | 12,405.970 / 74.741 ms | 181.46× | 403.66 / 73,249.85 findings/s |
| 10,000 | 250 | 24,504.534 ms | 143.642 ms | 24,506.338 / 149.124 ms | 170.59× | 408.09 / 69,617.67 findings/s |

انخفض زمن التنفيذ الوسيط بنسبة 99.34% و99.45% و99.41% على الترتيب. بقيت الزيادة في الذاكرة المقاسة واضحة: 642,551 B و3,007,623 B و6,047,399 B للمسار الجماعي، مقابل 97,093 B للمسار الأساسي. لذلك فإن التحسن الزمني يأتي مع كلفة ذاكرة أعلى في هذا الحمل، ويجب عدم إغفالها عند تصميم حدود الدفعات.

### منهجية وحدود القياس

- GitHub Actions Linux x86_64 Azure، Python 3.12.16، أربعة معالجات افتراضية.
- Warm-up واحد وثلاثة قياسات لكل مسار؛ أُبلغ عن median وnearest-rank p95.
- قيس peak traced memory في تشغيل منفصل باستخدام `tracemalloc` كي لا يشوّه زمن التنفيذ.
- ثُبّت عدد anomalies عند 250 في الأحجام الثلاثة للحد من كلفة baseline القديم؛ أول 250 Finding تطابق anomaly والباقي endpoints صحيحة بلا تطابق. هذا يقيس توسع عدد Findings عند cardinality ثابتة للشذوذ، ولا يثبت التوسع عند نمو Findings وAnomalies معاً.
- بيانات اصطناعية محلية على نطاق `.example.test` فقط. لا DNS ولا sockets ولا probing ولا طلبات خارجية.
- النتائج benchmark اصطناعي وليست ضماناً لأداء الإنتاج أو أحجام أكبر.

## Français

### Résultats

Le chemin historique `assess()` répété a été comparé au chemin groupé indexé `assess_all()` pour 1 000, 5 000 et 10 000 Findings. L'égalité complète des objets sérialisés `RiskAssessment` a été vérifiée avant chaque mesure.

| Findings | Anomalies | Médiane baseline | Médiane batch | p95 baseline / batch | Accélération | Débit baseline / batch |
|---:|---:|---:|---:|---:|---:|---:|
| 1 000 | 250 | 2 452,919 ms | 16,195 ms | 2 468,611 / 16,762 ms | 151,46× | 407,68 / 61 747,32 findings/s |
| 5 000 | 250 | 12 386,762 ms | 68,260 ms | 12 405,970 / 74,741 ms | 181,46× | 403,66 / 73 249,85 findings/s |
| 10 000 | 250 | 24 504,534 ms | 143,642 ms | 24 506,338 / 149,124 ms | 170,59× | 408,09 / 69 617,67 findings/s |

La latence médiane diminue de 99,34 %, 99,45 % et 99,41 %. En contrepartie, la mémoire tracée du chemin batch atteint 642 551 B, 3 007 623 B et 6 047 399 B, contre 97 093 B pour le baseline. Cette hausse doit être prise en compte dans la gestion de la taille des lots.

### Méthodologie et limites

- Runner GitHub Actions Linux x86_64 Azure, Python 3.12.16, 4 vCPU.
- Un warm-up et trois répétitions mesurées par chemin ; médiane et p95 nearest-rank.
- `tracemalloc` est exécuté séparément pour ne pas contaminer les mesures de latence et CPU.
- Le nombre d'anomalies est fixé à 250 pour les trois profils afin de limiter le coût du baseline historique. Les 250 premiers Findings correspondent à une anomalie ; les autres sont des endpoints valides sans correspondance. Le test mesure donc la croissance du nombre de Findings à cardinalité d'anomalies constante, pas la croissance simultanée des deux dimensions.
- Données synthétiques hors ligne sur `.example.test` ; aucun DNS, socket, probing ou accès réseau.
- Ces résultats synthétiques ne garantissent pas les performances en production ni au-delà de ces volumes.

## English

### Results

The repeated legacy `assess()` path was compared with indexed batch `assess_all()` at 1,000, 5,000 and 10,000 findings. Full serialized `RiskAssessment` parity was verified before timing each profile.

| Findings | Anomalies | Baseline median | Batch median | p95 baseline / batch | Speedup | Throughput baseline / batch |
|---:|---:|---:|---:|---:|---:|---:|
| 1,000 | 250 | 2,452.919 ms | 16.195 ms | 2,468.611 / 16.762 ms | 151.46× | 407.68 / 61,747.32 findings/s |
| 5,000 | 250 | 12,386.762 ms | 68.260 ms | 12,405.970 / 74.741 ms | 181.46× | 403.66 / 73,249.85 findings/s |
| 10,000 | 250 | 24,504.534 ms | 143.642 ms | 24,506.338 / 149.124 ms | 170.59× | 408.09 / 69,617.67 findings/s |

Median latency decreased by 99.34%, 99.45% and 99.41%, respectively. The batch path used more traced memory: 642,551 B, 3,007,623 B and 6,047,399 B, versus 97,093 B for the baseline. This memory trade-off must inform batch-size limits.

### Methodology and limitations

- GitHub Actions Linux x86_64 Azure runner, Python 3.12.16, 4 vCPUs.
- One warm-up and three measured repetitions per path; median and nearest-rank p95 reported.
- Peak traced memory was measured in a separate run with `tracemalloc` so it would not distort latency or CPU samples.
- Anomaly count was held at 250 for all profiles to bound the legacy baseline cost. The first 250 findings match one anomaly each; remaining findings are valid unmatched endpoints. This measures findings growth at fixed anomaly cardinality; it does not establish scaling when findings and anomalies grow together.
- Entirely synthetic offline data under `.example.test`; no DNS, sockets, probing or external requests.
- Synthetic benchmark results are not production guarantees and do not establish behavior beyond these tested sizes.

## Reproducibility

- Workflow: [RiskScorer Scale Benchmark run #47939331013](https://github.com/Ismail-Benali/HELIOS-NET/actions/runs/47939331013)
- Raw artifact: [helios-risk-scorer-scale](https://github.com/Ismail-Benali/HELIOS-NET/actions/runs/47939331013/artifacts/16113519154)
- Machine-readable copy: [risk-scorer-scale-benchmark-2026-12-07.json](data/risk-scorer-scale-benchmark-2026-12-07.json)
- Measurement commit: `054b2c66c52ca39614d34bae887cae5cf8ce9296`
