# RiskScorer Batch Index — Performance Comparison
**Date:** 2026-12-07 · **HELIOS-NET PR:** [#136](https://github.com/Ismail-Benali/HELIOS-NET/pull/136) · **Languages:** العربية / Français / English

> One A/B comparison from a single GitHub Actions run, on one runner, with the same input payload and repetition policy. The speedup is specific to this workload and environment.

## Results

| Metric | Repeated single assessment (baseline) | Indexed batch assessment | Change |
|---|---:|---:|---:|
| Findings | 250 | 250 | Same workload |
| Median wall time | 6,417.300 ms | 51.512 ms | **124.58× faster** |
| p95 wall time | 6,436.160 ms | 51.517 ms | 99.20% lower |
| Median CPU time | 6,416.625 ms | 51.469 ms | 124.65× lower |
| Throughput | 38.96 findings/s | 4,853.24 findings/s | **124.58×** |
| Peak traced Python memory | 223,460 bytes | 227,733 bytes | +4,273 bytes (+1.91%) |

### Charts

**Median latency — lower is better (logarithmic scale)**

![RiskScorer median latency comparison](assets/performance/risk-scorer-batch-latency.svg)

**Throughput — higher is better (logarithmic scale)**

![RiskScorer throughput comparison](assets/performance/risk-scorer-batch-throughput.svg)

## العربية

### ماذا تغير؟

كان المسار السابق يعيد ترتيب قائمة الشذوذ كاملة ويفحصها لكل نتيجة على حدة. أصبح المسار الجماعي يبني فهرساً واحداً حسب (target, port, protocol)، ثم يستخرج المرشحين المطابقين لكل نتيجة فقط.

في حمل الاختبار نفسه، انخفض الزمن الوسيط من **6.417 ثانية** إلى **51.512 ميلي ثانية** لمعالجة 250 نتيجة. ارتفع المعدل من **38.96** إلى **4,853.24 نتيجة في الثانية**، أي تحسن مقاس قدره **124.58 مرة**. ارتفعت ذروة ذاكرة Python المتتبعة بنحو **4.17 KiB** فقط.

### ما الذي حافظنا عليه؟

- واجهة assess الحالية.
- ترتيب حتمي لعوامل الشذوذ.
- مطابقة دقيقة للهدف والمنفذ والبروتوكول بعد توحيد الصيغة.
- مراجع الأدلة ومعرّفات الشذوذ وإصدار التحليل.
- إزالة التكرار بحسب معرّف الشذوذ وبحسب (rule, evidence_refs).
- التحقق من الحقول والمدخلات المطابقة غير الصالحة.
- شكل مخرجات التقييمات القديمة عند عدم تمرير بيانات الشذوذ.

### حدود الاستنتاج

النتيجة تخص 250 نتيجة و250 ملاحظة شذوذ اصطناعية على GitHub Actions Linux، Python 3.12.16، و4 وحدات CPU. لا تمثل ضماناً لأداء الإنتاج أو لأحجام أخرى. كما أن baseline الحالي أبطأ من القياس التاريخي السابق؛ لذلك لا نقارن الأرقام المطلقة بين تشغيلات CI على صور مضيفين مختلفة. المقارنة الصحيحة هنا هي A/B داخل التشغيل نفسه.

## Français

### Qu'est-ce qui a changé ?

L'ancien chemin retriait et parcourait toute la liste des anomalies pour chaque résultat. Le nouveau chemin batch construit un index unique basé sur (target, port, protocol), puis ne traite que les candidats correspondant à chaque résultat.

Pour la même charge, la latence médiane passe de **6,417 s** à **51,512 ms** pour 250 résultats. Le débit passe de **38,96** à **4 853,24 résultats/s**, soit une amélioration mesurée de **124,58×**. Le pic de mémoire Python tracée augmente seulement d'environ **4,17 KiB**.

### Garanties préservées

- Compatibilité avec l'API assess existante.
- Ordre déterministe des facteurs d'anomalie.
- Correspondance stricte sur la cible, le port et le protocole normalisés.
- Références de preuves, identifiants d'anomalies et version d'analyse.
- Déduplication par identifiant et par paire (rule, evidence_refs).
- Validation des champs et rejet des données correspondantes invalides.
- Forme historique des résultats lorsqu'aucune donnée d'anomalie n'est fournie.

### Limites

Le résultat concerne 250 résultats et 250 observations d'anomalie synthétiques sur GitHub Actions Linux, Python 3.12.16 et 4 CPU. Il ne garantit pas les performances en production ni à d'autres échelles. Le baseline de cette exécution est plus lent que la mesure historique ; les temps absolus de runners différents ne doivent donc pas être comparés. La comparaison valide est l'A/B dans la même exécution.

## English

### What changed?

The previous path sorted and scanned the complete anomaly list for every finding. The batch path builds one index keyed by canonical (target, port, protocol) and evaluates only the candidates matching each finding.

Under the same workload, median latency fell from **6.417 s** to **51.512 ms** for 250 findings. Throughput increased from **38.96** to **4,853.24 findings/s**, a measured **124.58×** improvement. Peak traced Python memory increased by only about **4.17 KiB**.

### Preserved behavior

- Existing single-finding assess API.
- Deterministic anomaly-factor ordering.
- Exact matching on normalized target, port, and protocol.
- Evidence references, anomaly IDs, and analysis version provenance.
- Deduplication by anomaly ID and (rule, evidence_refs).
- Validation of required fields and rejection of malformed matching records.
- Legacy output shape when no anomaly payload is supplied.

### Limitations

This result covers 250 findings and 250 synthetic anomaly observations on a GitHub Actions Linux runner, Python 3.12.16, and 4 CPUs. It is not a production guarantee or a result for other workload sizes. The baseline in this run is slower than the historical measurement, so absolute timings from different runner images must not be compared. The valid comparison is the A/B pair measured in this same run.

## Reproducibility and provenance

| Property | Value |
|---|---|
| GitHub Actions run | [#47931698784](https://github.com/Ismail-Benali/HELIOS-NET/actions/runs/47931698784) |
| Tested source commit | 723818e5c30ad3061d5502704961c87167a883e6 |
| Runner | Linux 7.0.0-1020-azure x86_64, glibc 2.39 |
| Python | 3.12.16 |
| CPU count | 4 |
| Findings | 250 |
| Anomaly payload | 250 synthetic endpoint observations |
| Repetitions | 3 measured runs + 1 warm-up per case |
| Statistics | Median and nearest-rank p95 |
| Network | No DNS, sockets, probing, or external network I/O |
| Artifact | [helios-pipeline-benchmark](https://github.com/Ismail-Benali/HELIOS-NET/actions/runs/47931698784) |
| Artifact SHA-256 | b2799debd04d010e864b64ed4fec06de4cc220c800031926bf66cff7b0f72fe3 |

The complete JSON output, including all other pipeline cases and host metadata, is preserved at [risk-scorer-batch-comparison-2026-12-07.json](data/risk-scorer-batch-comparison-2026-12-07.json).

---

*Engineering measurement, not a universal performance claim. Re-run the A/B cases on the same runner and input profile when changing the scoring implementation.*
