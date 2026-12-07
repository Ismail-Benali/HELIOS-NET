# HELIOS-NET — Pipeline Performance & Reliability Report
**Benchmark date:** 2026-12-07 · **Revision:** 1.0 · **Languages:** العربية / Français / English

> One reproducible CI measurement, not a universal performance guarantee or a production-capacity claim.

## Executive summary

- Risk scoring is the dominant measured latency: 3,806.373 ms median for 250 findings (65.68 findings/s). It is the primary optimization candidate.
- SQLite monitoring persistence: 3,626.690 ms median for the complete eight-snapshot workload. This includes temporary database creation and the complete write path; it is not a pure per-write latency.
- Temporal recovery: 1,578.161 ms median to replay 4,000 asset observations from an existing durable ledger.
- Evidence correlation and behavioral anomaly analysis completed their 750-item workloads in 38.931 ms and 70.148 ms median.
- The bounded soak completed 6,000 observations while enforcing configured history and event-retention limits.

## 1. Results / النتائج / Résultats

| Workload / العملية / Opération | Items | Median wall (ms) | p95 wall (ms) | Throughput / s | Peak traced memory (MiB) |
|---|---:|---:|---:|---:|---:|
| Evidence correlation / ربط الأدلة / Corrélation des preuves | 750 | 38.931 | 39.066 | 19,264.68 | 0.98 |
| Behavioral anomaly analysis / تحليل الشذوذ السلوكي / Analyse des anomalies comportementales | 750 | 70.148 | 70.691 | 10,691.70 | 0.79 |
| Risk scoring + anomaly provenance / تقييم المخاطر ومصدر الشذوذ / Évaluation du risque et provenance | 250 | 3,806.373 | 3,809.339 | 65.68 | 0.21 |
| Temporal graph ingest / إدخال الرسم الزمني / Ingestion du graphe temporel | 4,000 | 779.300 | 824.515 | 5,132.81 | 3.48 |
| Bounded temporal soak / اختبار التحمل الزمني المحدود / Test d'endurance temporel borné | 6,000 | 1,291.874 | 1,302.152 | 4,644.42 | 5.12 |
| SQLite monitoring persistence / تخزين المراقبة / Persistance SQLite | 8 | 3,626.690 | 3,751.687 | 2.21 | 9.47 |
| Temporal graph recovery / استعادة الرسم الزمني / Récupération du graphe temporel | 4,000 | 1,578.161 | 1,592.423 | 2,534.60 | 17.79 |
| SQLite concurrent writers / كتابات SQLite المتزامنة / Écritures SQLite concurrentes | 8 commits | 164.252 | 184.242 | 48.71 | 0.46 |

Memory is converted from exact artifact bytes using 1 MiB = 1,048,576 bytes. Throughput units differ by workload.

### Visualisations / الرسوم / Graphiques

**Median wall-clock latency (logarithmic scale)**

![Median wall-clock latency](assets/performance/pipeline-latency.svg)

**Throughput (logarithmic scale)**

![Measured throughput](assets/performance/pipeline-throughput.svg)

**Peak Python traced memory (logarithmic scale)**

![Peak traced memory](assets/performance/pipeline-memory.svg)

## 2. العربية

### تفسير النتائج

يقيس الاختبار ثمانية أجزاء من خط المعالجة: ربط الأدلة، تحليل الشذوذ، تقييم المخاطر، إدخال الرسم الزمني، اختبار التحمل المحدود، التخزين الدائم، الاستعادة، والكتابة المتزامنة إلى SQLite.

أبرز نقطة تستحق التحسين هي RiskScorer: بلغ الوسيط نحو **3.81 ثانية** لمعالجة 250 نتيجة، أي **65.68 نتيجة/ثانية** في هذا الحمل الاصطناعي. تخزين SQLite استغرق نحو **3.63 ثانية** لعملية كاملة تشمل إنشاء قاعدة البيانات والـbaseline والفروقات ونقاط التحقق والإسقاطات الزمنية وسجل التدقيق؛ لا يمثل هذا زمن كتابة سجل واحد.

استعادة الرسم الزمني أعادت تشغيل 4,000 ملاحظة من سجل دائم موجود دون جمع بيانات جديدة. اختبار التحمل شغّل 12 دورة كاملة، مع حد أقصى قدره 8 سجلات تاريخية لكل subject و64 حدثاً محفوظاً. يثبت ذلك احترام الحدود في هذا السيناريو فقط، ولا يثبت تحملاً غير محدود المدة.

### الخطوات التالية

1. تحليل RiskScorer.assess() و_anomaly_factors، ثم دراسة فهرسة نتائج الشذوذ حسب (target, port, protocol) أو إضافة مسار batch.
2. الحفاظ على تطابق النتائج مع المسار الحالي، بما يشمل التحقق من المخطط، وترتيب النتائج الحتمي، ومنع التكرار، ومصدر الأدلة.
3. إضافة اختبارات تكافؤ واختبارات للمدخلات غير الصالحة، ثم إعادة تشغيل ملف القياس نفسه قبل اعتماد أي تحسن.
4. قياس أحجام أكبر (1,000 و5,000 و10,000 أصل) على البيئة نفسها قبل استخلاص استنتاجات حول قابلية التوسع.
5. تحليل تكلفة إسقاطات SQLite والتسلسل لاحقاً في تغيير مستقل، مع الحفاظ على الذرية وسلامة السجل.

### حدود القياس

هذه نتائج CI اصطناعية وغير متصلة بالشبكة. لا تمثل فحصاً حقيقياً أو إنتاجياً، ولا تشمل زمن بدء مفسر Python. الذاكرة هي ذروة tracemalloc في Python، وليست RSS للعملية ولا تشمل تخصيصات المكتبات الأصلية.

## 3. Français

### Interprétation

Le banc mesure huit étapes du pipeline : corrélation des preuves, analyse comportementale, évaluation du risque, ingestion temporelle, test d'endurance borné, persistance durable, récupération et écritures SQLite concurrentes.

Le principal candidat à l'optimisation est RiskScorer : la médiane atteint environ **3,81 s** pour 250 résultats, soit **65,68 résultats/s**, dans cette charge synthétique. La mesure SQLite (**3,63 s**) couvre le parcours complet : création de la base temporaire, baseline, différences, checkpoints, projections temporelles et journal d'audit. Ce n'est pas une latence d'écriture isolée.

La récupération rejoue 4 000 observations depuis un journal durable déjà constitué, sans nouvelle collecte. Le test d'endurance exécute 12 cycles avec un historique limité à 8 entrées par sujet et 64 événements conservés. Cela valide ces bornes dans ce scénario, pas une endurance illimitée.

### Prochaines étapes

1. Examiner RiskScorer.assess() et _anomaly_factors, puis évaluer un index des anomalies par (target, port, protocol) ou une API batch.
2. Préserver la parité exacte avec le comportement actuel : validation du schéma, ordre déterministe, déduplication et provenance des preuves.
3. Ajouter des tests d'équivalence et de charges malformées, puis rejouer le même profil avant d'accepter l'optimisation.
4. Mesurer des profils plus larges (1 000, 5 000 et 10 000 actifs) sur le même environnement avant toute conclusion sur le passage à l'échelle.
5. Étudier séparément le coût de sérialisation et des projections SQLite, sans compromettre l'atomicité ni l'intégrité du journal.

### Limites

Il s'agit d'une mesure CI synthétique, hors réseau. Elle ne représente ni un scan réel ni une capacité de production et exclut le démarrage de Python. La mémoire correspond au pic tracemalloc de Python, pas au RSS du processus ni aux allocations natives.

## 4. English

### Interpretation

The benchmark covers eight pipeline stages: evidence correlation, behavioral anomaly analysis, risk scoring, temporal graph ingestion, bounded soak, durable persistence, recovery, and concurrent SQLite writes.

RiskScorer is the clearest optimization target: median latency is approximately **3.81 s** for 250 findings, or **65.68 findings/s**, under this synthetic workload. The SQLite figure (**3.63 s**) covers the full persistence path: temporary database creation, baseline, diffs, checkpoints, temporal projections, and audit writes. It is not an isolated single-write latency.

Recovery replays 4,000 observations from an already populated durable ledger; it performs no new collection. The bounded soak runs 12 complete cycles while enforcing a maximum of 8 history entries per subject and 64 retained events. This validates those bounds for this scenario, not unlimited-duration operation.

### Recommended next steps

1. Inspect RiskScorer.assess() and _anomaly_factors; evaluate indexing anomaly candidates by (target, port, protocol) or introducing a batch assessment path.
2. Preserve exact parity with the existing path, including schema validation, deterministic ordering, duplicate suppression, and evidence provenance.
3. Add equivalence and malformed-input tests, then rerun the same benchmark profile before accepting the optimization.
4. Measure larger profiles (1,000, 5,000, and 10,000 assets) on the same environment before making scalability claims.
5. Investigate SQLite projection and serialization costs separately, preserving transaction atomicity and ledger integrity.

### Measurement limitations

These are synthetic, offline CI results. They are not live scanning results or production capacity claims, and they exclude Python interpreter startup. Memory is Python tracemalloc peak, not process RSS, and excludes native allocations. Absolute timings are environment-dependent; compare revisions on the same runner image.

## 5. Methodology and provenance

| Property | Recorded value |
|---|---|
| Workflow run | [GitHub Actions run #47927267853](https://github.com/Ismail-Benali/HELIOS-NET/actions/runs/47927267853) |
| Commit under test | [10ebf7670003c8d077dbb2bd146e897c39cf8ff1](https://github.com/Ismail-Benali/HELIOS-NET/commit/10ebf7670003c8d077dbb2bd146e897c39cf8ff1) |
| Runner platform | Linux 7.0.0-1018-aws x86_64, glibc 2.39 |
| CPU count | 4 |
| Python | 3.12.16 |
| Workload | 250 assets, 8 cycles, 4 concurrent writers |
| Repetitions | 3 measured runs per case, plus 1 untimed warm-up |
| Statistics | Median and nearest-rank p95 |
| Wall clock | time.perf_counter |
| CPU time | time.process_time |
| Memory | tracemalloc peak |
| Network | No DNS, sockets, port scans, or external network I/O |
| Fixture scope | example.test and 10.0.0.0/8 |
| Recovery database | 5,672,960 bytes |

### Reproducibility

Run the same representative profile locally:

~~~bash
python tools/bench_pipeline.py --assets 250 --cycles 8 --repeat 3 --json --output artifacts/pipeline-benchmark.json
~~~

For a larger stress profile:

~~~bash
python tools/bench_pipeline.py --assets 1000 --cycles 16 --repeat 7 --output artifacts/pipeline-benchmark.json
~~~

The CI measurement JSON snapshot is preserved in [pipeline-benchmark-2026-12-07.json](data/pipeline-benchmark-2026-12-07.json). The original Actions artifact is [helios-pipeline-benchmark](https://github.com/Ismail-Benali/HELIOS-NET/actions/runs/47927267853). GitHub Actions artifacts have a retention period and may expire, so the committed JSON file is the durable record.

**Artifact SHA-256:** 0e301fb73b17f26927d51e46f9d16d90dfe3947bda1dab2bf94c1651c4ea60e4

---

*Engineering record for HELIOS-NET. Update only with a new benchmark artifact, its runner metadata, and a clear comparison methodology.*
