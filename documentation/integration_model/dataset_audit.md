# Integration Random Forest dataset audit

**Decision: no suitable labelled, reproducible PCAP-derived training dataset is present. Training must not start.**

Best available label source: the eight CICIDS2017-derived flow CSVs, **PARTIALLY SUITABLE** only after recovering a matching packet/label/extractor chain. Local packet fixtures are useful for engineering but are not independently attack-labelled model data.

This is a local, read-only audit. No training, new labels, extractor changes, downloads or historical experiment reruns were performed. Full paths, SHA-256 hashes, complete schemas, per-file distributions and every candidate assessment are in [dataset_audit.json](dataset_audit.json).

## Inventory and actual labels

Eight raw labelled CSVs contain **2,830,743 rows**, 78 features plus `Label`, with 15 supplied label values. Counts below are before historical cleaning. The ZIP contains byte-identical copies of these eight files; it is not an additional dataset. No original CICIDS packet captures are included.

| Raw CSV (under `ml/data/raw/MachineLearningCVE/`) | Rows | Supplied labels and counts |
|---|---:|---|
| Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv | 225745 | BENIGN: 97718, DDoS: 128027 |
| Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv | 286467 | BENIGN: 127537, PortScan: 158930 |
| Friday-WorkingHours-Morning.pcap_ISCX.csv | 191033 | BENIGN: 189067, Bot: 1966 |
| Monday-WorkingHours.pcap_ISCX.csv | 529918 | BENIGN: 529918 |
| Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv | 288602 | BENIGN: 288566, Infiltration: 36 |
| Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv | 170366 | BENIGN: 168186, Web Attack � Brute Force: 1507, Web Attack � XSS: 652, Web Attack � Sql Injection: 21 |
| Tuesday-WorkingHours.pcap_ISCX.csv | 445909 | BENIGN: 432074, FTP-Patator: 7938, SSH-Patator: 5897 |
| Wednesday-workingHours.pcap_ISCX.csv | 692703 | BENIGN: 440031, DoS slowloris: 5796, DoS Slowhttptest: 5499, DoS Hulk: 231073, DoS GoldenEye: 10293, Heartbleed: 11 |

The Web Attack labels contain stored Unicode replacement characters; these are preserved rather than silently repaired. BENIGN totals **2,273,097**; other supplied classes total **557,646**. These are dataset-supplied annotations independent of project rules, but the repository lacks an official acquisition checksum/signature or independently verified packet-label manifest.

There are **20 PCAPs** (all distinct hashes): one 606-packet FTP fixture, thirteen localhost captures (1,792 packets / 76 observed sessions), and six synthetic reference fixtures (15 packets). No PCAPNG, NumPy split arrays or Parquet datasets were found. All 218 CSV files were counted and their headers inspected. Most are result/control tables, not labelled training flows.

## Candidate decisions

| Candidate | Status for the proposed integration model | Records and decisive blocker |
|---|---|---|
| Raw CICIDS2017 flow CSVs | PARTIALLY SUITABLE | 2,830,743 labelled flows; no original PCAP/row-label mapping or verified reproducible extractor. Best label source, not ready for real-network inference. |
| `ml/data/raw/MachineLearningCSV.zip` | PARTIALLY SUITABLE, same source | Eight members match local CSV SHA-256 values exactly; no additional captures/labels. Do not count it twice. |
| `ml/data/processed/network_traffic.csv` | UNSUITABLE as a separate integration dataset | 200,000 rows, 100,000 each of labels 0/1; historical balanced derivative, not independent integration data; original subtype/row mapping absent. |
| `data/pcap/bruteforce.pcap` + derived flow CSVs | UNSUITABLE | 606 packets / 30 flows; no independent maliciousness labels. A filename, rejection, port or rule alert is not a training label. |
| `ml/results/localhost_ftp/` | UNSUITABLE for model training | 13 captures / 76 sessions / seven scripted scenario types; expected authentication/rule behavior, not attack ground truth; loopback-only and repeated scripts. |
| Zeek logs and `zeek_connections.csv` | UNSUITABLE | 30 connection rows / 30 FTP-log rows; no labels, no pinned original Zeek generation/capture manifest. |
| Saved reference-core fixtures | UNSUITABLE | Six PCAPs / 15 packets; feature-counterexample ground truth only, not benign/attack classes. |
| Historical results / converted exports | UNSUITABLE | Metrics, predictions, unlabelled feature exports and diagnostic fingerprints; no independent new dataset. |

## Feature and extraction provenance

- **Raw and balanced benchmark:** the complete 78-name schema and declared unit map are in JSON, copied from the existing historical contract. Known duration/IAT/active/idle units are microseconds; rates are per second. Other native meanings, direction, packet populations, aggregation and edges are not packet-certified. No Flow ID, source IP or timestamp columns exist to join these rows to missing original packets. Destination Port is a feature, not a label.

- **Current FTP CSVs:** `cic_flows.csv` has 30 rows and 82 columns (six endpoint/protocol/time metadata fields plus 76 numeric exports). `model_features.csv` has 30 rows and 78 historical-looking columns, but no `Label`. `pcap_to_cic.py` associates the fixture/output path; no original immutable CSV capture/extractor manifest exists. Its legacy `convert_features.py` explicitly zero-fills missing fields and invalid values, so those values cannot be treated as recovered historical semantics. Checked conversion/semantic audits do not certify them either.

- **Python CICFlowMeter 0.5.0:** source is available and future raw features can be recomputed locally, but first-packet duplication, CWR/URG aliasing, singleton-IAT loss, header/length/std/subflow/active-idle differences and missing historical generator provenance block the 78-feature path. See [the final dispositions](../compatibility/DISPOSITIONS.md). Re-extracting raw packets cannot manufacture independent labels.

- **Zeek:** `conn.log` and `zeek_connections.csv` have 22 fields; `ftp.log` has 19. Typed log fields identify epoch/interval seconds, addresses/ports, counts/bytes and protocol state, not a model-label schema. `zeek_to_csv.py` only copies log fields. Tuples/times are consistent with the FTP fixture, but an immutable capture digest/version/configuration manifest is absent. Do not expose raw credentials from logs as features.

- **Localhost:** manifests record Scapy 2.7.0, pyftpdlib 2.2.0, scenario expectations, observed counters, rule hashes and PCAP digests; all 13 digest matches were verified. Two controls in the earliest run are marked failed; its intended ten successful sessions produced nine observed sessions. Later corrected controls do not retroactively repair earlier captures. No manifest maps all flow rows to authoritative malicious/benign classes.

## Splits, leakage and research reuse

`train_model.py` describes a stratified seed-42 80/20 split of the balanced 200k CSV (160k/40k); exact original fit indices/manifests are not stored. `prepare_data.py` describes cleaning, deduplication, binary mapping, balancing and shuffling; code correspondence is not proof of every original source-row identity.

Adaptive studies instead use Tuesday/Wednesday/Thursday-WebAttack old traffic and Friday DDoS/PortScan introductions, 100k old train, 20k old test, 10k reference and six 10k constructed windows. Grouped/acceptance-gate code adds exact-feature grouping and separate validation. Seeds 42–46 and schedules are code-defined; there are no saved per-capture labelled split arrays. Metrics/logs are not new train/test datasets.

The saved duplicate audit reports mean old-test exact-feature train overlap **6.834%**, **415.2** duplicate new-attack rows within streams and **326.6** rows repeating earlier windows. These historical numbers were read unchanged, not recomputed. Exact-feature groups do not eliminate shared sessions/hosts, near duplicates, service/day shortcuts or capture-specific cues. Rare classes (Heartbleed 11, SQL injection 21, Infiltration 36) also limit robust isolated class evaluation.

The four-row `ml/results/grouped_policy_validation/seed_44/missed_group_labels.csv` is a fingerprint diagnostic, not input features or independent labels. One recorded fingerprint matches both BENIGN and DOS HULK source labels; a feature-only lookup is not an unambiguous packet-label join.

Raw benchmark CSVs can continue to support the **existing historical** sample-size/retraining experiments under their documented assumptions. They do not establish real chronological drift or representative network evaluation. The 200k subset lacks the complete source-label/multi-file structure; local PCAP/control/reference sets cannot supply the existing multi-attack labelled update streams. No historical study was rerun or redesigned for this audit.

## Historical separation and minimum prerequisite

`historical-rf-standalone-v1`, its contract/checksums, benchmark inputs, adaptive/grouped/retention/leakage/sample-size/acceptance outputs and reported results remain frozen. The best local candidate is already part of that historical source lineage, not independent new integration data. No integration dataset, model, split, threshold, label or versioned training result is created. Renaming a model would not establish extraction provenance.

Before any separate Random Forest training, obtain authorised independently annotated benign/attack PCAPs, an explicit packet/flow/session-to-label mapping (including benign failures and authorised tests), representative multiple captures, and a pinned, tested extractor shared by training and inference. Reserve capture/session groups for validation/final test; preserve original labels and data/extractor manifests. Alternatively recover the matching original benchmark PCAPs and generator/configuration plus trustworthy label mappings and demonstrate complete parity.

**Can training start now? No.** No current candidate supplies both trustworthy supervision and a validated, reproducible real-packet feature path. The current gate stays `pcap_unvalidated` / `compatibility_unvalidated`. Stop at this audit; do not force-fit the historical features or derive attack labels from protocol facts.

## Audit verification

Counts came from read-only chunked CSV scans and PCAP packet counts; ZIP members were hashed without extraction and matched to local files. Every CSV path/count/schema size and every capture digest is in the JSON inventory. Full feature lists/unit declarations are recorded for serious candidates; metadata-only labels and predictions are explicitly separated from supervised labels.

Relevant existing regressions and the before/after preservation hash check are recorded below after verification. No new test or production code is required for these documentation-only artifacts.

Verification completed: **47 inference/compatibility, 19 integration, 167 incident, 19 pipeline and 12 FTP tests passed**; session controls **17/17** and capture replay **7/7** passed. No tests were weakened or skipped. Before/after SHA-256 verification confirmed **all 683 pre-existing project files unchanged**, including historical datasets, RF/contract, source scripts, research outputs and reported results. Only this Markdown audit and its JSON companion were added. `git diff --check` passed. No model was trained.
