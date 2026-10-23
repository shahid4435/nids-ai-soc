# Historical PCAP → RF final semantic dispositions

**Result: PCAP inference is not scientifically permitted.** All 78 model-required
historical pairings have final status `unresolved`. No feature is certified
`compatible` or `resolved_with_verified_transform`. No executable PCAP→RF contract
or replacement model is created. Historical RF/model contracts and experiments
remain unchanged.

This is a bounded resolution attempt using the available repository, installed
Python CICFlowMeter 0.5.0, saved Java comparisons and controlled packet probes.
It does not pretend to recover an unidentified historical generator. The complete
[per-feature table](disposition-v1/report.md) and [JSON assessment](disposition-v1/report.json)
record every required name in model order, installed formula, units/multiplier,
direction/inclusion/edge limitations, prior evidence and final disposition.

## Trace through existing code and data

`prepare_data.py` cleans/samples already computed CICIDS2017 CSV columns;
`train_model.py` fits those columns. Neither identifies or implements the
historical packet generator. The historical contract pins the 78-column order,
model SHA-256 and native benchmark CSV, not all packet semantics. Current
`pcap_to_cic.py` uses installed Python CICFlowMeter; `zeek_to_csv.py` copies Zeek
connection-log columns and does not implement the missing 78 quantities.

The saved Java comparison pins revision
`98a5ebad0df579cc8b43eedd3421b3ae87699901`, but it is not established as the
generator of the training CSV. Its 13 features/six fixtures cannot certify all
78 historical columns. We retain its evidence without rerunning or changing it.

Existing benchmark CSVs/archive have labels but no paired original packets and
generator/configuration manifest. The FTP fixture/Zeek logs and localhost
controls validate protocol/rule behavior, not independent representative
flow-level maliciousness labels suitable for a separately validated model.
No labels are transferred from filenames, rule hits, ATT&CK candidates or review
decisions. No replacement model is justified from these resources.

## Disputed semantics and final disposition

All rows below remain **unresolved for historical model reuse**. The installed
behavior is reproducible; historical intended behavior cannot be established.

| Feature family | Required columns | Verified local evidence / unresolved historical prerequisite |
|---|---:|---|
| CWR versus forward URG | 1 | True CWR/no-CWR streams export identical dictionaries. `CWE Flag Count` maps to forward URG; no CSV transform recovers CWR. |
| Counts, flags, rates, direction, duration | 20 | Direct Flow includes one constructor packet; FlowSession includes it twice. A one-packet PCAP gives two packets/two SYNs. Real capture: 606 packets become 636 occurrences in 30 flows. Historical orientation, inclusion and termination remain unknown. |
| Packet lengths/statistics | 19 | Frame lengths 58+60 yield 118 bytes versus 10 TCP payload bytes. Population std is 1, while sample std for those same lengths is sqrt(2). Historical populations/denominators are not identified; a ddof formula or constant header subtraction is insufficient. |
| Inter-arrival statistics | 14 | Two packets two seconds apart export directional singleton total zero; empty/singleton get_statistics returns all zeros. Directional/flow sampling, edge conventions and historical ddof remain unknown. |
| Headers and minimum segment size | 4 | Two IPv4 headers sum to 40; TCP headers with options sum to 64 in the controlled fixture. TCP options cannot be recovered from exported IPv4 header totals. Duplicate-header alias does not establish the underlying meaning. |
| Subflows | 4 | Exported packet/byte totals copy whole-flow totals even with an ordered gap. Historical thresholds, subflow population/division and finalisation are missing. |
| Active/idle statistics | 8 | Ordered 16-second gaps leave exported active/idle values zero because latest time is updated before gap evaluation. Historical active/idle thresholds, segmentation and edge rules are unavailable. |
| Initial windows | 2 | An actual first TCP window of zero is overwritten by a later 4096-byte window because zero is an unset sentinel. Historical absent-direction/zero rules are unknown. |
| Bulk averages/rates | 6 | Installed stateful expressions are recorded; historical packet update order, thresholds, direction and bulk boundaries are not established. No independently certified bulk reference is supplied. |

The six bulk columns are `Fwd/Bwd Avg Bytes/Bulk`, `Fwd/Bwd Avg Packets/Bulk`,
and `Fwd/Bwd Avg Bulk Rate`; the window columns are
`Init_Win_bytes_forward/backward`. These eight were already explicitly labelled
unresolved by the previous audit and remain so. The previous audit's other labels
(`incompatible`, `transformable_units_only`, etc.) describe local/reference
evidence, not historical parity. The new three-way disposition does not erase or
weaken those demonstrated mismatches.

Seconds→microseconds scaling is arithmetically correct only for the same quantity
and packet population. The existing 23 conversions are preserved, and per-second
rates remain unscaled. A discarded singleton or idle gap remains zero after
scaling. Local duration/unit checks therefore do not certify an entire historical
feature, and no partial conversion is promoted to historical compatibility.

## Gate and integration

`ml.inference.compatibility.pcap_compatibility_status()` exposes the pinned
assessment version `historical-pcap-disposition-v1`, source/digest integrity,
historical model/schema versions, installed extractor version and unresolved
count. This is an assessment version, **not a PCAP feature-contract version**.

`require_pcap_inference_allowed()` rejects before model loading. The existing
inference profile check also invokes it before prediction on unvalidated sources.
There is no caller-supplied `validated` flag or list of labels that can open it.
Missing/tampered/stale assessment evidence fails closed. Native benchmark CSV
inference retains its existing strict names/order/dimensions/units/provenance/
missingness/finite-value checks and is explicitly benchmark-only; it does not
certify PCAP inference.

The offline integration summary now includes `ml_compatibility` with
`reason: compatibility_unvalidated`, `pcap_inference_allowed: false`, and
`feature_contract_version: null`; the existing pipeline/report status remains
`pcap_unvalidated`. No ML prediction or score is attached to incidents. The
integration runner's source identity changed, so use a fresh output directory;
old manifests are deliberately not silently reinterpreted.

PCAP inference can become allowed only in a separately reviewed implementation
after recovering the actual historical generator/dependencies/configuration,
validating all required features against paired reference PCAP outputs (including
direction, inclusion, units, empty/singleton, options, std, bulk/subflow and
active/idle/termination cases), and defining an executable pinned extractor/model
contract. If provenance remains unavailable, the alternative requires suitable
independently labelled PCAP data, isolated validation/test groups and a separately
versioned Random Forest trained with the same validated extractor. Neither
prerequisite is present; no new model, threshold/seed sweep or live capture is run.

## Reproduce

```bash
PYTHONDONTWRITEBYTECODE=1 venv/bin/python -B -m ml.preprocessing.resolve_feature_semantics --output /tmp/nids-semantic-disposition-new
PYTHONDONTWRITEBYTECODE=1 venv/bin/python -B -m unittest discover -s ml/inference -p 'test_*.py'
PYTHONDONTWRITEBYTECODE=1 venv/bin/python -B -m unittest discover -s ml/integration -p 'test_*.py'
```

The report command refuses an existing output directory. It reuses the old audit
read-only, adds 18 controlled probes, records source hashes and writes only its
new assessment directory. Probe success means reproducing documented local
behavior, including defects; it does not mean semantic parity. No historical
reports or datasets are overwritten. Frozen assessment asset and source hashes
are checked by the gate; future source changes require explicit reassessment.
