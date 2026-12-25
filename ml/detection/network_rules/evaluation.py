"""T10 synthetic evaluation. Prints deterministic JSON without writing files."""
import json

from . import connection_rate, dos_like, host_sweep, port_scan
from .evidence import canonical_ip
from .tests.evaluation_cases import batches
from .tests.fixtures import require_synthetic

# Frozen design v1, chosen before execution. No selection from measured scores.
SETTINGS = {
    "N03": (port_scan.evaluate, "min_ports", 4),
    "N04": (dos_like.evaluate, "min_packets", 8),
    "HOST_SWEEP": (host_sweep.evaluate, "min_hosts", 5),
    "CONNECTION_RATE": (connection_rate.evaluate, "min_connections", 4),
}
SECOND = 1_000_000_000


def ratio(n, d):
    return n / d if d else None


def summarize(records):
    matrix = dict(tp=0, tn=0, fp=0, fn=0)
    errors = {"fp": [], "fn": []}
    excluded = {}
    for row in records:
        if row["status"] != "evaluated":
            excluded[row["id"]] = [row["status"], row["reason"]]
            continue
        if row["positive"]:
            kind = "tp" if row["candidate"] else "fn"
        else:
            kind = "fp" if row["candidate"] else "tn"
        matrix[kind] += 1
        if kind in errors:
            errors[kind].append(row["id"])
    tp, tn, fp, fn = (matrix[k] for k in ("tp", "tn", "fp", "fn"))
    n = sum(matrix.values())
    positives = sum(row["positive"] for row in records)
    return dict(positive=positives, benign=len(records)-positives, evaluated=n,
                excluded=excluded, coverage=ratio(n, len(records)),
                matrix=matrix, errors=errors, precision=ratio(tp, tp+fp),
                recall=ratio(tp, tp+fn), specificity=ratio(tn, tn+fp),
                fpr=ratio(fp, tn+fp), fnr=ratio(fn, tp+fn),
                accuracy=ratio(tp+tn, n), f1=ratio(2*tp, 2*tp+fp+fn))


def group(rule, row):
    source = None if rule == "N04" else str(canonical_ip(row.source.ip))
    destination = (
        str(canonical_ip(row.destination.ip))
        if rule in ("N03", "N04") else None
    )
    return row.capture_id, row.protocol, source, destination


def score_batch(rule, units, minimum, window_ns):
    detector, parameter, _ = SETTINGS[rule]
    records = {}
    rows = []
    for unit in units:
        require_synthetic(unit.rows)
        keys = {group(rule, row) for row in unit.rows}
        if len(keys) != 1 or keys.intersection(records):
            raise ValueError("Expected one unique labeled group per unit")
        records[keys.pop()] = unit
        rows.extend(unit.rows)
    result = detector(rows, **{parameter: minimum}, window_ns=window_ns)
    # A pooled status cannot establish coverage for an excluded subgroup.
    if len(units) > 1 and (result.status != "evaluated" or result.excluded_count):
        raise ValueError("Mixed groups need complete coverage")
    matched = {}
    for finding in result.candidates:
        key = group(rule, finding)
        if finding.rule_id != rule or key not in records or finding.severity is not None:
            raise ValueError("Unexpected candidate")
        original = {ref for r in records[key].rows for ref in r.evidence_refs}
        if not set(finding.evidence_refs) <= original:
            raise ValueError("Evidence outside labeled group")
        matched.setdefault(key, finding)
    output = []
    for key, unit in records.items():
        finding = matched.get(key)
        reason = unit.reason or "; ".join(result.limitations) or result.status
        output.append(dict(id=unit.name, positive=unit.suspicious, group=key,
                           status=result.status, candidate=finding is not None,
                           reason=reason if result.status != "evaluated" else None,
                           evidence=finding.evidence_refs if finding else ()))
    return output


def measure(rule, split, minimum, window_ns):
    records = [row for batch in batches(rule, split)
               for row in score_batch(rule, batch, minimum, window_ns)]
    return dict(config={SETTINGS[rule][1]: minimum, "window_ns": window_ns},
                summary=summarize(records), outcomes=records)


def report():
    results = {}
    for rule, (_, _, n) in SETTINGS.items():
        grid = [(n-1, SECOND), (n, SECOND), (n+1, SECOND),
                (n, SECOND//2), (n, SECOND*2)]
        results[rule] = dict(explore=[measure(rule, "explore", m, w) for m, w in grid],
                             held=measure(rule, "held", n, SECOND))
    return results


if __name__ == "__main__":
    print(json.dumps(report(), sort_keys=True, allow_nan=False))
