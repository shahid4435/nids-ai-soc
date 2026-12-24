"""N03: first observed destination-port diversity crossing per packet group."""
from collections import OrderedDict
from ipaddress import ip_address

from .contracts import Candidate, Endpoint, EvaluationResult, Threshold
from .validation import prepare


def _finding(row, key, active, threshold):
    src, dst, protocol = key
    refs = tuple(dict.fromkeys(ref for item in active.values() for ref in item.evidence_refs))
    direction = ("SYN observations cannot confirm initiation or connection success."
                 if protocol == "TCP" else "UDP observations may include replies.")
    return Candidate(
        rule_id="N03", rule_version="1", detection_type="port_scan",
        capture_id=row.capture_id, source=Endpoint(src), destination=Endpoint(dst),
        protocol=protocol, window_start_ns=row.timestamp_ns - threshold.window_ns,
        window_end_ns=row.timestamp_ns, observed_value=len(active), threshold=threshold,
        evidence_refs=refs,
        explanation=f"Observed {len(active)} distinct {protocol} destination ports in the window.",
        limitations=(direction, "Legitimate multi-service activity can also qualify."),
    )


def evaluate(observations, *, min_ports, window_ns):
    """Evaluate one independent batch. Parameters are experimental and required."""
    try:
        threshold = Threshold("distinct_destination_ports", "ports", min_ports, window_ns)
        if min_ports > 65536:
            raise ValueError("more than 65536 ports")
    except ValueError as exc:
        return EvaluationResult("invalid_configuration", limitations=(str(exc),))

    batch = prepare(observations, observation_type="packet")
    if isinstance(batch, EvaluationResult):
        return batch
    captures, excluded = batch
    findings = []
    evaluated = missing = 0
    for capture_id, rows in captures.items():
        seen = {}
        windows = {}
        crossed = set()
        for row in rows:
            # Prefer original packet identifiers over shared contextual references.
            packets = tuple(r for r in row.evidence_refs if "#packet=" in r)
            if any(r.split("#packet=", 1)[0] != capture_id for r in packets):
                return EvaluationResult("invalid_input", limitations=("Packet capture mismatch",))
            refs = packets or row.evidence_refs
            src = str(ip_address(row.source.ip))
            dst = str(ip_address(row.destination.ip))
            key = (src, dst, row.protocol)
            port = row.destination.port
            facts = (key, row.source.port, port, row.timestamp_ns, row.tcp_flags)
            duplicate = False
            for ref in refs:
                if ref in seen:
                    if seen[ref] != facts:
                        return EvaluationResult("invalid_input", limitations=("Conflicting packet evidence",))
                    duplicate = True
                seen[ref] = facts
            if duplicate:
                excluded += 1
                continue

            if row.protocol == "TCP":
                if row.tcp_flags is None:
                    missing += 1
                    excluded += 1
                    continue
                # Require SYN without ACK, RST or FIN. Other bits may accompany SYN.
                if (row.tcp_flags & 0x17) != 0x02:
                    excluded += 1
                    continue
            evaluated += 1
            if key in crossed:
                continue

            # Last-visit order lets each port expire once, without losing a refresh.
            active = windows.setdefault(key, OrderedDict())
            cutoff = row.timestamp_ns - window_ns
            while active and next(iter(active.values())).timestamp_ns < cutoff:
                active.popitem(last=False)
            active[port] = row
            active.move_to_end(port)
            if len(active) >= min_ports:
                findings.append(_finding(row, key, active, threshold))
                crossed.add(key)
                del windows[key]

    notes = ("TCP packets without flags were excluded.",) if missing else ()
    if excluded > missing:
        notes += ("Duplicate, unsupported or nonqualifying observations were excluded.",)
    if captures and not evaluated:
        return EvaluationResult("insufficient_evidence", excluded_count=excluded,
                                limitations=notes + ("No qualifying packet evidence.",))
    return EvaluationResult("evaluated", tuple(findings), evaluated, excluded, notes)

