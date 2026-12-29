"""Shared first-crossing evaluation for rules that count eligible TCP packets in a window.

A rule supplies three things: which packets are eligible, how they are grouped and
what is counted. The pipeline replays every crossing independently (NET-03) before
any result is kept, so this module is never the only proof of a finding.
"""
from collections import OrderedDict

from .contracts import Candidate, Endpoint, EvaluationResult, Threshold
from .evidence import canonical_ip, packet_identity
from .validation import prepare

SYN_ONLY = 0x17  # Mask of FIN, SYN, RST and ACK. A connection request has SYN alone.
SYN = 0x02


def connection_request(row):
    """True for a TCP packet with SYN and without ACK, RST or FIN."""
    return row.tcp_flags & SYN_ONLY == SYN


def evaluate(observations, *, rule_id, detection_type, metric, unit, minimum, window_ns,
             select, explanation, limitations, maximum=None):
    """Return the first inclusive crossing per group in one independent batch.

    ``select(row)`` returns None for an ineligible TCP packet. Otherwise it returns
    ``(group_by_source, group_by_destination, counted)``: the two booleans choose the
    grouping and ``counted`` is the value that must be distinct inside the window.
    Use ``counted=None`` to count the packets themselves.
    """
    try:
        threshold = Threshold(metric, unit, minimum, window_ns)
        if maximum is not None and minimum > maximum:
            raise ValueError(f"more than {maximum} {unit}")
    except ValueError as exc:
        return EvaluationResult("invalid_configuration", limitations=(str(exc),))

    batch = prepare(observations, observation_type="packet")
    if isinstance(batch, EvaluationResult):
        return batch
    captures, excluded = batch
    findings = []
    evaluated = missing = 0
    for rows in captures.values():
        seen = {}
        counted = set()
        windows = {}
        crossed = set()
        for row in rows:
            try:
                ref, _ = packet_identity(row, seen)
            except ValueError as exc:
                return EvaluationResult("invalid_input", limitations=(str(exc),))
            if ref is None or ref in counted or row.protocol != "TCP":
                excluded += 1
                continue
            if row.tcp_flags is None:
                missing += 1
                excluded += 1
                continue
            chosen = select(row)
            if chosen is None:
                excluded += 1
                continue
            by_source, by_destination, value = chosen
            counted.add(ref)
            evaluated += 1
            key = (str(canonical_ip(row.source.ip)) if by_source else None,
                   str(canonical_ip(row.destination.ip)) if by_destination else None)
            if key in crossed:
                continue

            # Last-visit order lets each counted value expire once, without losing a refresh.
            active = windows.setdefault(key, OrderedDict())
            cutoff = row.timestamp_ns - window_ns
            while active and next(iter(active.values())).timestamp_ns < cutoff:
                active.popitem(last=False)
            unit_key = ref if value is None else value
            active[unit_key] = row
            active.move_to_end(unit_key)
            if len(active) >= minimum:
                source, destination = key
                findings.append(Candidate(
                    rule_id=rule_id, rule_version="1", detection_type=detection_type,
                    capture_id=row.capture_id,
                    source=Endpoint(source) if source else None,
                    destination=Endpoint(destination) if destination else None,
                    protocol="TCP", window_start_ns=row.timestamp_ns - window_ns,
                    window_end_ns=row.timestamp_ns, observed_value=len(active), threshold=threshold,
                    evidence_refs=tuple(dict.fromkeys(r for item in active.values() for r in item.evidence_refs)),
                    explanation=explanation.format(count=len(active)), limitations=limitations))
                crossed.add(key)
                del windows[key]

    notes = ("TCP packets without flags were excluded.",) if missing else ()
    if excluded > missing:
        notes += ("Excluded duplicates, other protocols or packets that do not match this rule.",)
    if captures and not evaluated:
        return EvaluationResult("insufficient_evidence", excluded_count=excluded,
                                limitations=notes + ("No qualifying packet evidence.",))
    return EvaluationResult("evaluated", tuple(findings), evaluated, excluded, notes)
