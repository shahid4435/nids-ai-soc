"""First distinct destination-host crossing per observed source and protocol."""
from collections import OrderedDict
from ipaddress import ip_address, ip_network

from .contracts import Candidate, Endpoint, EvaluationResult, Threshold
from .dos_like import _duplicate, _packet_ref
from .validation import prepare


_THIS_NETWORK = ip_network("0.0.0.0/8")
_RESERVED = ip_network("240.0.0.0/4")  # Includes the limited broadcast address.


def _address(value):
    address = ip_address(value)
    if address.version == 6 and address.ipv4_mapped is not None:
        return address.ipv4_mapped
    return address


def _eligible(row, dst):
    if dst.is_multicast or dst.is_unspecified or dst in _THIS_NETWORK or dst in _RESERVED:
        return False
    # Same opening SYN policy as N03: no ACK, RST or FIN.
    return row.protocol == "UDP" or (row.tcp_flags is not None and
                                     (row.tcp_flags & 0x17) == 0x02)


def _finding(row, src, active, threshold):
    refs = tuple(dict.fromkeys(ref for item in active.values() for ref in item.evidence_refs))
    direction = ("An opening SYN does not establish connection success."
                 if row.protocol == "TCP" else "UDP direction alone cannot establish initiation.")
    return Candidate(
        rule_id="HOST_SWEEP", rule_version="1", detection_type="host_sweep",
        capture_id=row.capture_id, source=Endpoint(str(src)), protocol=row.protocol,
        window_start_ns=row.timestamp_ns - threshold.window_ns,
        window_end_ns=row.timestamp_ns, observed_value=len(active), threshold=threshold,
        evidence_refs=refs,
        explanation=f"Observed {row.protocol} packets from {src} to {len(active)} distinct "
                    f"destination IP addresses within {threshold.window_ns} ns.",
        limitations=(direction, "Address diversity cannot establish intent or host reachability."),
    )


def evaluate(observations, *, min_hosts, window_ns):
    """Count distinct observed destination addresses using explicit experimental settings."""
    try:
        threshold = Threshold("distinct_destination_hosts", "hosts", min_hosts, window_ns)
    except ValueError as exc:
        return EvaluationResult("invalid_configuration", limitations=(str(exc),))

    batch = prepare(observations, observation_type="packet")
    if isinstance(batch, EvaluationResult):
        return batch
    captures, excluded = batch
    findings = []
    evaluated = 0
    for rows in captures.values():
        seen = {}
        counted = set()
        windows = {}
        crossed = set()
        for row in rows:
            dst = _address(row.destination.ip)
            # Validate every representation even after crossing. An alias with
            # missing flags must not hide a later, fully evidenced SYN.
            try:
                ref = _packet_ref(row)
                if ref is not None:
                    _duplicate(seen, ref, row, (dst, row.protocol))
            except ValueError as exc:
                return EvaluationResult("invalid_input", limitations=(str(exc),))
            if ref is None or ref in counted or not _eligible(row, dst):
                excluded += 1
                continue
            counted.add(ref)
            evaluated += 1
            src = _address(row.source.ip)
            key = (src, row.protocol)
            if key in crossed:
                continue

            # Last visit order makes the oldest current representative expire first.
            if key not in windows:
                windows[key] = OrderedDict()
            active = windows[key]
            cutoff = row.timestamp_ns - window_ns
            while active and next(iter(active.values())).timestamp_ns < cutoff:
                active.popitem(last=False)
            active[dst] = row
            active.move_to_end(dst)
            if len(active) >= min_hosts:
                findings.append(_finding(row, src, active, threshold))
                crossed.add(key)
                del windows[key]

    notes = ("Excluded duplicate, unsupported or ineligible observations.",) if excluded else ()
    if captures and not evaluated:
        return EvaluationResult("insufficient_evidence", excluded_count=excluded,
                                limitations=("No eligible packets with capture-linked evidence.",))
    return EvaluationResult("evaluated", tuple(findings), evaluated, excluded, notes)

