"""Capture-link checks and packet identity shared by independent rules."""
from ipaddress import ip_address
import re


def canonical_ip(value):
    address = ip_address(value)
    if address.version == 6 and address.ipv4_mapped is not None:
        return address.ipv4_mapped
    return address


def valid_link(capture_id, ref):
    # Opaque event/context IDs must be resolved by the evidence provider.
    prefix, marker, ordinal = ref.partition("#packet=")
    if marker:
        return prefix == capture_id and re.fullmatch("[1-9][0-9]*", ordinal) is not None
    if ref.startswith(("capture:sha256:", "synthetic:capture:sha256:")):
        return ref == capture_id
    return True


def packet_identity(row, seen):
    """Validate all copies, even those excluded by a rule or seen after crossing."""
    refs = set()
    for ref in row.evidence_refs:
        if not valid_link(row.capture_id, ref):
            raise ValueError("Invalid or foreign capture link")
        if "#packet=" in ref:
            refs.add(ref)
    if len(refs) > 1:
        raise ValueError("Ambiguous packet identity")
    if not refs:
        return None, False
    ref = refs.pop()
    key = (canonical_ip(row.destination.ip), row.protocol)
    # Optional measurements can be absent on one representation. Remember any
    # supplied values so later contradictions are still caught after crossing.
    facts = (key, row.timestamp_ns, canonical_ip(row.source.ip), row.source.port,
             row.destination.port)
    flags, size = row.tcp_flags, row.packet_bytes
    previous = seen.get(ref)
    if previous is not None:
        old, old_flags, old_size = previous
        if flags is None:
            flags = old_flags
        if size is None:
            size = old_size
        if (facts != old or (old_flags is not None and old_flags != flags)
                or (old_size is not None and old_size != size)):
            raise ValueError("Contradictory packet evidence")
    seen[ref] = facts, flags, size
    return ref, previous is not None
