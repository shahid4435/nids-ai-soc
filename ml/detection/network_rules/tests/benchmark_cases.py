"""T11 paired workload design. Each 50 rows form five independent lanes."""
from dataclasses import replace
from random import Random

from ..contracts import Endpoint
from .fixtures import BASE_NS, capture, connection_start, evidence, packet

MINIMUM = 4
WINDOW = 1_000_000_000
SEED = 1101


def workload(rule, size, shuffled=False):
    if type(size) is not int or size < 50 or size % 50:
        raise ValueError("size must be a positive multiple of 50")
    if rule not in ("N03", "N04", "HOST_SWEEP", "CONNECTION_RATE"):
        raise ValueError("unknown rule")
    rows = []
    expected = {}
    for block in range(size // 50):
        # Separate first two blocks, then 20 blocks per capture. Reuse endpoint
        # and observation identities across captures to exercise isolation.
        label = f"T11-{block // 40}-{block % 2}"
        index = (block % 40) // 2
        base = index * 50
        for lane in range(5):
            start = BASE_NS + (index * 5 + lane) * 20 * WINDOW
            group = 1 + index * 9 + lane
            if lane in (0, 3):
                # First four usable ordinals, specified without evaluating a rule.
                offsets = (1, 2, 3, 4) if lane == 0 else (31, 33, 35, 37)
                if rule == "CONNECTION_RATE" and lane == 0:
                    # Unpadded start IDs tie-break lexically, including start:10.
                    offsets = sorted(range(1, 11), key=lambda k: str(base + k))[:4]
                expected[capture(label), f"192.0.2.{group}"] = tuple(
                    evidence(label, base + k) for k in offsets)
            base_in_batch = len(rows)
            for i in range(10):
                if lane == 2 and i >= 2:
                    # Alternate exact duplicates and aliases of two originals.
                    original = rows[base_in_batch + i % 2]
                    rows.append(original if i < 6 else replace(
                        original, observation_id=f"z:{base}:{i}"))
                    continue
                ordinal = base + lane * 10 + i + 1
                address = group + (i // 2 if lane == 4 else 0)
                endpoint = Endpoint(f"192.0.2.{address}", 41000+i)
                target = Endpoint(f"198.51.100.{i+1}", 443)
                if rule == "N04":
                    source, destination = target, endpoint
                else:
                    source = endpoint
                    destination = (Endpoint("198.51.100.1", 8000+i)
                                   if rule == "N03" else target)
                excluded = lane == 3 and i % 2
                if rule == "CONNECTION_RATE" and not excluded:
                    row = connection_start(ordinal, label)
                else:
                    row = packet(ordinal, label=label)
                if excluded and rule != "CONNECTION_RATE":
                    row = replace(row, protocol="ICMP", tcp_flags=None,
                                  source=Endpoint(source.ip), destination=Endpoint(destination.ip))
                    source, destination = row.source, row.destination
                gap = WINDOW + 1 if lane == 1 else 0 if lane == 0 else 1
                rows.append(replace(row, timestamp_ns=start + i * gap,
                                    source=source, destination=destination))
    rows.sort(key=lambda r: (r.capture_id, r.timestamp_ns, r.observation_id))
    if shuffled:
        Random(SEED).shuffle(rows)
    return rows, expected
