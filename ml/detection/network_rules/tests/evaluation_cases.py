"""T10 design v1. Intent labels and workloads are independent of detector calls."""
from dataclasses import dataclass, replace

from ..contracts import Endpoint
from .fixtures import BASE_NS, connection_start, packet

# Event budgets for four different synthetic tasks, in rule order below.
RULES = ("N03", "N04", "HOST_SWEEP", "CONNECTION_RATE")
# (split, family, suspicious, counts by rule, gap in milliseconds, visibility)
DESIGN = (
    ("explore", "idle", False, (1, 2, 1, 1), 200, "full"),
    ("explore", "routine", False, (3, 6, 4, 2), 100, "full"),
    ("explore", "maintenance", False, (5, 10, 6, 5), 50, "full"),
    ("explore", "scheduled", False, (4, 8, 5, 4), 300, "full"),
    ("explore", "compact", True, (6, 12, 7, 6), 40, "full"),
    ("explore", "limited", True, (3, 7, 3, 3), 60, "full"),
    ("explore", "paced", True, (5, 10, 6, 5), 250, "full"),
    ("explore", "extended", True, (4, 9, 5, 4), 400, "full"),
    ("held", "workstation", False, (2, 3, 2, 1), 350, "full"),
    ("held", "authorized", False, (6, 14, 8, 6), 35, "full"),
    ("held", "refresh", False, (3, 7, 5, 4), 160, "full"),
    ("held", "burst", True, (7, 15, 8, 7), 45, "full"),
    ("held", "interrupted", True, (3, 5, 4, 2), 80, "full"),
    ("held", "spread", True, (6, 11, 6, 5), 280, "full"),
    ("held", "mixed-normal", False, (2, 9, 3, 3), 95, "full"),
    ("held", "mixed-suspect", True, (4, 8, 5, 4), 105, "full"),
    ("held", "gap", True, (4, 9, 6, 5), 75, "missing"),
    ("held", "outside", False, (2, 3, 2, 2), 100, "unsupported"),
)


@dataclass(frozen=True)
class Unit:
    name: str
    suspicious: bool
    rows: tuple
    reason: str


def build(rule, spec):
    _, family, label, counts, gap, visibility = spec
    mixed = family.startswith("mixed-")
    name = rule + "/" + family
    capture_label = "T10/" + (rule + "/mixed" if mixed else name)
    second = family == "mixed-suspect"
    reason = ""
    rows = []
    for i in range(counts[RULES.index(rule)]):
        ordinal = (100 if second else 0) + i + 1
        src = Endpoint("192.0.2.2" if second else "192.0.2.1", 41000+i)
        host = 10+i if rule == "HOST_SWEEP" else 2 if second else 1
        dst = Endpoint(f"198.51.100.{host}", 8000+i if rule == "N03" else 443)
        time = BASE_NS + i * gap * 1_000_000
        if rule == "CONNECTION_RATE" and visibility == "full":
            row = connection_start(ordinal, capture_label)
        else:
            row = packet(ordinal, label=capture_label)
        row = replace(row, source=src, destination=dst, timestamp_ns=time)
        if visibility == "unsupported":
            row = replace(row, protocol="ICMP", tcp_flags=None,
                          source=Endpoint(src.ip), destination=Endpoint(dst.ip))
            reason = "ICMP only"
        elif visibility == "missing":
            if rule == "CONNECTION_RATE":
                reason = "No explicit starts"
            else:
                row = replace(row, evidence_refs=("synthetic:context",))
                reason = "No packet ordinals"
        elif rule == "N04":
            row = replace(row, tcp_flags=0x18, packet_bytes=1400,
                          source=replace(src, port=41000))
        rows.append(row)
    return Unit(name, label, tuple(rows), reason)


def batches(rule, split):
    mixed = []
    for spec in DESIGN:
        if spec[0] == split:
            unit = build(rule, spec)
            if spec[1].startswith("mixed-"):
                mixed.append(unit)
            else:
                yield (unit,)
    if mixed:
        yield tuple(mixed)
