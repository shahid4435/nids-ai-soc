"""STEALTH_SCAN: probes with TCP flag sets that no ordinary connection uses."""
from . import packet_window

FLAGS = 0x3f  # FIN, SYN, RST, PSH, ACK and URG. ECN bits are ignored.
PROBES = (0x00, 0x01, 0x29)  # No flags (NULL), FIN alone, and FIN with PSH and URG (Xmas).


def unusual(row):
    return row.tcp_flags & FLAGS in PROBES


def evaluate(observations, *, min_ports, window_ns):
    """Count distinct destination ports probed with NULL, FIN-only or Xmas packets per address pair."""
    return packet_window.evaluate(
        observations, rule_id="STEALTH_SCAN", detection_type="stealth_scan",
        metric="distinct_probed_ports", unit="ports", minimum=min_ports, window_ns=window_ns, maximum=65536,
        select=lambda row: (True, True, row.destination.port) if unusual(row) else None,
        explanation="Observed NULL, FIN-only or Xmas TCP packets toward {count} distinct destination ports in the window.",
        limitations=("These flag sets are not used to open or close an ordinary connection, "
                     "but faulty or unusual network equipment can also send them.",
                     "Packet evidence cannot establish intent or whether any port answered."))
