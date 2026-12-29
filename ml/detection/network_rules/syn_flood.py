"""SYN_FLOOD: many TCP connection requests toward one destination in a short time."""
from . import packet_window


def evaluate(observations, *, min_requests, window_ns):
    """Count connection requests (SYN without ACK, RST or FIN) per destination address."""
    return packet_window.evaluate(
        observations, rule_id="SYN_FLOOD", detection_type="syn_flood",
        metric="connection_request_count", unit="packets", minimum=min_requests, window_ns=window_ns,
        select=lambda row: (False, True, None) if packet_window.connection_request(row) else None,
        explanation="Observed {count} TCP connection requests directed toward one destination in the window.",
        limitations=("Connection requests alone cannot establish service disruption or intent.",
                     "A busy service or a retrying client can also qualify. Source addresses may be forged."))
