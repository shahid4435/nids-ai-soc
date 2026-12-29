"""LOGIN_PORT_BURST: repeated connection requests from one source to a remote-login port."""
from . import packet_window

PORTS = (22, 23, 3389)  # SSH, Telnet and Remote Desktop.


def evaluate(observations, *, min_requests, window_ns):
    """Count connection requests to SSH, Telnet or Remote Desktop ports per address pair."""
    return packet_window.evaluate(
        observations, rule_id="LOGIN_PORT_BURST", detection_type="login_port_burst",
        metric="login_port_request_count", unit="packets", minimum=min_requests, window_ns=window_ns,
        select=lambda row: (True, True, None)
        if packet_window.connection_request(row) and row.destination.port in PORTS else None,
        explanation="Observed {count} TCP connection requests to remote-login ports (22, 23, 3389) in the window.",
        limitations=("The sign-in exchange is not read, so neither a failed nor a successful sign-in is established.",
                     "Automation, monitoring and reconnecting clients can also qualify."))
