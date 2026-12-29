"""Run-local review of experimental NET-02 results. No operational alert writer.

Offline entry points acquire the existing server writer lock. The running server
already owns that lock and passes it as ``writer``. The caller must supply the
authorized workspace/run and its N02 bundle, as for NET-01/02.
One immutable review per run; use a new run to evaluate changed settings.
"""
from collections import OrderedDict
from contextlib import contextmanager
from dataclasses import asdict
from hashlib import sha256
from ipaddress import ip_network
import json
import os
import stat
from uuid import uuid4

from ml.detection.network_rules import login_port_burst, packet_window, stealth_scan
from ml.detection.network_rules.evidence import canonical_ip
from . import network_detection as detection
from .network_observations import _directory, _file
from .persistence import WorkspaceLock
from .schema import digest, encode

_FILENAME = "network-review-v1.json"
_MAX_BYTES = 256 * 1024 * 1024

_RESERVED_V4 = (ip_network("0.0.0.0/8"), ip_network("240.0.0.0/4"))


def _packet_key(rule, row):
    """Return group and counting unit for an eligible retained v1 packet."""
    if rule == "N04":
        return (None, row.destination.ip, row.protocol), row.evidence_refs[0]
    if rule in ("SYN_FLOOD", "STEALTH_SCAN", "LOGIN_PORT_BURST"):
        return _tcp_key(rule, row)
    if row.protocol == "TCP" and row.tcp_flags & 0x17 != 2:
        return None
    if rule == "N03":
        return (row.source.ip, row.destination.ip, row.protocol), row.destination.port
    dst = canonical_ip(row.destination.ip)
    if dst.is_multicast or dst.is_unspecified or any(dst in net for net in _RESERVED_V4):
        return None
    return (row.source.ip, None, row.protocol), row.destination.ip


def _tcp_key(rule, row):
    """TCP-only rules. The flag sets and ports are the rules' own published constants."""
    if row.protocol != "TCP":
        return None
    pair = (row.source.ip, row.destination.ip, "TCP")
    if rule == "STEALTH_SCAN":
        return (pair, row.destination.port) if row.tcp_flags & stealth_scan.FLAGS in stealth_scan.PROBES else None
    if row.tcp_flags & packet_window.SYN_ONLY != packet_window.SYN:
        return None
    if rule == "SYN_FLOOD":
        return (None, row.destination.ip, "TCP"), row.evidence_refs[0]
    return (pair, row.evidence_refs[0]) if row.destination.port in login_port_burst.PORTS else None


def _crossings(rule, threshold, rows):
    """Prove first crossings and coverage independently from the evaluator output."""
    windows, crossed = {}, {}
    evaluated = 0
    for row in rows:
        key = _packet_key(rule, row)
        if key is None:
            continue
        group, unit = key
        evaluated += 1
        if group in crossed:
            continue
        window = windows.setdefault(group, OrderedDict())
        cutoff = row.timestamp_ns - threshold.window_ns
        while window and next(iter(window.values())).timestamp_ns < cutoff:
            window.popitem(last=False)
        window[unit] = row
        window.move_to_end(unit)
        if len(window) == threshold.value:
            refs = tuple(item.evidence_refs[0] for item in window.values())
            crossed[group] = (group, (cutoff, row.timestamp_ns, refs))
            del windows[group]
    return evaluated, crossed


def _expected(rule, threshold, rows, exclusions):
    total = len(rows) + sum(exclusions.values())
    if threshold is None:
        return "disabled", 0, total, {}
    if not rows:
        unsupported = total and set(exclusions) <= {"unsupported", "fragmented"}
        return "unsupported" if unsupported else "insufficient_evidence", 0, total, {}
    if rule == "CONNECTION_RATE":
        status = "insufficient_evidence" if any(row.protocol == "TCP" for row in rows) else "unsupported"
        return status, 0, total, {}
    count, crossings = _crossings(rule, threshold, rows)
    status = "evaluated" if count == total else "partial" if count else "insufficient_evidence"
    return status, count, total - count, crossings


def _validated_facts(candidate, rule, threshold, capture_id, crossings):
    src, dst = candidate.source, candidate.destination
    group = (src.ip if src else None, dst.ip if dst else None, candidate.protocol)
    witness = (candidate.window_start_ns, candidate.window_end_ns, candidate.evidence_refs)
    retained = crossings.pop(group, None)
    if (retained is None or retained[1] != witness
            or any(type(v) is not int for v in (candidate.window_start_ns, candidate.window_end_ns,
                                                 candidate.observed_value))
            or (src and src.port is not None) or (dst and dst.port is not None)
            or candidate.rule_id != rule or candidate.rule_version != "1"
            or candidate.detection_type != detection._RULES[rule].detection_type
            or candidate.capture_id != capture_id or candidate.threshold != threshold
            or candidate.observed_value != threshold.value
            or candidate.schema_version != "network-candidate-v1"
            or candidate.status != "NEEDS_REVIEW" or candidate.severity is not None
            or not candidate.limitations):
        raise ValueError("Candidate differs from the first retained evidence crossing")
    # Persist a closed set of verified facts. Evaluator prose is outside the
    # packet evidence contract and must never supply a review claim or identity.
    units = {"N04": "packets", "N03": "distinct destination ports",
             "HOST_SWEEP": "distinct destination hosts",
             "SYN_FLOOD": "connection requests",
             "STEALTH_SCAN": "distinct destination ports probed with NULL, FIN-only or Xmas packets",
             "LOGIN_PORT_BURST": "connection requests to remote-login ports (22, 23, 3389)"}
    (source_ip, destination_ip, protocol), (start_ns, end_ns, refs) = retained
    return dict(schema_version="network-candidate-v1", rule_id=rule, rule_version="1",
                detection_type=detection._RULES[rule].detection_type, capture_id=capture_id,
                source=dict(ip=source_ip, port=None) if source_ip is not None else None,
                destination=dict(ip=destination_ip, port=None) if destination_ip is not None else None,
                protocol=protocol, window_start_ns=start_ns, window_end_ns=end_ns,
                observed_value=threshold.value,
                threshold=asdict(threshold), evidence_refs=refs,
                explanation=f"Observed {threshold.value} {units[rule]} in the "
                            f"{protocol} group within {threshold.window_ns} ns.",
                limitations=("Packet evidence alone cannot establish intent, connection success "
                             "or service disruption. Analyst review is required.",),
                status="NEEDS_REVIEW", severity=None)


def _review(workspace, run_id, bundle, config):
    run = detection.execute(workspace, run_id, bundle=bundle, config=config)
    # Snapshot exactly the configuration consumed by NET-02, including disabled rules.
    configuration = json.loads(encode(config))
    if digest(configuration) != run.config.config_id:
        raise ValueError("Configuration provenance mismatch")
    identity = dict(run_id=run_id, capture_id=run.batch.capture_id, config_id=run.config.config_id)
    rows = sorted(run.batch.observations, key=lambda row: (row.timestamp_ns, row.observation_id))
    outcomes = {}
    for name, result in run.outcomes.items():
        threshold = run.config.rules[name]
        status, count, excluded, crossings = _expected(name, threshold, rows, run.batch.exclusions)
        if ((result.status, result.evaluated_count, result.excluded_count) != (status, count, excluded)
                or len(result.candidates) != len(crossings)):
            raise ValueError(f"Inconsistent {name} coverage or crossing count")
        candidates = []
        for candidate in result.candidates:
            facts = _validated_facts(candidate, name, threshold, run.batch.capture_id, crossings)
            facts["review_id"] = "network-review:" + digest([identity, facts])
            candidates.append(facts)
        candidates.sort(key=lambda item: item["review_id"])
        notes = []
        if threshold and name == "CONNECTION_RATE":
            notes.append("Packet evidence cannot establish confirmed connection starts.")
        if threshold and excluded:
            notes.append("The excluded records did not contribute to this rule.")
        outcomes[name] = dict(status=status, evaluated_count=count,
                              excluded_count=excluded, limitations=notes,
                              candidates=candidates)
    return dict(schema_version="network-review-v1", **identity, configuration=configuration,
                records_sha256=digest(bundle), timestamp_resolution_ns=run.batch.timestamp_resolution_ns,
                exclusions=dict(run.batch.exclusions), outcomes=outcomes)


def _publish_locked(run, data):
    # The private run directory and workspace writer lock serialize the preceding
    # absence check with this rename. Both names are relative to the pinned run.
    temporary = ".network-review-" + uuid4().hex
    fd = os.open(temporary, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600, dir_fd=run)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.rename(temporary, _FILENAME, src_dir_fd=run, dst_dir_fd=run)
    finally:
        try:
            os.unlink(temporary, dir_fd=run)
        except FileNotFoundError:
            pass


@contextmanager
def _serialized(workspace, writer):
    """Hold the workspace writer lock, or prove that the caller already holds it.

    The lock is per open file: a second one taken by the process that runs the
    server is refused. The server therefore passes the lock it owns.
    """
    if writer is None:
        with WorkspaceLock(workspace):
            yield
        return
    try:
        if not isinstance(writer, WorkspaceLock) or writer.descriptor is None:
            raise ValueError
        held, root = os.fstat(writer._maintenance), os.stat(workspace, follow_symlinks=False)
    except (OSError, TypeError, ValueError):
        raise ValueError("Workspace writer lock is not held") from None
    if (held.st_dev, held.st_ino) != (root.st_dev, root.st_ino):
        raise ValueError("Writer lock belongs to another workspace")
    yield


def _access(workspace, run_id, bundle, config, *, create, writer=None):
    with _serialized(workspace, writer):
        record = _review(workspace, run_id, bundle, config)
        data = encode(record)
        with _directory(workspace) as root, _directory(run_id, root) as run:
            info = os.fstat(run)
            if info.st_uid != os.geteuid() or info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
                raise ValueError("Unsafe run directory")
            try:
                with _file(run, _FILENAME, len(data)) as stream:
                    if stream.read(len(data) + 1) != data:
                        raise ValueError("Stored network review differs from retained evidence or settings")
            except FileNotFoundError:
                if not create:
                    raise
                _publish_locked(run, data)
            os.fsync(run)  # A retry also completes a previously interrupted directory sync.
    return json.loads(data)


def fingerprint(workspace, run_id):
    """SHA-256 of the stored review bytes, opened as strictly as ``load`` opens them.

    The same retained evidence, settings and stored bytes always replay to the same
    result. A caller that keeps the review it last verified can use this to tell
    whether a new replay is needed. It proves nothing by itself.
    """
    detection.network_observations._scope(workspace, run_id)
    checksum = sha256()
    with _directory(workspace) as root, _directory(run_id, root) as run, _file(run, _FILENAME, _MAX_BYTES) as stream:
        for block in iter(lambda: stream.read(1 << 20), b""):
            checksum.update(block)
    return checksum.hexdigest()


def publish(workspace, run_id, *, bundle, config, writer=None):
    """Validate the full run and durably publish or verify its identical review."""
    return _access(workspace, run_id, bundle, config, create=True, writer=writer)


def load(workspace, run_id, *, bundle, config, writer=None):
    """Replay from original retained evidence and verify the complete stored bytes."""
    return _access(workspace, run_id, bundle, config, create=False, writer=writer)
