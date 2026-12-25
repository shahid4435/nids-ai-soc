"""Packet observations from one authorized, retained N02 evidence store.

The caller supplies its trusted workspace, authorized run ID and already loaded
bundle under the existing workspace lock. Never use the bundle's original path.
No global cache, persistence, rule evaluation or connection inference.
"""
from collections import Counter
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from hashlib import sha256
from io import BytesIO
import os
import re
import stat
from struct import unpack_from
from types import MappingProxyType
from typing import Mapping

from ml.detection.network_rules.contracts import Endpoint, Observation
from ml.detection.network_rules.evidence import canonical_ip
from ml.detection.pcap_time import NS, iso_ns
from . import offline
from .schema import SCHEMA, digest, encode, validate


@dataclass(frozen=True)
class ObservationBatch:
    """Snapshot of eligible original ordinals. Excluded packets cannot resolve."""
    run_id: str
    capture_id: str
    timestamp_resolution_ns: int
    observations: tuple[Observation, ...]
    exclusions: Mapping[str, int]
    _scope: str = field(repr=False)
    _index: Mapping[str, Observation] = field(repr=False, compare=False)

    def resolve(self, ref, *, workspace, run_id):
        """Resolve a canonical packet reference only inside this authorized run."""
        if _scope(workspace, run_id) != self._scope or not isinstance(ref, str) or ref not in self._index:
            raise ValueError("Foreign or missing packet evidence")
        return self._index[ref]

    def verify(self, rows, *, workspace, run_id):
        """Reject aliases, repeats and any changed fact, including time precision."""
        if _scope(workspace, run_id) != self._scope or not isinstance(rows, (tuple, list)):
            raise ValueError("Invalid observation batch")
        seen = set()
        for row in rows:
            if not isinstance(row, Observation) or len(row.evidence_refs) != 1:
                raise ValueError("A single packet reference is required")
            ref, = row.evidence_refs
            if ref in seen or self._index.get(ref) != row:
                raise ValueError("Duplicate, missing or inconsistent observation")
            seen.add(ref)


def _scope(workspace, run_id):
    if not isinstance(run_id, str) or not re.fullmatch("[a-f0-9]{32}", run_id):
        raise ValueError("Invalid run ID")
    try:
        root = os.stat(workspace, follow_symlinks=False)
    except OSError:
        raise ValueError("Missing workspace") from None
    if not stat.S_ISDIR(root.st_mode):
        raise ValueError("Invalid workspace")
    return digest([root.st_dev, root.st_ino, run_id])


@contextmanager
def _directory(name, parent=None):
    fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
    try:
        yield fd
    finally:
        os.close(fd)


@contextmanager
def _file(directory, name, limit):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(name, flags, dir_fd=directory), "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > limit:
            raise ValueError("Invalid retained evidence file")
        yield stream


def _snapshot(directory, bundle):
    """Bind canonical v1 records and the exact bytes to be decoded to the manifest."""
    capture = bundle["capture"]
    with _file(directory, "capture.pcap", offline.MAX_CAPTURE_BYTES) as stream:
        raw = stream.read(offline.MAX_CAPTURE_BYTES + 1)
    if (len(raw) > offline.MAX_CAPTURE_BYTES or type(capture["size_bytes"]) is not int
            or capture["size_bytes"] != len(raw) or capture["stored_reference"] != "capture.pcap"
            or capture["sha256"] != sha256(raw).hexdigest()):
        raise ValueError("Retained capture mismatch")

    records = encode(bundle)
    with _file(directory, "records.json", len(records)) as stream:
        for start in range(0, len(records), 65536):
            if stream.read(65536) != records[start:start + 65536]:
                raise ValueError("Retained records mismatch")
        if stream.read(1):
            raise ValueError("Unexpected trailing records")
    manifest = encode(dict(schema_version=SCHEMA, capture_id=capture["capture_id"],
                           capture_sha256=capture["sha256"], records_sha256=sha256(records).hexdigest()))
    with _file(directory, "manifest.json", len(manifest)) as stream:
        if stream.read(len(manifest) + 1) != manifest:
            raise ValueError("Retained manifest mismatch")
    return raw


class _Excluded(Exception):
    """A framed record lacking a complete supported outer transport packet."""


def _need(data, length):
    if len(data) < length:
        raise _Excluded("incomplete")


def _network_layer(frame, link, endian):
    if link in (0, 108):  # NULL is host order, LOOP is network order.
        _need(frame, 4)
        family, = unpack_from(("!" if link == 108 else endian) + "I", frame)
        version = {2: 4, 10: 6, 24: 6, 28: 6, 30: 6}.get(family)
        offset = 4
    else:
        # Ethernet, Linux cooked v1 and v2. Only the outer protocol is authoritative.
        offset, field_offset = {1: (14, 12), 113: (16, 14), 276: (20, 0)}[link]
        _need(frame, offset)
        kind, = unpack_from("!H", frame, field_offset)
        for _ in range(2):
            if kind not in (0x8100, 0x88a8):
                break
            _need(frame, offset + 4)
            kind, = unpack_from("!H", frame, offset + 2)
            offset += 4
        version = {0x0800: 4, 0x86dd: 6}.get(kind)
    if version is None:
        raise _Excluded("unsupported")
    ip = memoryview(frame)[offset:]
    _need(ip, 1)
    if ip[0] >> 4 != version:
        raise _Excluded("malformed")
    return ip, version


def _decode(frame, link, endian):
    """Extract fixed header facts without decoding payload or following tunnels."""
    ip, version = _network_layer(frame, link, endian)
    if version == 4:
        _need(ip, 20)
        header = (ip[0] & 15) * 4
        length, _, fragment = unpack_from("!HHH", ip, 2)
        if header < 20 or length < header or fragment & 0x8000:
            raise _Excluded("malformed")
        if fragment & 0x3fff:  # MF or any nonzero fragment offset
            raise _Excluded("fragmented")
        protocol, src, dst = ip[9], ip[12:16], ip[16:20]
    else:
        _need(ip, 40)
        header = 40
        length = header + unpack_from("!H", ip, 4)[0]
        protocol, src, dst = ip[6], ip[8:24], ip[24:40]
        if protocol == 44:  # includes atomic fragments
            raise _Excluded("fragmented")
    _need(ip, length)
    transport = ip[header:length]  # link padding must never supply missing fields
    flags = sequence = payload_bytes = None
    if protocol == 6:
        _need(transport, 20)
        tcp_header = (transport[12] >> 4) * 4
        if tcp_header < 20 or tcp_header > len(transport):
            raise _Excluded("malformed")
        flags = ((transport[12] & 1) << 8) | transport[13]
        sequence, = unpack_from("!I", transport, 4)
        # N02 counts Scapy TCP payload bytes including any trailing link padding.
        payload_bytes = len(ip) - header - tcp_header
    elif protocol == 17:
        _need(transport, 8)
        if unpack_from("!H", transport, 4)[0] != len(transport):
            raise _Excluded("malformed")
    else:  # includes extension headers, IP-in-IP and control messages
        raise _Excluded("unsupported")
    sport, dport = unpack_from("!HH", transport)
    source = Endpoint(str(canonical_ip(bytes(src))), sport)
    destination = Endpoint(str(canonical_ip(bytes(dst))), dport)
    return source, destination, flags, sequence, payload_bytes


def _check_ftp(packet, row, sequence, payload_bytes, legacy):
    """The N02 packet table is a TCP/21 subset. Never use it to fill packet gaps."""
    def matches(record, endpoint):
        return (type(record["port"]) is int and record["port"] == endpoint.port
                and isinstance(record["ip"], str)
                and str(canonical_ip(record["ip"])) == endpoint.ip)

    if (packet["protocol"] != "TCP" or type(packet["flags"]) is not int
            or packet["flags"] != row.tcp_flags or type(packet["sequence"]) is not int
            or type(packet["payload_bytes"]) is not int or packet["payload_bytes"] != payload_bytes
            or packet["sequence"] != sequence or not matches(packet["source"], row.source)
            or not matches(packet["destination"], row.destination)):
        raise ValueError("Contradictory retained FTP packet")
    if legacy:
        # Original v1 used float seconds and datetime.isoformat(). Only reproduce
        # that projection for verification. Observations always use wire integers.
        seconds = row.timestamp_ns / NS
        digits = 6 if row.timestamp_resolution_ns == 1000 else 9
        whole, fraction = divmod(row.timestamp_ns, NS)
        valid = (packet["timestamp_epoch_seconds"], packet["timestamp"]) in (
            (repr(seconds), datetime.fromtimestamp(seconds, timezone.utc).isoformat()),
            (f"{whole}." + f"{fraction:09d}"[:digits], iso_ns(row.timestamp_ns, digits)))
    else:
        valid = packet["timestamp_epoch_ns"] == row.timestamp_ns
    if not valid:
        raise ValueError("Contradictory retained packet time")


def _extract(raw, bundle, run_id, scope):
    capture = bundle["capture"]
    identity = capture["capture_id"]
    stream = BytesIO(raw)
    endian, scale, snaplen, link = offline._pcap_header(stream)
    resolution = "nanoseconds" if scale == 1 else "microseconds"
    legacy = "timestamp_resolution" not in capture
    if not legacy and capture["timestamp_resolution"] != resolution:
        raise ValueError("Timestamp resolution disagrees with retained PCAP")

    packets = {packet["packet_index"]: packet for packet in bundle["packets"]}
    index, exclusions = {}, Counter()
    count = ftp_bytes = 0
    for count, (stamp, frame) in enumerate(offline._pcap_records(stream, endian, scale, snaplen), 1):
        packet = packets.get(count)
        try:
            source, destination, flags, sequence, payload_bytes = _decode(frame, link, endian)
        except _Excluded as exc:
            if packet is not None:
                raise ValueError("Cannot verify retained FTP packet") from exc
            exclusions[str(exc)] += 1
            continue
        ref = f"{identity}#packet={count}"
        row = Observation(capture_id=identity, observation_id=f"{scope}:{count:06d}",
                          observation_type="packet", evidence_refs=(ref,), timestamp_ns=stamp,
                          timestamp_resolution_ns=scale, source=source, destination=destination,
                          protocol="TCP" if flags is not None else "UDP", tcp_flags=flags,
                          packet_bytes=len(frame), direction_basis="packet_direction")
        ftp = flags is not None and ((source.port == 21) != (destination.port == 21))
        if ftp != (packet is not None):
            raise ValueError("Retained FTP packet coverage mismatch")
        if packet is not None:
            _check_ftp(packet, row, sequence, payload_bytes, legacy)
            ftp_bytes += payload_bytes
            if ftp_bytes > offline.MAX_FTP_PAYLOAD_BYTES:
                raise ValueError("Retained FTP bytes exceed offline limit")
        index[ref] = row

    stats = capture["packet_statistics"]
    for key, expected in (("packets_read", count), ("ftp_control_packets", len(packets))):
        value = stats.get(key, 0)
        if type(value) is not int or value != expected:
            raise ValueError("Retained packet count mismatch")
    return ObservationBatch(run_id, identity, scale, tuple(index.values()),
                            MappingProxyType(dict(exclusions)), scope, MappingProxyType(index))


def load_observations(workspace, run_id, *, bundle):
    """Build one immutable batch, or refuse the entire inconsistent evidence set."""
    try:
        if (not isinstance(bundle, dict) or "source_kind" in bundle
                or not isinstance(bundle.get("packets"), list)):
            raise ValueError("Only N02 PCAP evidence is supported")
        if len(bundle["packets"]) > offline.MAX_PACKETS:
            raise ValueError("Retained packet table exceeds offline limit")
        validate(bundle)
        scope = _scope(workspace, run_id)
        with _directory(workspace) as root, _directory(run_id, root) as run, _directory("evidence", run) as store:
            info = os.fstat(root)
            if scope != digest([info.st_dev, info.st_ino, run_id]):
                raise ValueError("Workspace changed during read")
            raw = _snapshot(store, bundle)
        return _extract(raw, bundle, run_id, scope)
    except (OSError, KeyError, TypeError, AttributeError, OverflowError):
        raise ValueError("Missing or invalid retained network evidence") from None
