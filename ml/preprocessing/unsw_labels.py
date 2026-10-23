"""Reproducible UNSW GT candidate search, deliberately not a supervised label join.

Only TCP/UDP tuple equality and a documented interval search interpretation are
used. Metadata does not establish capture membership, its clock relationship,
flow boundaries, or benign completeness. Therefore no result assigns a Label.
"""

from collections import Counter, defaultdict
import csv
from dataclasses import dataclass
import ipaddress
from pathlib import Path

from ml.pipeline.store import file_sha256


SCHEMA_VERSION = "nids-unsw-label-candidates-v1"
GT_FIELDS = (
    "Start time", "Last time", "Attack category", "Attack subcategory",
    "Protocol", "Source IP", "Source Port", "Destination IP",
    "Destination Port", "Attack Name", "Attack Reference", ".",
)
PROTOCOLS = {"tcp": 6, "udp": 17}
NANOSECONDS = 1_000_000_000
UNRESOLVED_REASONS = (
    "publisher_capture_membership_unverified",
    "annotation_clock_epoch_units_and_alignment_not_authoritatively_documented",
    "annotation_direction_and_flow_segmentation_policy_unverified",
    "tuple_interval_overlap_does_not_establish_packet_or_flow_attack_membership",
    "benign_flow_annotations_and_attack_annotation_completeness_not_established",
)


def _integer(value, field, *, maximum=None):
    if isinstance(value, bool):
        raise ValueError(f"Invalid {field}")
    if isinstance(value, int):
        number = value
    elif isinstance(value, str) and value.strip().isdigit():
        number = int(value)
    else:
        raise ValueError(f"Invalid {field}")
    if number < 0 or (maximum is not None and number > maximum):
        raise ValueError(f"Invalid {field}")
    return number


def _ip(value):
    try:
        return str(ipaddress.ip_address(value))
    except (TypeError, ValueError) as error:
        raise ValueError("Invalid IP address") from error


@dataclass(frozen=True)
class _Annotation:
    data_row: int
    key: tuple
    start: int
    end: int
    category: str
    subcategory: str
    raw_protocol: str
    raw_source_ip: str
    raw_source_port: str
    raw_destination_ip: str
    raw_destination_port: str


class AnnotationIndex:
    """Read authoritative local records unchanged and index search keys.

    CSV data-row references are one-based records after the header, not physical
    lines (CSV fields may contain newlines). Unsupported protocols are counted,
    never guessed into TCP/UDP or treated as wildcards.
    """

    def __init__(self, gt_path):
        self.path = Path(gt_path)
        self.sha256 = file_sha256(self.path)
        self._index = defaultdict(list)
        raw_rows = Counter()
        search_keys = defaultdict(list)
        protocols = Counter()
        unsupported = Counter()
        categories = Counter()
        total = 0
        with self.path.open(encoding="utf-8-sig", newline="") as stream:
            reader = csv.DictReader(stream)
            if tuple(reader.fieldnames or ()) != GT_FIELDS:
                raise ValueError("Unexpected UNSW GT schema/order")
            for data_row, row in enumerate(reader, 1):
                if None in row or any(row[name] is None for name in GT_FIELDS):
                    raise ValueError(f"Malformed GT record {data_row}")
                total += 1
                raw_rows[tuple(row[field] for field in GT_FIELDS)] += 1
                start = _integer(row["Start time"], "GT start")
                end = _integer(row["Last time"], "GT end")
                if end < start:
                    raise ValueError(f"Reversed GT interval at data row {data_row}")
                category = row["Attack category"]
                if not category.strip():
                    raise ValueError(f"Missing GT category at data row {data_row}")
                categories[category.strip()] += 1
                raw_protocol = row["Protocol"]
                protocol = raw_protocol.strip().lower()
                protocols[protocol] += 1
                if protocol not in PROTOCOLS:
                    unsupported[protocol] += 1
                    continue
                key = (
                    _ip(row["Source IP"].strip()),
                    _integer(row["Source Port"], "GT source port", maximum=65535),
                    _ip(row["Destination IP"].strip()),
                    _integer(row["Destination Port"], "GT destination port", maximum=65535),
                    PROTOCOLS[protocol],
                )
                record = _Annotation(
                    data_row, key, start, end, category, row["Attack subcategory"],
                    raw_protocol, row["Source IP"], row["Source Port"],
                    row["Destination IP"], row["Destination Port"],
                )
                self._index[key].append(record)
                search_keys[(key, start, end)].append(record)
        if file_sha256(self.path) != self.sha256:
            raise ValueError("GT metadata changed while reading")
        self._summary = dict(
            schema_version=SCHEMA_VERSION,
            ground_truth_sha256=self.sha256,
            ground_truth_reference="annotation:sha256:" + self.sha256,
            fields=list(GT_FIELDS), total_records=total,
            supported_tcp_udp_records=sum(len(rows) for rows in self._index.values()),
            unsupported_protocol_records=sum(unsupported.values()),
            unsupported_protocol_counts=dict(sorted(unsupported.items())),
            protocol_counts=dict(sorted(protocols.items())),
            raw_trimmed_category_counts=dict(sorted(categories.items())),
            exact_duplicate_record_groups=sum(n > 1 for n in raw_rows.values()),
            exact_duplicate_extra_records=sum(n - 1 for n in raw_rows.values()),
            repeated_tcp_udp_tuple_interval_groups=sum(len(rows) > 1 for rows in search_keys.values()),
            repeated_tcp_udp_tuple_interval_extra_records=sum(len(rows) - 1 for rows in search_keys.values()),
            differing_category_subcategory_tcp_udp_key_groups=sum(
                len({(r.category.strip(), r.subcategory.strip()) for r in rows}) > 1
                for rows in search_keys.values()),
            labels_assigned=0, benign_coverage="unresolved",
            interpretation="diagnostic_candidates_only",
            unresolved_reasons=list(UNRESOLVED_REASONS),
        )

    def summary(self):
        """Return independent JSON-safe metadata, without mutable index state."""
        from copy import deepcopy
        return deepcopy(self._summary)

    def assess(self, flow):
        """Find diagnostic candidates for a capture-backed extracted flow.

        The search interprets integer GT seconds as uncertain bounds
        [start*1e9, (last+1)*1e9). This is a reproducible search convention,
        not an assertion about publisher clock, rounding or inclusivity.
        Flow packet span [start_epoch_ns, end_epoch_ns] is closed.
        """
        for field in ("flow_id", "capture_id"):
            if not isinstance(flow.get(field), str) or not flow[field]:
                raise ValueError(f"Missing {field}")
        if not flow["capture_id"].startswith("capture:sha256:"):
            raise ValueError("Flow requires a digest-based capture ID")
        start = _integer(flow["start_epoch_ns"], "flow start")
        end = _integer(flow["end_epoch_ns"], "flow end")
        if end < start:
            raise ValueError("Reversed flow interval")
        protocol = _integer(flow["protocol"], "flow protocol", maximum=255)
        source, destination = flow["source"], flow["destination"]
        key = (_ip(source["ip"]), _integer(source["port"], "source port", maximum=65535),
               _ip(destination["ip"]), _integer(destination["port"], "destination port", maximum=65535),
               protocol)
        reverse = (key[2], key[3], key[0], key[1], protocol)
        keys = [(key, "forward")]
        if reverse != key:
            keys.append((reverse, "reverse"))
        candidates = []
        for lookup, direction in keys:
            for record in self._index.get(lookup, ()):
                lower = record.start * NANOSECONDS
                upper = (record.end + 1) * NANOSECONDS
                if end < lower or start >= upper:
                    continue
                candidates.append(dict(
                    annotation_reference=(f"annotation:sha256:{self.sha256}"
                                          f"#data-row={record.data_row}"),
                    data_row=record.data_row, direction=direction,
                    attack_category_raw=record.category,
                    attack_subcategory_raw=record.subcategory,
                    source_record=dict(
                        start_time=record.start, last_time=record.end,
                        protocol=record.raw_protocol,
                        source_ip=record.raw_source_ip, source_port=record.raw_source_port,
                        destination_ip=record.raw_destination_ip,
                        destination_port=record.raw_destination_port,
                    ),
                    diagnostic_interval=dict(
                        start_epoch_ns=lower, end_exclusive_epoch_ns=upper,
                        basis="integer_seconds_uncertainty_search_not_verified_annotation_semantics",
                    ),
                    full_flow_contained=(start >= lower and end < upper),
                    accepted_label=False,
                ))
        candidates.sort(key=lambda item: (item["data_row"], item["direction"]))
        categories = {(item["attack_category_raw"].strip(),
                       item["attack_subcategory_raw"].strip()) for item in candidates}
        if not candidates:
            status = "unmatched"
        elif len(categories) > 1:
            status = "conflicting"
        elif len(candidates) > 1:
            status = "ambiguous"
        else:
            status = "candidate"
        return dict(
            schema_version=SCHEMA_VERSION, flow_id=flow["flow_id"],
            capture_id=flow["capture_id"], ground_truth_sha256=self.sha256,
            status=status, binary_label=None, accepted_label=False,
            benign_coverage="unresolved", candidate_count=len(candidates),
            candidates=candidates,
            conflict_scope=("annotation_category_or_subcategory_only_not_binary_label"
                            if status == "conflicting" else None),
            unmatched_interpretation="unknown_not_benign",
            unresolved_reasons=list(UNRESOLVED_REASONS),
        )
