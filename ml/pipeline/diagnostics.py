"""Deterministic TCP reset diagnostics for NET-07.

Portable calculations make no retained-evidence authorization claim.
The retained entry point requires the genuine observation loader.
"""

from dataclasses import dataclass
from pathlib import Path
import re
from types import MappingProxyType
from typing import Mapping

from ml.detection.network_rules.contracts import Observation


RST_MASK = 0x04
CAPTURE_PATTERN = re.compile(r"capture:sha256:[0-9a-f]{64}")


@dataclass(frozen=True)
class ResetRecord:
    packet_ordinal: int
    packet_ref: str
    timestamp_epoch_ns: str
    timestamp_resolution_ns: int


@dataclass(frozen=True)
class ResetCalculation:
    capture_id: str
    eligible_observations: int
    tcp_examined: int
    non_tcp_observations: int
    records: tuple[ResetRecord, ...]

    @property
    def reset_count(self) -> int:
        return len(self.records)


@dataclass(frozen=True)
class RetainedResetReport:
    run_id: str
    capture_id: str
    calculation: ResetCalculation
    exclusions_by_reason: Mapping[str, int]

    @property
    def excluded_records(self) -> int:
        return sum(self.exclusions_by_reason.values())

    @property
    def total_records(self) -> int:
        return (
            self.calculation.eligible_observations
            + self.excluded_records
        )

    @property
    def completeness(self) -> str:
        if self.total_records == 0:
            return "empty"
        if self.excluded_records:
            return "partial"
        return "complete"

    @property
    def coverage(self) -> dict:
        return {
            "total_records": self.total_records,
            "eligible_observations":
                self.calculation.eligible_observations,
            "tcp_examined": self.calculation.tcp_examined,
            "reset_count": self.calculation.reset_count,
            "non_tcp_observations":
                self.calculation.non_tcp_observations,
            "excluded_records": self.excluded_records,
            "exclusions_by_reason":
                dict(self.exclusions_by_reason),
            "completeness": self.completeness,
        }

    @property
    def records(self) -> tuple[ResetRecord, ...]:
        return self.calculation.records


def _packet_ordinal(row: Observation, capture_id: str) -> int:
    """Validate the canonical reference and original packet identity."""

    if type(row) is not Observation:
        raise ValueError("Expected a real Observation")

    if row.schema_version != "network-observation-v1":
        raise ValueError("Unsupported observation schema")

    if row.observation_type != "packet":
        raise ValueError("Packet observations are required")

    if row.capture_id != capture_id:
        raise ValueError("Foreign capture identity")

    if len(row.evidence_refs) != 1:
        raise ValueError("Exactly one packet reference is required")

    reference = row.evidence_refs[0]
    prefix = capture_id + "#packet="

    if not isinstance(reference, str):
        raise ValueError("Invalid packet reference")

    if not reference.startswith(prefix):
        raise ValueError("Foreign packet reference")

    ordinal_text = reference[len(prefix):]

    if re.fullmatch(r"[1-9][0-9]*", ordinal_text) is None:
        raise ValueError("Noncanonical packet ordinal")

    if row.protocol not in ("TCP", "UDP"):
        raise ValueError("Unsupported retained protocol")

    if type(row.timestamp_ns) is not int:
        raise ValueError("Invalid timestamp")

    resolution = row.timestamp_resolution_ns

    if type(resolution) is not int or resolution not in (1, 1000):
        raise ValueError("Invalid timestamp resolution")

    if row.timestamp_ns % resolution != 0:
        raise ValueError("Timestamp disagrees with resolution")

    if row.protocol == "TCP":
        flags = row.tcp_flags

        if type(flags) is not int or not 0 <= flags <= 511:
            raise ValueError("Missing or invalid TCP flags")

    elif row.tcp_flags is not None:
        raise ValueError("TCP flags on non-TCP observation")

    return int(ordinal_text)


def calculate_tcp_resets(
    observations: tuple[Observation, ...],
    *,
    capture_id: str,
) -> ResetCalculation:
    """Calculate reset observations without authorizing retained evidence."""

    if (
        type(capture_id) is not str
        or CAPTURE_PATTERN.fullmatch(capture_id) is None
    ):
        raise ValueError("Invalid capture identity")

    if type(observations) is not tuple:
        raise ValueError("Expected an immutable observation tuple")

    unique: dict[int, Observation] = {}

    for row in observations:
        ordinal = _packet_ordinal(row, capture_id)

        if ordinal in unique:
            if unique[ordinal] != row:
                raise ValueError("Conflicting packet observations")
            continue

        unique[ordinal] = row

    tcp_examined = 0
    non_tcp = 0
    records: list[ResetRecord] = []

    for ordinal in sorted(unique):
        row = unique[ordinal]

        if row.protocol == "UDP":
            non_tcp += 1
            continue

        tcp_examined += 1

        if row.tcp_flags & RST_MASK:
            records.append(
                ResetRecord(
                    packet_ordinal=ordinal,
                    packet_ref=row.evidence_refs[0],
                    timestamp_epoch_ns=str(row.timestamp_ns),
                    timestamp_resolution_ns=row.timestamp_resolution_ns,
                )
            )

    return ResetCalculation(
        capture_id=capture_id,
        eligible_observations=len(unique),
        tcp_examined=tcp_examined,
        non_tcp_observations=non_tcp,
        records=tuple(records),
    )


def diagnose_retained_tcp_resets(
    workspace: str | Path,
    run_id: str,
    *,
    bundle: dict,
) -> RetainedResetReport:
    """Verify a complete retained batch under the caller's existing lock.

    The caller must authorize the workspace and run before invoking this
    entry point. Loader and verification failures propagate to the caller.
    """

    from .network_observations import load_observations

    batch = load_observations(
        workspace,
        run_id,
        bundle=bundle,
    )

    if batch.run_id != run_id:
        raise ValueError("Retained run identity mismatch")

    batch.verify(
        batch.observations,
        workspace=workspace,
        run_id=run_id,
    )

    calculation = calculate_tcp_resets(
        batch.observations,
        capture_id=batch.capture_id,
    )

    if calculation.eligible_observations != len(batch.observations):
        raise ValueError("Incomplete retained observation calculation")

    for record in calculation.records:
        original = batch.resolve(
            record.packet_ref,
            workspace=workspace,
            run_id=run_id,
        )

        if (
            original.capture_id != batch.capture_id
            or original.protocol != "TCP"
            or original.tcp_flags is None
            or not original.tcp_flags & RST_MASK
            or str(original.timestamp_ns) != record.timestamp_epoch_ns
            or original.timestamp_resolution_ns
            != record.timestamp_resolution_ns
            or original.evidence_refs != (record.packet_ref,)
        ):
            raise ValueError("Inconsistent reset evidence")

    exclusions = {}

    for reason, count in sorted(batch.exclusions.items()):
        if (
            type(reason) is not str
            or not reason
            or type(count) is not int
            or count < 0
        ):
            raise ValueError("Invalid retained exclusions")

        exclusions[reason] = count

    return RetainedResetReport(
        run_id=batch.run_id,
        capture_id=batch.capture_id,
        calculation=calculation,
        exclusions_by_reason=MappingProxyType(exclusions),
    )