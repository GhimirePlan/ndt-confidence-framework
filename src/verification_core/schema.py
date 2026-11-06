"""Pydantic models for differential verification and twin-to-reality mismatches."""

from __future__ import annotations

from ipaddress import IPv4Address, ip_address
from typing import Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator

from ._deps import IntentStatus, Severity

ObservedDisposition = Literal["DELIVERED", "DENIED", "TIMEOUT", "NO_ROUTE"]
IntentChange = Literal["UNCHANGED", "REGRESSION", "FIXED", "STILL_FAILING", "ERROR"]


class _StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ProbeObservation(_StrictModel):
    """One authorised probe result (contract for the Probe Selector, Component 06)."""

    probe_id: str
    intent_id: str
    source_node: str
    destination_ip: str
    probe_type: Literal["icmp", "tcp_syn", "traceroute"]
    observed_disposition: ObservedDisposition
    timestamp: str
    source: Literal["containerlab", "campus_readonly", "mock"]
    latency_ms: Optional[float] = None
    observed_hops: list[str] = Field(default_factory=list)

    @field_validator("probe_id", "intent_id", "source_node", "timestamp")
    @classmethod
    def _non_empty(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("must not be empty")
        return value

    @field_validator("destination_ip")
    @classmethod
    def _ipv4(cls, value: str) -> str:
        try:
            address = ip_address(value)
        except ValueError as error:
            raise ValueError(f"destination_ip must be an IPv4 address: {value!r}") from error
        if not isinstance(address, IPv4Address):
            raise ValueError(f"destination_ip must be IPv4: {value!r}")
        return value

    @field_validator("latency_ms")
    @classmethod
    def _non_negative(cls, value: Optional[float]) -> Optional[float]:
        if value is not None and value < 0:
            raise ValueError("latency_ms must not be negative")
        return value


class FlowDifference(_StrictModel):
    """A concrete flow whose Batfish outcome changed between baseline and candidate.

    ``is_regression`` is flow-level: the flow met its intent in the baseline and
    no longer does in the candidate.
    """

    intent_id: str
    src_ip: str
    dst_ip: str
    baseline_action: str
    candidate_action: str
    is_regression: bool
    explanation: str


class IntentComparison(_StrictModel):
    """Baseline vs candidate status for one intent."""

    intent_id: str
    name: str
    severity: Optional[Severity] = None
    baseline_status: IntentStatus
    candidate_status: IntentStatus
    change: IntentChange


class DifferentialReport(_StrictModel):
    """Result of verifying a candidate change against a baseline snapshot.

    ``regressions`` lists intents that were PASSED in the baseline and FAILED in
    the candidate. ``verdict`` is SAFE only with zero regressions and every
    candidate intent PASSED.
    """

    baseline_snapshot: str
    candidate_snapshot: str
    total_intents_checked: int
    regressions_count: int
    regressions: list[str] = Field(default_factory=list)
    flow_differences: list[FlowDifference] = Field(default_factory=list)
    verdict: Literal["SAFE", "UNSAFE"]
    summary: str
    intent_comparisons: list[IntentComparison] = Field(default_factory=list)


class MismatchEvent(_StrictModel):
    """Comparison of a twin prediction with a real (or emulated) observation.

    ``comparable`` is False when the twin has no single flow-level prediction to
    compare (ERROR, loop, or mixed results); such events never report a mismatch.
    """

    intent_id: str
    theoretical_disposition: str
    observed_disposition: str
    mismatch_detected: bool
    mismatch_type: Optional[Literal["SECURITY_LEAK", "SILENT_BLACKHOLE"]] = None
    dependency_cone: list[str] = Field(default_factory=list)
    observation_source: str
    suspected_cause: str
    comparable: bool = True
