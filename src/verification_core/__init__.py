"""Verification Core: differential intent checks and observation-mismatch detection."""

from .engine import SAFE_SUMMARY, ProbeRunner, VerificationCore
from .schema import (
    DifferentialReport,
    FlowDifference,
    IntentComparison,
    MismatchEvent,
    ProbeObservation,
)

__all__ = [
    "SAFE_SUMMARY",
    "DifferentialReport",
    "FlowDifference",
    "IntentComparison",
    "MismatchEvent",
    "ProbeObservation",
    "ProbeRunner",
    "VerificationCore",
]
