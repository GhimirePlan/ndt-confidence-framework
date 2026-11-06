"""Tests for the Verification Core (differential checks and mismatch detection).

``SnapshotSession`` imitates pybatfish: on ``init_snapshot`` it remembers the
uploaded directory, and its traceroutes enforce ``SECURITY_POLICY_CORE`` only if
that snapshot's generated ``R1-Core-Admin.cfg`` actually applies the ACL. The
baseline/candidate difference therefore comes from real Twin Builder output.
"""

from __future__ import annotations

import json
from ipaddress import ip_network
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from pydantic import ValidationError
import pytest

from src.intent_library import (
    IntentEvaluator,
    IntentResult,
    IntentStatus,
    IntentSuite,
    load_group_registry,
    load_intent_suite,
)
from src.intent_library.schema import CheckOutcome, ResolvedCheck
from src.twin_builder import NetworkEvidence, TwinBuilder, TwinVerifier
from src.twin_builder import cli
from src.twin_builder.cli import main
from src.verification_core import (
    SAFE_SUMMARY,
    DifferentialReport,
    FlowDifference,
    MismatchEvent,
    ProbeObservation,
    VerificationCore,
)

_ROOT = Path(__file__).resolve().parents[1]
_COMPLEX = _ROOT / "examples" / "thapathali_complex.json"
_GROUPS = _ROOT / "examples" / "thapathali_groups.json"
_INTENTS = _ROOT / "examples" / "thapathali_intents.json"
_STUDENTS = ip_network("10.0.10.0/24")
_EXAM_DB = ip_network("10.0.20.10/32")
_ACL_LINE = "ip access-group SECURITY_POLICY_CORE in"
_UNSAFE_SUMMARY = (
    "Unsafe change: 1 regression(s) detected. Candidate violates established campus policies."
)


def _evidence() -> NetworkEvidence:
    return NetworkEvidence.model_validate_json(_COMPLEX.read_text(encoding="utf-8"))


def _without_acl() -> NetworkEvidence:
    """The candidate change: SECURITY_POLICY_CORE is no longer applied on R1 Gi0/0."""
    evidence = _evidence()
    evidence.get_node("R1-Core-Admin").interfaces[0].applied_ingress_acl = None
    return evidence


def _answer(rows: list[dict[str, Any]]) -> SimpleNamespace:
    return SimpleNamespace(answer=lambda: SimpleNamespace(frame=lambda: rows))


def _step(action: str, **detail: Any) -> SimpleNamespace:
    return SimpleNamespace(action=action, detail=SimpleNamespace(**detail) if detail else None)


def _trace(disposition: str, *hops: tuple[str, list[SimpleNamespace]]) -> SimpleNamespace:
    return SimpleNamespace(
        disposition=disposition,
        hops=[SimpleNamespace(node=node, steps=steps) for node, steps in hops],
    )


class SnapshotSession:
    """Fake pybatfish session whose answers depend on the uploaded snapshot."""

    def __init__(self) -> None:
        self.current: Path | None = None
        self.uploads: list[str] = []
        self.traceroutes: list[tuple[Path | None, str, dict[str, Any]]] = []
        self.q = SimpleNamespace(
            fileParseStatus=lambda: _answer([{"File_Name": "configs/R1.cfg", "Status": "PASSED"}]),
            initIssues=lambda: _answer([]),
            traceroute=self._traceroute,
            detectLoops=lambda: _answer([]),
        )

    def set_network(self, name: str) -> str:
        return name

    def init_snapshot(self, upload: str, name: str, overwrite: bool) -> str:
        self.current = Path(upload)
        self.uploads.append(upload)
        return name

    def _acl_applied(self) -> bool:
        assert self.current is not None
        config = self.current / "configs" / "R1-Core-Admin.cfg"
        return _ACL_LINE in config.read_text(encoding="utf-8")

    def _traceroute(self, startLocation: str, headers: dict[str, Any]) -> SimpleNamespace:
        self.traceroutes.append((self.current, startLocation, headers))
        source = ip_network(headers["srcIps"], strict=False)
        destination = ip_network(headers["dstIps"], strict=False)
        ingress = _step("RECEIVED", inputInterface="GigabitEthernet0/1")
        blocked = source.subnet_of(_STUDENTS) and destination.subnet_of(_EXAM_DB)
        if blocked and self._acl_applied():
            trace = _trace(
                "DENIED_IN",
                ("r2-core-dept", [ingress, _step("FORWARDED")]),
                (
                    "r1-core-admin",
                    [
                        _step(
                            "DENIED",
                            filter="SECURITY_POLICY_CORE",
                            inputInterface="GigabitEthernet0/0",
                        )
                    ],
                ),
            )
        else:
            trace = _trace(
                "ACCEPTED",
                ("r2-core-dept", [ingress, _step("FORWARDED")]),
                ("r1-core-admin", [_step("RECEIVED", inputInterface="GigabitEthernet0/0")]),
            )
        return _answer([{"Flow": "flow", "Traces": [trace], "TraceCount": 1}])


def _fake_verifier(session: SnapshotSession) -> TwinVerifier:
    return TwinVerifier(
        session_factory=lambda host, port: session, header_factory=lambda **kwargs: kwargs
    )


def _snapshot(evidence: NetworkEvidence, directory: Path) -> Path:
    return Path(TwinBuilder().build_batfish_snapshot(evidence, directory))


@pytest.fixture
def suite() -> IntentSuite:
    return load_intent_suite(_INTENTS)


@pytest.fixture
def good_snapshot(tmp_path: Path) -> Path:
    return _snapshot(_evidence(), tmp_path / "baseline")


@pytest.fixture
def broken_snapshot(tmp_path: Path) -> Path:
    return _snapshot(_without_acl(), tmp_path / "candidate")


# --- evaluate_suite delegation -----------------------------------------------------------------


def test_evaluate_suite_delegates_to_intent_evaluator(
    good_snapshot: Path, suite: IntentSuite, monkeypatch: pytest.MonkeyPatch
) -> None:
    session = SnapshotSession()
    core = VerificationCore(_fake_verifier(session))
    calls: list[IntentSuite] = []
    original = IntentEvaluator.evaluate_suite

    def spy(self: IntentEvaluator, given: IntentSuite) -> Any:
        calls.append(given)
        return original(self, given)

    monkeypatch.setattr(IntentEvaluator, "evaluate_suite", spy)
    registry = load_group_registry(_GROUPS)

    report = core.evaluate_suite(good_snapshot, suite, _evidence(), registry)

    assert calls == [suite]
    assert isinstance(core.evaluator, IntentEvaluator)
    assert core.evaluator.registry is registry
    assert session.uploads == [str(good_snapshot)]
    assert core.load_summaries[str(good_snapshot)]["ok"] is True
    assert (report.total_intents, report.passed_count, report.verification_coverage) == (4, 4, 1.0)

    direct = IntentEvaluator(_fake_verifier(SnapshotSession()), _evidence(), registry)
    direct.verifier.load_snapshot(good_snapshot, evidence=_evidence())
    expected = direct.evaluate_suite(suite)
    assert [r.model_dump() for r in report.results] == [r.model_dump() for r in expected.results]


def test_intent_evaluator_requires_bound_evidence(suite: IntentSuite) -> None:
    evaluator = IntentEvaluator(verifier=TwinVerifier())

    with pytest.raises(RuntimeError, match="No evidence bound"):
        evaluator.evaluate_suite(suite)
    with pytest.raises(ValueError, match="registry needs evidence"):
        IntentEvaluator(TwinVerifier(), registry=load_group_registry(_GROUPS))


# --- differential_verify ---------------------------------------------------------------------


def test_identical_snapshots_are_safe(good_snapshot: Path, suite: IntentSuite) -> None:
    session = SnapshotSession()
    core = VerificationCore(_fake_verifier(session))

    report = core.differential_verify(good_snapshot, good_snapshot, suite, _evidence())

    assert report.verdict == "SAFE"
    assert report.summary == SAFE_SUMMARY
    assert (report.regressions_count, report.regressions, report.flow_differences) == (0, [], [])
    assert report.total_intents_checked == 4
    assert {item.change for item in report.intent_comparisons} == {"UNCHANGED"}
    assert session.uploads == [str(good_snapshot)] * 2


def test_candidate_breaking_an_intent_is_unsafe(
    good_snapshot: Path, broken_snapshot: Path, suite: IntentSuite
) -> None:
    session = SnapshotSession()
    core = VerificationCore(_fake_verifier(session))

    report = core.differential_verify(
        good_snapshot, broken_snapshot, suite, _evidence(), load_group_registry(_GROUPS)
    )

    assert report.verdict == "UNSAFE"
    assert report.summary == _UNSAFE_SUMMARY
    assert (report.regressions_count, report.regressions) == (1, ["INT-001"])
    assert report.baseline_snapshot == str(good_snapshot)
    assert report.candidate_snapshot == str(broken_snapshot)
    [difference] = report.flow_differences
    assert difference == FlowDifference(
        intent_id="INT-001",
        src_ip="10.0.10.0/24",
        dst_ip="10.0.20.10/32",
        baseline_action="DENIED",
        candidate_action="ACCEPTED",
        is_regression=True,
        explanation=(
            "Isolation breached: 10.0.10.0/24 -> 10.0.20.10/32 (ip) was DENIED by "
            "SECURITY_POLICY_CORE in baseline but is ACCEPTED in candidate."
        ),
    )
    changes = {item.intent_id: item.change for item in report.intent_comparisons}
    assert changes == {
        "INT-001": "REGRESSION",
        "INT-002": "UNCHANGED",
        "INT-003": "UNCHANGED",
        "INT-004": "UNCHANGED",
    }
    assert [upload for upload, _, _ in session.traceroutes][:3] == [good_snapshot] * 3
    assert session.uploads == [str(good_snapshot), str(broken_snapshot)]
    assert DifferentialReport.model_validate_json(report.model_dump_json()) == report


def test_fixing_a_failing_baseline_is_safe(
    good_snapshot: Path, broken_snapshot: Path, suite: IntentSuite
) -> None:
    core = VerificationCore(_fake_verifier(SnapshotSession()))

    report = core.differential_verify(broken_snapshot, good_snapshot, suite, _evidence())

    assert report.verdict == "SAFE"
    assert report.regressions_count == 0
    assert report.intent_comparisons[0].change == "FIXED"
    [difference] = report.flow_differences
    assert not difference.is_regression
    assert "now meets the intent (ACCEPTED -> DENIED)" in difference.explanation


def test_still_failing_candidate_is_unsafe_without_regressions(
    broken_snapshot: Path, suite: IntentSuite
) -> None:
    core = VerificationCore(_fake_verifier(SnapshotSession()))

    report = core.differential_verify(broken_snapshot, broken_snapshot, suite, _evidence())

    assert report.verdict == "UNSAFE"
    assert report.regressions_count == 0
    assert report.intent_comparisons[0].change == "STILL_FAILING"
    assert report.summary == (
        "Unsafe change: 0 regressions detected, but the candidate does not pass all intents "
        "(INT-001 not PASSED)."
    )


def test_candidate_evidence_and_shared_auto_registry(
    tmp_path: Path, good_snapshot: Path, suite: IntentSuite
) -> None:
    candidate = _evidence()
    student_iface = candidate.get_node("R2-Core-Dept").interfaces[1]
    student_iface.enabled = False
    candidate_snapshot = _snapshot(candidate, tmp_path / "shutdown")
    core = VerificationCore(_fake_verifier(SnapshotSession()))

    report = core.differential_verify(
        good_snapshot, candidate_snapshot, suite, _evidence(), candidate_evidence=candidate
    )

    assert report.verdict == "UNSAFE"
    assert (report.regressions_count, report.regressions) == (0, [])
    assert report.summary == (
        "Unsafe change: 0 regressions detected, but the candidate does not pass all intents "
        "(INT-001, INT-002 not PASSED)."
    )
    statuses = {
        item.intent_id: (item.change, item.candidate_status) for item in report.intent_comparisons
    }
    assert statuses["INT-001"] == ("ERROR", IntentStatus.ERROR)
    assert statuses["INT-002"] == ("ERROR", IntentStatus.ERROR)
    assert statuses["INT-003"] == ("UNCHANGED", IntentStatus.PASSED)
    errored = [d for d in report.flow_differences if d.intent_id == "INT-001"]
    assert errored[0].candidate_action == "ABSENT"
    assert not errored[0].is_regression
    assert "does not belong to any known network" in errored[0].explanation
    assert core.evaluator.registry.get_group("student_lab") is not None


# --- check_mismatch --------------------------------------------------------------------------


def _check(dst: str, disposition: str, passed: bool = True) -> CheckOutcome:
    return CheckOutcome(
        check=ResolvedCheck(
            intent_id="INT-001",
            src_ip="10.0.10.0/24",
            dst_ip=dst,
            protocol="ip",
            dst_port=None,
            expected="DENIED",
            start_location="@enter(R2-Core-Dept[GigabitEthernet0/1])",
        ),
        disposition=disposition,
        passed=passed,
        hops=["r2-core-dept", "r1-core-admin"],
    )


def _result(disposition: str = "DENIED", checks: list[CheckOutcome] | None = None) -> IntentResult:
    return IntentResult(
        intent_id="INT-001",
        name="Students isolated from exam database",
        status=IntentStatus.PASSED,
        disposition=disposition,
        details="",
        dependency_cone=["r2-core-dept", "r1-core-admin", "r1-core-admin[GigabitEthernet0/0]"],
        dropping_filter="SECURITY_POLICY_CORE" if disposition == "DENIED" else None,
        checks=checks if checks is not None else [_check("10.0.20.10/32", disposition)],
    )


def _observation(observed: str, **overrides: Any) -> ProbeObservation:
    values: dict[str, Any] = {
        "probe_id": "P-1",
        "intent_id": "INT-001",
        "source_node": "Student-Lab-PC",
        "destination_ip": "10.0.20.10",
        "probe_type": "icmp",
        "observed_disposition": observed,
        "timestamp": "2026-10-31T14:00:00+05:45",
        "source": "containerlab",
    }
    values.update(overrides)
    return ProbeObservation.model_validate(values)


def test_mismatch_security_leak_when_denied_traffic_is_delivered() -> None:
    core = VerificationCore(TwinVerifier())

    event = core.check_mismatch(_result("DENIED"), _observation("DELIVERED"))

    assert event.mismatch_detected is True
    assert event.mismatch_type == "SECURITY_LEAK"
    assert (event.theoretical_disposition, event.observed_disposition) == ("DENIED", "DELIVERED")
    assert event.dependency_cone == _result().dependency_cone
    assert event.observation_source == "containerlab"
    assert "ACL/filter SECURITY_POLICY_CORE" in event.suspected_cause
    assert "r1-core-admin[GigabitEthernet0/0]" in event.suspected_cause


def test_no_mismatch_when_both_agree_on_denied() -> None:
    event = VerificationCore(TwinVerifier()).check_mismatch(
        _result("DENIED"), _observation("DENIED")
    )

    assert event.mismatch_detected is False
    assert event.mismatch_type is None
    assert "agrees" in event.suspected_cause
    assert event.dependency_cone == _result().dependency_cone


@pytest.mark.parametrize(
    ("theory", "observed", "detected", "kind"),
    [
        ("ACCEPTED", "TIMEOUT", True, "SILENT_BLACKHOLE"),
        ("ACCEPTED", "NO_ROUTE", True, "SILENT_BLACKHOLE"),
        ("ACCEPTED", "DENIED", True, "SILENT_BLACKHOLE"),
        ("NO_ROUTE", "DELIVERED", True, "SECURITY_LEAK"),
        ("ACCEPTED", "DELIVERED", False, None),
        ("NO_ROUTE", "TIMEOUT", False, None),
        ("DENIED", "NO_ROUTE", False, None),
    ],
)
def test_mismatch_classification(
    theory: str, observed: str, detected: bool, kind: str | None
) -> None:
    core = VerificationCore(TwinVerifier())
    event = core.check_mismatch(_result(theory), _observation(observed))

    assert (event.mismatch_detected, event.mismatch_type) == (detected, kind)


def test_mismatch_uses_flow_matching_probe_destination() -> None:
    result = _result(
        "DENIED, ACCEPTED",
        checks=[_check("10.0.20.10/32", "DENIED"), _check("10.0.30.0/24", "ACCEPTED", False)],
    )
    core = VerificationCore(TwinVerifier())

    to_exam = core.check_mismatch(result, _observation("DELIVERED"))
    assert (to_exam.theoretical_disposition, to_exam.mismatch_type) == ("DENIED", "SECURITY_LEAK")

    to_emis = core.check_mismatch(result, _observation("DELIVERED", destination_ip="10.0.30.10"))
    assert (to_emis.theoretical_disposition, to_emis.mismatch_detected) == ("ACCEPTED", False)

    elsewhere = core.check_mismatch(result, _observation("DELIVERED", destination_ip="10.9.9.9"))
    assert elsewhere.mismatch_detected is False
    assert "mixed outcomes" in elsewhere.suspected_cause


def test_mismatch_without_flow_prediction_and_wrong_intent() -> None:
    core = VerificationCore(TwinVerifier())
    error = _result("ERROR", checks=[]).model_copy(update={"status": IntentStatus.ERROR})

    event = core.check_mismatch(error, _observation("DELIVERED"))
    assert event.mismatch_detected is False
    assert "No flow-level prediction" in event.suspected_cause

    aggregate_only = core.check_mismatch(_result("DENIED", checks=[]), _observation("DELIVERED"))
    assert aggregate_only.mismatch_type == "SECURITY_LEAK"

    with pytest.raises(ValueError, match="is for intent 'INT-999'"):
        core.check_mismatch(_result(), _observation("DENIED", intent_id="INT-999"))


@pytest.mark.parametrize(
    "overrides",
    [
        {"observed_disposition": "ACCEPTED"},
        {"source": "production"},
        {"destination_ip": "10.0.20.300"},
        {"latency_ms": -1.0},
        {"timestamp": " "},
        {"unexpected": 1},
    ],
)
def test_probe_observation_validation(overrides: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        _observation("DELIVERED", **overrides)


def test_mismatch_event_round_trips() -> None:
    event = VerificationCore(TwinVerifier()).check_mismatch(_result(), _observation("DELIVERED"))
    assert MismatchEvent.model_validate_json(event.model_dump_json()) == event


# --- CLI verify-diff -------------------------------------------------------------------------


def _patch_batfish(monkeypatch: pytest.MonkeyPatch, session: SnapshotSession) -> None:
    monkeypatch.setattr(
        cli,
        "TwinVerifier",
        lambda host, port: TwinVerifier(
            host, port, session_factory=lambda h, p: session, header_factory=lambda **kw: kw
        ),
    )


def _diff_args(base: Path, candidate: Path, *extra: str) -> list[str]:
    return [
        "verify-diff",
        str(base),
        str(candidate),
        "--intents",
        str(_INTENTS),
        "--evidence",
        str(_COMPLEX),
        *extra,
    ]


def test_cli_verify_diff_safe(
    good_snapshot: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _patch_batfish(monkeypatch, SnapshotSession())

    assert main(_diff_args(good_snapshot, good_snapshot)) == 0

    output = capsys.readouterr().out
    assert "groups: auto-discovered from thapathali-campus-core" in output
    assert "INT-001  CRITICAL  PASSED    PASSED     UNCHANGED" in output
    assert f"[SAFE TO DEPLOY] {SAFE_SUMMARY}" in output
    assert "\033[" not in output


def test_cli_verify_diff_unsafe_with_json_report(
    tmp_path: Path,
    good_snapshot: Path,
    broken_snapshot: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _patch_batfish(monkeypatch, SnapshotSession())
    report_path = tmp_path / "reports" / "diff.json"

    exit_code = main(
        _diff_args(
            good_snapshot,
            broken_snapshot,
            "--groups",
            str(_GROUPS),
            "--json-out",
            str(report_path),
        )
    )

    output = capsys.readouterr().out
    assert exit_code == 1
    assert f"Baseline : {good_snapshot} (parse OK)" in output
    assert "INT-001  CRITICAL  PASSED    FAILED     REGRESSION" in output
    assert (
        "[REGRESSION] INT-001: 10.0.10.0/24 -> 10.0.20.10/32: DENIED -> ACCEPTED" in output
    )
    assert "Isolation breached" in output
    assert "Regressions: 1 (INT-001)" in output
    assert f"[UNSAFE: REGRESSIONS DETECTED] {_UNSAFE_SUMMARY}" in output
    saved = DifferentialReport.model_validate_json(report_path.read_text(encoding="utf-8"))
    assert saved.regressions == ["INT-001"]
    assert json.loads(report_path.read_text(encoding="utf-8"))["verdict"] == "UNSAFE"


def test_cli_verify_diff_highlights_regressions_in_color(
    good_snapshot: Path,
    broken_snapshot: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _patch_batfish(monkeypatch, SnapshotSession())
    monkeypatch.setattr(cli, "_use_color", lambda: True)

    assert main(_diff_args(good_snapshot, broken_snapshot)) == 1

    lines = capsys.readouterr().out.splitlines()
    regression_row = next(line for line in lines if "REGRESSION" in line and "INT-001  " in line)
    assert regression_row.startswith("\033[1;31m") and regression_row.endswith("\033[0m")
    unchanged_row = next(line for line in lines if "INT-002  " in line)
    assert "\033[" not in unchanged_row
    assert "\033[1;31m[UNSAFE: REGRESSIONS DETECTED]\033[0m" in "\n".join(lines)


def test_cli_verify_diff_errors(
    tmp_path: Path,
    good_snapshot: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    with pytest.raises(SystemExit) as error:
        main(["verify-diff", str(good_snapshot), str(good_snapshot), "--intents", str(_INTENTS)])
    assert error.value.code == 2
    assert "--evidence" in capsys.readouterr().err

    def refuse(host: str, port: int) -> Any:
        raise ConnectionRefusedError(111, "Connection refused")

    monkeypatch.setattr(
        cli, "TwinVerifier", lambda host, port: TwinVerifier(host, port, session_factory=refuse)
    )
    assert main(_diff_args(good_snapshot, good_snapshot)) == 1
    assert "Cannot reach Batfish at localhost:9996" in capsys.readouterr().err

    missing = tmp_path / "missing"
    _patch_batfish(monkeypatch, SnapshotSession())
    assert main(_diff_args(good_snapshot, missing)) == 1
    assert "not a Batfish snapshot" in capsys.readouterr().err
