"""Verification Core: differential checks and twin-to-reality mismatch detection.

Single-snapshot intent evaluation is delegated to Component 03's
``IntentEvaluator``; this module only loads snapshots and compares results.
"""

from __future__ import annotations

from ipaddress import ip_address, ip_network
from pathlib import Path
from typing import Any, Optional, Protocol

from ._deps import (
    CandidateProbe,
    CheckOutcome,
    EndpointGroupRegistry,
    IntentEvaluator,
    IntentResult,
    IntentStatus,
    IntentSuite,
    IntentType,
    NetworkEvidence,
    SuiteEvaluationReport,
    TwinVerifier,
    auto_discover_groups,
    load_probe_runner,
)
from .schema import (
    DifferentialReport,
    FlowDifference,
    IntentChange,
    IntentComparison,
    MismatchEvent,
    ProbeObservation,
)

SAFE_SUMMARY = "All policies preserved; 0 regressions detected. Safe to deploy."
_NON_FLOW_DISPOSITIONS = frozenset({"ERROR", "LOOP_FREE", "LOOP"})
_FlowKey = tuple[str, str, str, Optional[int]]


class ProbeRunner(Protocol):
    """Anything that can execute a ``CandidateProbe`` (e.g. ``ContainerlabProbeRunner``)."""

    def execute_probe(
        self,
        probe_spec: CandidateProbe,
        timeout: float = ...,
        *,
        intent_id: str = ...,
        probe_id: Optional[str] = ...,
    ) -> ProbeObservation: ...


class VerificationCore:
    """Evaluate intent suites per snapshot, diff them, and compare with observations."""

    def __init__(self, verifier: TwinVerifier, network_name: str = "campus_network") -> None:
        self.verifier = verifier
        self.evaluator = IntentEvaluator(verifier=verifier)
        self.network_name = network_name
        self.load_summaries: dict[str, dict[str, Any]] = {}
        self.observations: dict[str, ProbeObservation] = {}
        self.probe_errors: dict[str, str] = {}
        self.last_report: Optional[SuiteEvaluationReport] = None

    def evaluate_suite(
        self,
        snapshot_dir: str | Path,
        suite: IntentSuite,
        evidence: NetworkEvidence,
        registry: Optional[EndpointGroupRegistry] = None,
    ) -> SuiteEvaluationReport:
        """Load ``snapshot_dir`` into Batfish and delegate to ``IntentEvaluator``.

        The parse summary is kept in ``load_summaries[str(snapshot_dir)]``.
        Raises ``VerificationError`` if the snapshot cannot be loaded.
        """
        summary = self.verifier.load_snapshot(snapshot_dir, self.network_name, evidence=evidence)
        self.load_summaries[str(snapshot_dir)] = summary
        self.evaluator.bind(evidence, registry)
        return self.evaluator.evaluate_suite(suite)

    def verify_mismatch_live(
        self,
        snapshot_dir: str | Path,
        suite: IntentSuite,
        evidence: NetworkEvidence,
        lab_name: str,
        registry: Optional[EndpointGroupRegistry] = None,
        *,
        probe_runner: Optional[ProbeRunner] = None,
        timeout: float = 2.0,
    ) -> list[MismatchEvent]:
        """Compare Batfish predictions with probes run in the deployed Containerlab lab.

        Evaluates ``suite`` on ``snapshot_dir`` (Batfish theory), then runs each
        intent's ``candidate_probe`` in lab ``lab_name`` (Containerlab reality) and
        calls :meth:`check_mismatch`. Intents without a probe are skipped. A probe
        that cannot run is recorded in ``probe_errors`` instead of aborting the rest;
        successful observations are kept in ``observations``.
        """
        report = self.evaluate_suite(snapshot_dir, suite, evidence, registry)
        self.last_report = report
        runner_class, probe_error = load_probe_runner()
        runner: ProbeRunner = probe_runner if probe_runner is not None else runner_class(lab_name)
        results = {result.intent_id: result for result in report.results}
        self.observations = {}
        self.probe_errors = {}
        events: list[MismatchEvent] = []
        for intent in suite.intents:
            if intent.candidate_probe is None:
                continue
            try:
                observation = runner.execute_probe(
                    intent.candidate_probe, timeout, intent_id=intent.id
                )
            except probe_error as error:
                self.probe_errors[intent.id] = str(error)
                continue
            self.observations[intent.id] = observation
            events.append(self.check_mismatch(results[intent.id], observation))
        return events

    def differential_verify(
        self,
        baseline_snapshot: str | Path,
        candidate_snapshot: str | Path,
        suite: IntentSuite,
        evidence: NetworkEvidence,
        registry: Optional[EndpointGroupRegistry] = None,
        candidate_evidence: Optional[NetworkEvidence] = None,
    ) -> DifferentialReport:
        """Evaluate ``suite`` on both snapshots and report regressions.

        ``evidence`` describes the baseline; ``candidate_evidence`` (default: the
        same) describes the candidate when the change alters topology or
        addressing. Both runs use one registry - ``registry`` or groups
        auto-discovered from the baseline - so they check identical flows.
        """
        shared_registry = registry if registry is not None else auto_discover_groups(evidence)
        base_report = self.evaluate_suite(baseline_snapshot, suite, evidence, shared_registry)
        cand_report = self.evaluate_suite(
            candidate_snapshot,
            suite,
            candidate_evidence if candidate_evidence is not None else evidence,
            shared_registry,
        )

        base_results = {result.intent_id: result for result in base_report.results}
        comparisons: list[IntentComparison] = []
        regressions: list[str] = []
        differences: list[FlowDifference] = []
        for cand in cand_report.results:
            base = base_results[cand.intent_id]
            change = _classify_change(base.status, cand.status)
            if change == "REGRESSION":
                regressions.append(cand.intent_id)
            comparisons.append(
                IntentComparison(
                    intent_id=cand.intent_id,
                    name=cand.name,
                    severity=cand.severity,
                    baseline_status=base.status,
                    candidate_status=cand.status,
                    change=change,
                )
            )
            differences.extend(_flow_differences(base, cand))

        not_passing = [
            result.intent_id
            for result in cand_report.results
            if result.status is not IntentStatus.PASSED
        ]
        if not regressions and not not_passing:
            verdict, summary = "SAFE", SAFE_SUMMARY
        elif regressions:
            verdict = "UNSAFE"
            summary = (
                f"Unsafe change: {len(regressions)} regression(s) detected. "
                "Candidate violates established campus policies."
            )
        else:
            verdict = "UNSAFE"
            summary = (
                "Unsafe change: 0 regressions detected, but the candidate does not pass "
                f"all intents ({', '.join(not_passing)} not PASSED)."
            )
        return DifferentialReport(
            baseline_snapshot=str(baseline_snapshot),
            candidate_snapshot=str(candidate_snapshot),
            total_intents_checked=len(cand_report.results),
            regressions_count=len(regressions),
            regressions=regressions,
            flow_differences=differences,
            verdict=verdict,
            summary=summary,
            intent_comparisons=comparisons,
        )

    def check_mismatch(
        self, batfish_result: IntentResult, observation: ProbeObservation
    ) -> MismatchEvent:
        """Compare the twin's prediction for an intent with one probe observation.

        The prediction is taken from the result's checks whose destination
        contains ``observation.destination_ip`` (all checks if none match).
        Predicted blocked + observed DELIVERED is a ``SECURITY_LEAK``; predicted
        ACCEPTED + observed DENIED/TIMEOUT/NO_ROUTE is a ``SILENT_BLACKHOLE``.
        Mixed or non-flow predictions (ERROR, loop checks) are never mismatches.
        """
        if observation.intent_id != batfish_result.intent_id:
            raise ValueError(
                f"Observation {observation.probe_id} is for intent {observation.intent_id!r}, "
                f"not {batfish_result.intent_id!r}"
            )
        predictions = _predicted_dispositions(batfish_result, observation.destination_ip)
        observed = observation.observed_disposition
        theory = ", ".join(predictions) or batfish_result.disposition
        cone = list(batfish_result.dependency_cone)
        event: dict[str, Any] = {
            "intent_id": batfish_result.intent_id,
            "theoretical_disposition": theory,
            "observed_disposition": observed,
            "dependency_cone": cone,
            "observation_source": observation.source,
        }
        flow = f"{observation.source_node} -> {observation.destination_ip}"
        probe = f"probe {observation.probe_id} ({observation.probe_type}, {observation.source})"
        cone_text = ", ".join(cone) or "no recorded path elements"

        if not predictions:
            cause = (
                f"No flow-level prediction to compare: intent result is "
                f"{batfish_result.status.value} ({batfish_result.disposition})."
            )
            return MismatchEvent(
                **event, mismatch_detected=False, comparable=False, suspected_cause=cause
            )
        if len(predictions) > 1:
            cause = (
                f"Twin predicts mixed outcomes ({theory}) for {observation.destination_ip}; "
                f"{probe} cannot confirm or refute a single flow."
            )
            return MismatchEvent(
                **event, mismatch_detected=False, comparable=False, suspected_cause=cause
            )

        predicted_accept = predictions[0] == "ACCEPTED"
        observed_delivered = observed == "DELIVERED"
        if not predicted_accept and observed_delivered:
            blocker = (
                f"ACL/filter {batfish_result.dropping_filter}"
                if batfish_result.dropping_filter
                else f"the {predictions[0]} condition"
            )
            cause = (
                f"Twin predicts {predictions[0]} for {flow}, but {probe} delivered traffic. "
                f"{blocker} in the twin is likely missing, different, or not applied on the "
                f"real path (stale or incomplete evidence). Inspect: {cone_text}."
            )
            return MismatchEvent(
                **event,
                mismatch_detected=True,
                mismatch_type="SECURITY_LEAK",
                suspected_cause=cause,
            )
        if predicted_accept and not observed_delivered:
            cause = (
                f"Twin predicts ACCEPTED for {flow}, but {probe} observed {observed}. An element "
                "on the predicted path is likely down, misconfigured, or filtering in reality "
                f"but not in the evidence (stale link, route, or ACL). Inspect: {cone_text}."
            )
            return MismatchEvent(
                **event,
                mismatch_detected=True,
                mismatch_type="SILENT_BLACKHOLE",
                suspected_cause=cause,
            )
        cause = f"Observation agrees with the twin prediction ({predictions[0]} vs {observed})."
        return MismatchEvent(**event, mismatch_detected=False, suspected_cause=cause)


def _classify_change(base: IntentStatus, cand: IntentStatus) -> IntentChange:
    # Regressions are strictly PASSED -> FAILED. PASSED -> ERROR is reported as ERROR, not a
    # regression, but still makes the verdict UNSAFE because the candidate does not pass.
    if base is IntentStatus.PASSED and cand is IntentStatus.FAILED:
        return "REGRESSION"
    if cand is IntentStatus.PASSED:
        return "UNCHANGED" if base is IntentStatus.PASSED else "FIXED"
    if base is IntentStatus.FAILED and cand is IntentStatus.FAILED:
        return "STILL_FAILING"
    return "ERROR"


def _flow_key(outcome: CheckOutcome) -> _FlowKey:
    check = outcome.check
    return (check.src_ip, check.dst_ip, check.protocol, check.dst_port)


def _flow_differences(base: IntentResult, cand: IntentResult) -> list[FlowDifference]:
    base_flows = {_flow_key(outcome): outcome for outcome in base.checks}
    cand_flows = {_flow_key(outcome): outcome for outcome in cand.checks}
    differences: list[FlowDifference] = []
    for key in dict.fromkeys([*base_flows, *cand_flows]):
        before, after = base_flows.get(key), cand_flows.get(key)
        before_action = before.disposition if before else "ABSENT"
        after_action = after.disposition if after else "ABSENT"
        if before_action == after_action:
            continue
        regression = bool(
            before and before.passed and after and not after.passed and after.error is None
        )
        differences.append(
            FlowDifference(
                intent_id=cand.intent_id,
                src_ip=key[0],
                dst_ip=key[1],
                baseline_action=before_action,
                candidate_action=after_action,
                is_regression=regression,
                explanation=_explain(cand, key, before, after, regression),
            )
        )
    return differences


def _explain(
    result: IntentResult,
    key: _FlowKey,
    before: Optional[CheckOutcome],
    after: Optional[CheckOutcome],
    regression: bool,
) -> str:
    before_action = before.disposition if before else "ABSENT"
    after_action = after.disposition if after else "ABSENT"
    src, dst, protocol, port = key
    flow = f"{src} -> {dst} ({protocol}{'' if port is None else f'/{port}'})"
    if result.type is IntentType.LOOP_FREE:
        if regression:
            nodes = " -> ".join(after.hops) if after and after.hops else "unknown nodes"
            return f"Forwarding loop introduced by the candidate ({nodes})."
        return f"Loop check changed from {before_action} to {after_action}."
    if after is not None and after.error is not None:
        return f"{flow} could not be evaluated in the candidate: {after.error}"
    if after is None and result.status is IntentStatus.ERROR:
        return f"{flow} could not be evaluated in the candidate: {result.details}"
    if regression and result.type is IntentType.ISOLATION:
        was = "DENIED"
        if before is not None and before.dropping_filter:
            was = f"DENIED by {before.dropping_filter}"
        if after_action == "ACCEPTED":
            return (
                f"Isolation breached: {flow} was {was} in baseline but is ACCEPTED in candidate."
            )
        return (
            f"Isolation no longer ACL-enforced: {flow} was {was} in baseline but is "
            f"{after_action} in candidate."
        )
    if regression:
        dropped = ""
        if after is not None and after.dropping_filter:
            dropped = f" (dropped by {after.dropping_filter})"
        return (
            f"Connectivity lost: {flow} was ACCEPTED in baseline but is "
            f"{after_action}{dropped} in candidate."
        )
    if after is not None and after.passed:
        return f"{flow} now meets the intent ({before_action} -> {after_action})."
    return f"{flow} changed from {before_action} to {after_action}."


def _predicted_dispositions(result: IntentResult, destination_ip: str) -> list[str]:
    """Unique Batfish dispositions predicted for flows towards ``destination_ip``."""
    if not result.checks:
        # Results built without per-flow checks: fall back to the aggregate disposition.
        values = [value.strip() for value in result.disposition.split(",")]
        return list(dict.fromkeys(v for v in values if v and v not in _NON_FLOW_DISPOSITIONS))
    usable = [
        outcome
        for outcome in result.checks
        if outcome.error is None and outcome.disposition not in _NON_FLOW_DISPOSITIONS
    ]
    destination = ip_address(destination_ip)
    matching = [
        outcome
        for outcome in usable
        if destination in ip_network(outcome.check.dst_ip, strict=False)
    ]
    return list(dict.fromkeys(outcome.disposition for outcome in (matching or usable)))
