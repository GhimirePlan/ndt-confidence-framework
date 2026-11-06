"""Tests for Containerlab ACL enforcement (iptables) and the Containerlab probe runner.

No Docker or Batfish is needed: ``subprocess.run`` is replaced by scripted fakes,
and a small iptables simulator replays the rendered rules against sample flows.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from ipaddress import ip_address, ip_network
import json
from pathlib import Path
import shlex
import subprocess
from types import SimpleNamespace
from typing import Any, Callable, Optional

import pytest
import yaml

from src.intent_library import IntentSuite, load_intent_suite
from src.intent_library.schema import CandidateProbe
from src.probing import ContainerlabProbeRunner, ProbeExecutionError
import src.probing.runner as runner_module
from src.twin_builder import (
    ACL,
    ACLRule,
    Interface,
    Link,
    NetworkEvidence,
    Node,
    TwinBuilder,
    TwinVerifier,
)
from src.twin_builder import cli
from src.twin_builder.cli import main
from src.verification_core import ProbeObservation, VerificationCore

_ROOT = Path(__file__).resolve().parents[1]
_COMPLEX = _ROOT / "examples" / "thapathali_complex.json"
_INTENTS = _ROOT / "examples" / "thapathali_intents.json"
_INSTALL = "sh -c 'command -v iptables >/dev/null 2>&1 || apk add --no-cache iptables'"
_LAB = "thapathali-campus-core"


def _complex() -> NetworkEvidence:
    return NetworkEvidence.model_validate_json(_COMPLEX.read_text(encoding="utf-8"))


def _clab(evidence: NetworkEvidence, tmp_path: Path) -> dict[str, Any]:
    path = TwinBuilder().build_containerlab(evidence, tmp_path)
    return yaml.safe_load(Path(path).read_text(encoding="utf-8"))


def _exec(topology: dict[str, Any], node: str) -> list[str]:
    return topology["topology"]["nodes"][node].get("exec", [])


# --- iptables simulator ------------------------------------------------------------------------


@dataclass
class _Rule:
    chain: str
    target: str
    protocol: Optional[str] = None
    source: Optional[str] = None
    destination: Optional[str] = None
    dport: Optional[int] = None
    in_dev: Optional[str] = None
    out_dev: Optional[str] = None


def _parse_rules(commands: list[str]) -> list[_Rule]:
    rules: list[_Rule] = []
    for command in commands:
        words = shlex.split(command)
        if words[:2] != ["iptables", "-A"]:
            continue
        rule = _Rule(chain=words[2], target="")
        options = iter(words[3:])
        for flag in options:
            value = next(options)
            if flag == "-j":
                rule.target = value
            elif flag == "-p":
                rule.protocol = value
            elif flag == "-s":
                rule.source = value
            elif flag == "-d":
                rule.destination = value
            elif flag == "--dport":
                rule.dport = int(value)
            elif flag == "-i":
                rule.in_dev = value
            elif flag == "-o":
                rule.out_dev = value
            else:
                raise AssertionError(f"unexpected iptables flag {flag!r} in {command!r}")
        rules.append(rule)
    return rules


def _forward(
    rules: list[_Rule],
    *,
    src: str,
    dst: str,
    in_dev: str,
    out_dev: str,
    protocol: str = "icmp",
    dport: Optional[int] = None,
) -> str:
    """Return ACCEPT/DROP for a forwarded packet (FORWARD policy is ACCEPT)."""

    def matches(rule: _Rule) -> bool:
        return (
            (rule.protocol is None or rule.protocol == protocol)
            and (rule.source is None or ip_address(src) in ip_network(rule.source))
            and (rule.destination is None or ip_address(dst) in ip_network(rule.destination))
            and (rule.dport is None or rule.dport == dport)
            and (rule.in_dev is None or rule.in_dev == in_dev)
            and (rule.out_dev is None or rule.out_dev == out_dev)
        )

    def walk(chain: str) -> Optional[str]:
        for rule in (item for item in rules if item.chain == chain):
            if not matches(rule):
                continue
            if rule.target in ("ACCEPT", "DROP"):
                return rule.target
            if rule.target == "RETURN":
                return None
            verdict = walk(rule.target)
            if verdict is not None:
                return verdict
        return None

    return walk("FORWARD") or "ACCEPT"


# --- ACL -> iptables rendering -----------------------------------------------------------------


def test_complex_example_renders_ordered_iptables_rules(tmp_path: Path) -> None:
    commands = _exec(_clab(_complex(), tmp_path), "R1-Core-Admin")

    assert commands == [
        _INSTALL,
        "iptables -N ACL_SECURITY_POLICY_CORE",
        "iptables -A ACL_SECURITY_POLICY_CORE -s 10.0.10.0/24 -d 10.0.20.10/32 -j DROP",
        "iptables -A ACL_SECURITY_POLICY_CORE -s 10.0.40.0/24 -d 10.0.20.10/32 -j RETURN",
        "iptables -A ACL_SECURITY_POLICY_CORE -d 10.0.30.10/32 -j RETURN",
        "iptables -A ACL_SECURITY_POLICY_CORE -j RETURN",
        "iptables -A ACL_SECURITY_POLICY_CORE -j DROP",
        "iptables -A FORWARD -i eth1 -j ACL_SECURITY_POLICY_CORE",
    ]


def test_complex_example_iptables_semantics_match_the_acl(tmp_path: Path) -> None:
    rules = _parse_rules(_exec(_clab(_complex(), tmp_path), "R1-Core-Admin"))
    # On R1, eth1 faces R2 (students, faculty); eth2/eth3 face the exam and EMIS servers.
    from_r2 = {"in_dev": "eth1", "out_dev": "eth2"}

    assert _forward(rules, src="10.0.10.100", dst="10.0.20.10", **from_r2) == "DROP"
    assert _forward(rules, src="10.0.40.50", dst="10.0.20.10", **from_r2) == "ACCEPT"
    tcp_to_emis = {"in_dev": "eth1", "out_dev": "eth3", "protocol": "tcp", "dport": 443}
    assert _forward(rules, src="10.0.10.100", dst="10.0.30.10", **tcp_to_emis) == "ACCEPT"
    # The ACL is ingress on eth1 only: replies from the exam server are not filtered.
    assert _forward(rules, src="10.0.20.10", dst="10.0.10.100", in_dev="eth2", out_dev="eth1") == (
        "ACCEPT"
    )


def _acl_lab() -> NetworkEvidence:
    edge = ACL(
        name="EDGE_FILTER",
        rules=[
            ACLRule("deny", "10.1.1.0/24", "10.1.2.10/32", protocol="tcp", port=22),
            ACLRule("permit", "any", "10.1.2.0/24", protocol="icmp"),
            ACLRule("deny", "10.1.1.5", "any"),
            ACLRule("permit", "10.1.1.0/24", "any", protocol="udp", port=53),
        ],
    )
    unused = ACL(name="UNUSED", rules=[ACLRule("deny", "any", "any")])
    long_named = ACL(
        name="A_VERY_LONG_ACL_NAME_FOR_THE_CORE", rules=[ACLRule("permit", "any", "any")]
    )
    router = Node(
        name="R1",
        kind="router",
        interfaces=[
            Interface("Gi0/0", "10.1.1.1/24", applied_ingress_acl="EDGE_FILTER"),
            Interface(
                "Gi0/1",
                "10.1.2.1/24",
                applied_egress_acl="A_VERY_LONG_ACL_NAME_FOR_THE_CORE",
            ),
            Interface("Gi0/2", "10.1.3.1/24", applied_ingress_acl="EDGE_FILTER"),
        ],
        acls=[edge, unused, long_named],
    )
    hosts = [
        Node(name=f"H{index}", kind="host", interfaces=[Interface("eth1", f"10.1.{index}.10/24")])
        for index in (1, 2, 3)
    ]
    links = [
        Link("R1", "Gi0/0", "H1", "eth1"),
        Link("R1", "Gi0/1", "H2", "eth1"),
        Link("R1", "Gi0/2", "H3", "eth1"),
    ]
    return NetworkEvidence(name="acl-lab", nodes=[router, *hosts], links=links)


def test_acl_translation_protocols_ports_any_and_bindings(tmp_path: Path) -> None:
    commands = _exec(_clab(_acl_lab(), tmp_path), "R1")
    long_chain = next(c.split()[2] for c in commands if c.startswith("iptables -N ACL_A_VERY"))

    assert commands[0] == _INSTALL
    assert [c for c in commands if "ACL_EDGE_FILTER" in c] == [
        "iptables -N ACL_EDGE_FILTER",
        "iptables -A ACL_EDGE_FILTER -p tcp -s 10.1.1.0/24 -d 10.1.2.10/32 --dport 22 -j DROP",
        "iptables -A ACL_EDGE_FILTER -p icmp -d 10.1.2.0/24 -j RETURN",
        "iptables -A ACL_EDGE_FILTER -s 10.1.1.5/32 -j DROP",
        "iptables -A ACL_EDGE_FILTER -p udp -s 10.1.1.0/24 --dport 53 -j RETURN",
        "iptables -A ACL_EDGE_FILTER -j DROP",
        "iptables -A FORWARD -i eth1 -j ACL_EDGE_FILTER",
        "iptables -A FORWARD -i eth3 -j ACL_EDGE_FILTER",
    ]
    assert f"iptables -A FORWARD -o eth2 -j {long_chain}" in commands
    assert len(long_chain) <= 28
    assert long_chain.startswith("ACL_A_VERY_LONG_AC")
    assert not any("UNUSED" in command for command in commands)
    assert sum(command.startswith("iptables -N") for command in commands) == 2
    # Chains must exist before FORWARD jumps to them.
    first_jump = next(i for i, c in enumerate(commands) if c.startswith("iptables -A FORWARD"))
    assert all(not c.startswith("iptables -N") for c in commands[first_jump:])


def test_acl_translation_first_match_and_implicit_deny(tmp_path: Path) -> None:
    rules = _parse_rules(_exec(_clab(_acl_lab(), tmp_path), "R1"))

    def verdict(src: str, dst: str, in_dev: str, out_dev: str, protocol: str, dport: Any) -> str:
        return _forward(
            rules, src=src, dst=dst, in_dev=in_dev, out_dev=out_dev, protocol=protocol, dport=dport
        )

    assert verdict("10.1.1.7", "10.1.2.10", "eth1", "eth2", "tcp", 22) == "DROP"
    # 10.1.1.5 is denied for everything except ICMP to 10.1.2.0/24 (an earlier permit).
    assert verdict("10.1.1.5", "10.1.2.10", "eth1", "eth2", "icmp", None) == "ACCEPT"
    assert verdict("10.1.1.5", "10.1.2.10", "eth1", "eth2", "udp", 53) == "DROP"
    assert verdict("10.1.1.7", "10.1.3.10", "eth1", "eth3", "udp", 53) == "ACCEPT"
    # Not matched by any rule -> Cisco's implicit deny.
    assert verdict("10.1.1.7", "10.1.3.10", "eth1", "eth3", "tcp", 80) == "DROP"
    # Traffic entering an interface without an ingress ACL is not filtered by EDGE_FILTER.
    assert verdict("10.1.2.10", "10.1.3.10", "eth2", "eth3", "tcp", 80) == "ACCEPT"


def test_routers_without_applied_acls_get_no_firewall(tmp_path: Path) -> None:
    evidence = _complex()
    evidence.get_node("R1-Core-Admin").interfaces[0].applied_ingress_acl = None

    topology = _clab(evidence, tmp_path)

    for name, node in topology["topology"]["nodes"].items():
        assert not any("iptables" in command for command in node.get("exec", [])), name


# --- ContainerlabProbeRunner -------------------------------------------------------------------


class FakeRun:
    """Scripted stand-in for ``subprocess.run``."""

    def __init__(self, respond: Callable[[list[str]], Any]) -> None:
        self.respond = respond
        self.calls: list[tuple[list[str], dict[str, Any]]] = []

    def __call__(self, command: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        self.calls.append((command, kwargs))
        result = self.respond(command)
        if isinstance(result, BaseException):
            raise result
        returncode, stdout, stderr = result
        return subprocess.CompletedProcess(command, returncode, stdout, stderr)


def _probe(kind: str = "icmp", **overrides: Any) -> CandidateProbe:
    values: dict[str, Any] = {
        "probe_type": kind,
        "source_node": "Student-Lab-PC",
        "destination_ip": "10.0.20.10",
    }
    if kind == "tcp_syn":
        values["destination_port"] = 443
    values.update(overrides)
    return CandidateProbe.model_validate(values)


def _run(kind: str, result: Any, **runner_kwargs: Any) -> tuple[ProbeObservation, FakeRun]:
    fake = FakeRun(lambda command: result)
    runner = ContainerlabProbeRunner(run=fake, **runner_kwargs)
    return runner.execute_probe(_probe(kind), intent_id="INT-001"), fake


_PING_OK = (
    "PING 10.0.20.10 (10.0.20.10): 56 data bytes\n"
    "64 bytes from 10.0.20.10: seq=0 ttl=63 time=0.412 ms\n\n"
    "1 packets transmitted, 1 packets received, 0% packet loss\n"
)
_PING_LOST = "1 packets transmitted, 0 packets received, 100% packet loss\n"


def test_icmp_probe_delivered_with_exact_command() -> None:
    observation, fake = _run("icmp", (0, _PING_OK, ""))

    [(command, kwargs)] = fake.calls
    container = "clab-thapathali-campus-core-Student-Lab-PC"
    assert command == ["docker", "exec", container, "ping", "-c", "1", "-W", "1", "10.0.20.10"]
    assert kwargs == {"capture_output": True, "text": True, "timeout": 2.0, "check": False}
    assert observation.observed_disposition == "DELIVERED"
    assert observation.latency_ms == pytest.approx(0.412)
    assert observation.source == "containerlab"
    assert (observation.intent_id, observation.source_node) == ("INT-001", "Student-Lab-PC")
    assert observation.probe_id.startswith("INT-001-icmp-")
    assert datetime.fromisoformat(observation.timestamp).tzinfo is not None


@pytest.mark.parametrize(
    ("result", "expected"),
    [
        ((1, _PING_LOST, ""), "TIMEOUT"),
        ((1, "", "ping: sendto: Network unreachable"), "NO_ROUTE"),
        ((1, "From 10.0.12.1 icmp_seq=1 Destination Host Unreachable", ""), "NO_ROUTE"),
        ((1, "", "ping: sendmsg: Operation not permitted"), "DENIED"),
        (subprocess.TimeoutExpired(cmd="ping", timeout=2.0), "TIMEOUT"),
    ],
)
def test_icmp_probe_failures(result: Any, expected: str) -> None:
    observation, _ = _run("icmp", result)

    assert observation.observed_disposition == expected
    assert observation.latency_ms is None


@pytest.mark.parametrize(
    ("result", "expected"),
    [
        ((0, "", "10.0.20.10 (10.0.20.10:443) open"), "DELIVERED"),
        ((1, "", "nc: 10.0.20.10 (10.0.20.10:443): Connection refused"), "DELIVERED"),
        ((1, "", "nc: 10.0.20.10 (10.0.20.10:443): Connection timed out"), "TIMEOUT"),
        ((1, "", "nc: timeout"), "TIMEOUT"),
        ((1, "", "nc: 10.0.20.10 (10.0.20.10:443): No route to host"), "NO_ROUTE"),
        ((1, "", "nc: can't connect to remote host"), "DENIED"),
    ],
)
def test_tcp_syn_probe(result: Any, expected: str) -> None:
    observation, fake = _run("tcp_syn", result)

    assert fake.calls[0][0][3:] == ["nc", "-zv", "-w", "1", "10.0.20.10", "443"]
    assert observation.observed_disposition == expected


_TRACE_OK = (
    "traceroute to 10.0.20.10 (10.0.20.10), 5 hops max, 46 byte packets\n"
    " 1  10.0.10.1  0.211 ms\n"
    " 2  10.0.12.1  0.334 ms\n"
    " 3  10.0.20.10  0.401 ms\n"
)


@pytest.mark.parametrize(
    ("output", "hops", "expected"),
    [
        (_TRACE_OK, ["10.0.10.1", "10.0.12.1", "10.0.20.10"], "DELIVERED"),
        (
            "traceroute to 10.0.20.10\n 1  10.0.10.1  0.2 ms\n 2  *\n 3  *\n 4  *\n 5  *\n",
            ["10.0.10.1"],
            "TIMEOUT",
        ),
        (
            "traceroute to 10.0.20.10\n 1  10.0.10.1  0.2 ms\n 2  10.0.12.1  0.3 ms !X\n",
            ["10.0.10.1", "10.0.12.1"],
            "DENIED",
        ),
        (
            "traceroute to 10.9.9.9\n 1  10.0.10.1  0.2 ms !H\n",
            ["10.0.10.1"],
            "NO_ROUTE",
        ),
    ],
)
def test_traceroute_probe_parses_hops(output: str, hops: list[str], expected: str) -> None:
    observation, fake = _run("traceroute", (0, output, ""))

    command, kwargs = fake.calls[0]
    assert command[3:] == ["traceroute", "-n", "-q", "1", "-w", "1", "-m", "5", "10.0.20.10"]
    assert kwargs["timeout"] == 7.0
    assert observation.observed_hops == hops
    assert observation.observed_disposition == expected


@pytest.mark.parametrize(
    ("result", "message"),
    [
        (FileNotFoundError("docker"), "Docker is required"),
        ((1, "", "Error: No such container: clab-x-Student-Lab-PC"), "deployed"),
        ((1, "", "Error response from daemon: container abc is not running"), "is not running"),
        ((127, "", 'exec: "nc": executable file not found in $PATH'), "probe tool"),
        (
            (1, "", "permission denied while trying to connect to the Docker daemon socket"),
            "permission denied",
        ),
    ],
)
def test_probe_execution_errors(result: Any, message: str) -> None:
    with pytest.raises(ProbeExecutionError, match=message):
        _run("icmp", result)


def test_runner_options_and_validation() -> None:
    observation, fake = _run(
        "icmp", (0, _PING_OK, ""), lab_name="my-lab", docker_command=("sudo", "docker")
    )

    assert fake.calls[0][0][:3] == ["sudo", "docker", "exec"]
    assert fake.calls[0][0][3] == "clab-my-lab-Student-Lab-PC"
    assert observation.observed_disposition == "DELIVERED"
    with pytest.raises(ValueError, match="lab name"):
        ContainerlabProbeRunner("bad lab; rm -rf /")
    with pytest.raises(ValueError, match="docker_command"):
        ContainerlabProbeRunner(docker_command=())
    with pytest.raises(ValueError, match="timeout"):
        ContainerlabProbeRunner(run=FakeRun(lambda c: (0, "", ""))).execute_probe(_probe(), 0)


# --- Verification Core: live mismatch ----------------------------------------------------------


def _answer(rows: list[dict[str, Any]]) -> SimpleNamespace:
    return SimpleNamespace(answer=lambda: SimpleNamespace(frame=lambda: rows))


class PolicySession:
    """Fake Batfish: students -> exam DB is DENIED by SECURITY_POLICY_CORE, else ACCEPTED."""

    def __init__(self) -> None:
        self.q = SimpleNamespace(
            fileParseStatus=lambda: _answer([{"File_Name": "configs/R1.cfg", "Status": "PASSED"}]),
            initIssues=lambda: _answer([]),
            traceroute=self._traceroute,
            detectLoops=lambda: _answer([]),
        )

    def set_network(self, name: str) -> str:
        return name

    def init_snapshot(self, upload: str, name: str, overwrite: bool) -> str:
        return name

    def _traceroute(self, startLocation: str, headers: dict[str, Any]) -> SimpleNamespace:
        source = ip_network(headers["srcIps"], strict=False)
        denied = source.subnet_of(ip_network("10.0.10.0/24")) and headers["dstIps"].startswith(
            "10.0.20.10"
        )
        step = SimpleNamespace(
            action="DENIED" if denied else "ACCEPTED",
            detail=SimpleNamespace(filter="SECURITY_POLICY_CORE") if denied else None,
        )
        trace = SimpleNamespace(
            disposition="DENIED_IN" if denied else "ACCEPTED",
            hops=[SimpleNamespace(node="r1-core-admin", steps=[step])],
        )
        return _answer([{"Traces": [trace]}])


def _verifier() -> TwinVerifier:
    session = PolicySession()
    return TwinVerifier(session_factory=lambda h, p: session, header_factory=lambda **kw: kw)


@pytest.fixture
def snapshot(tmp_path: Path) -> Path:
    return Path(TwinBuilder().build_batfish_snapshot(_complex(), tmp_path / "twin"))


@pytest.fixture
def suite() -> IntentSuite:
    return load_intent_suite(_INTENTS)


class ScriptedRunner:
    """Probe runner returning a fixed disposition per intent, or raising."""

    def __init__(self, outcomes: dict[str, str | Exception]) -> None:
        self.outcomes = outcomes
        self.calls: list[tuple[str, float]] = []

    def execute_probe(
        self,
        probe_spec: CandidateProbe,
        timeout: float = 2.0,
        *,
        intent_id: str = "AD-HOC",
        probe_id: Optional[str] = None,
    ) -> ProbeObservation:
        self.calls.append((intent_id, timeout))
        outcome = self.outcomes[intent_id]
        if isinstance(outcome, Exception):
            raise outcome
        return ProbeObservation(
            probe_id=f"{intent_id}-p",
            intent_id=intent_id,
            source_node=probe_spec.source_node,
            destination_ip=probe_spec.destination_ip,
            probe_type=probe_spec.probe_type,
            observed_disposition=outcome,  # type: ignore[arg-type]
            timestamp="2026-10-31T09:00:00+00:00",
            source="containerlab",
        )


def test_verify_mismatch_live_agreement(snapshot: Path, suite: IntentSuite) -> None:
    core = VerificationCore(_verifier())
    runner = ScriptedRunner({"INT-001": "TIMEOUT", "INT-002": "DELIVERED"})

    events = core.verify_mismatch_live(
        snapshot, suite, _complex(), _LAB, probe_runner=runner, timeout=3.0
    )

    assert runner.calls == [("INT-001", 3.0), ("INT-002", 3.0)]
    assert [(e.intent_id, e.mismatch_detected, e.comparable) for e in events] == [
        ("INT-001", False, True),
        ("INT-002", False, True),
    ]
    assert events[0].theoretical_disposition == "DENIED"
    assert events[1].theoretical_disposition == "ACCEPTED"
    assert set(core.observations) == {"INT-001", "INT-002"}
    assert core.probe_errors == {}
    assert core.last_report is not None and core.last_report.passed_count == 4


def test_verify_mismatch_live_detects_leak_and_records_probe_errors(
    snapshot: Path, suite: IntentSuite
) -> None:
    core = VerificationCore(_verifier())
    runner = ScriptedRunner(
        {"INT-001": "DELIVERED", "INT-002": ProbeExecutionError("No such container")}
    )

    [event] = core.verify_mismatch_live(snapshot, suite, _complex(), _LAB, probe_runner=runner)

    assert (event.intent_id, event.mismatch_type) == ("INT-001", "SECURITY_LEAK")
    assert "SECURITY_POLICY_CORE" in event.suspected_cause
    assert core.probe_errors == {"INT-002": "No such container"}


def test_verify_mismatch_live_uses_containerlab_runner_by_default(
    snapshot: Path, suite: IntentSuite, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = FakeRun(lambda command: (1, _PING_LOST, "") if "ping" in command else (0, "open", ""))
    monkeypatch.setattr(runner_module.subprocess, "run", fake)

    events = VerificationCore(_verifier()).verify_mismatch_live(
        snapshot, suite, _complex(), "campus-lab"
    )

    assert [command[2] for command, _ in fake.calls] == [
        "clab-campus-lab-Student-Lab-PC",
        "clab-campus-lab-Student-Lab-PC",
    ]
    assert [e.observed_disposition for e in events] == ["TIMEOUT", "DELIVERED"]
    assert not any(e.mismatch_detected for e in events)


# --- CLI check-mismatch ------------------------------------------------------------------------


def _patch_cli(monkeypatch: pytest.MonkeyPatch, respond: Callable[[list[str]], Any]) -> list[Any]:
    created: list[Any] = []
    monkeypatch.setattr(cli, "TwinVerifier", lambda host, port: _verifier())

    def runner_factory(
        lab_name: str, *, docker_command: tuple[str, ...]
    ) -> ContainerlabProbeRunner:
        created.append((lab_name, docker_command))
        return ContainerlabProbeRunner(
            lab_name, docker_command=docker_command, run=FakeRun(respond)
        )

    monkeypatch.setattr(cli, "ContainerlabProbeRunner", runner_factory)
    return created


def _mismatch_args(snapshot: Path, *extra: str) -> list[str]:
    return ["check-mismatch", str(snapshot), str(_INTENTS), "--evidence", str(_COMPLEX), *extra]


def _lab_respond(ping_delivered: bool) -> Callable[[list[str]], Any]:
    def respond(command: list[str]) -> Any:
        if "ping" in command:
            return (0, _PING_OK, "") if ping_delivered else (1, _PING_LOST, "")
        return (1, "", "nc: 10.0.30.10 (10.0.30.10:443): Connection refused")

    return respond


def test_cli_check_mismatch_agreement(
    snapshot: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    created = _patch_cli(monkeypatch, _lab_respond(ping_delivered=False))

    assert main(_mismatch_args(snapshot)) == 0

    output = capsys.readouterr().out
    assert created == [(_LAB, ("docker",))]
    assert "Containerlab lab : thapathali-campus-core" in output
    assert "INTENT   PROBE" in output and "BATFISH THEORY  CONTAINERLAB REALITY  STATUS" in output
    assert "INT-001  icmp Student-Lab-PC->10.0.20.10" in output
    assert "DENIED          TIMEOUT               AGREEMENT" in output
    assert "tcp_syn Student-Lab-PC->10.0.30.10:443" in output
    assert "ACCEPTED        DELIVERED             AGREEMENT" in output
    assert "Skipped (no candidate_probe): INT-003, INT-004" in output
    assert "[AGREEMENT: TWIN MATCHES LAB]" in output


def test_cli_check_mismatch_reports_mismatch_and_json(
    tmp_path: Path,
    snapshot: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    created = _patch_cli(monkeypatch, _lab_respond(ping_delivered=True))
    report = tmp_path / "out" / "mismatch.json"

    exit_code = main(
        _mismatch_args(
            snapshot, "--lab-name", "lab2", "--sudo", "--timeout", "4", "--json-out", str(report)
        )
    )

    output = capsys.readouterr().out
    assert exit_code == 1
    assert created == [("lab2", ("sudo", "docker"))]
    assert "DENIED          DELIVERED             MISMATCH (SECURITY_LEAK)" in output
    assert "ACL/filter SECURITY_POLICY_CORE" in output
    assert "[MISMATCH: TWIN AND LAB DISAGREE]" in output
    data = json.loads(report.read_text(encoding="utf-8"))
    assert data["lab_name"] == "lab2"
    assert data["events"][0]["mismatch_type"] == "SECURITY_LEAK"
    assert data["observations"]["INT-001"]["observed_disposition"] == "DELIVERED"
    assert data["probe_errors"] == {}


def test_cli_check_mismatch_probe_errors(
    snapshot: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _patch_cli(
        monkeypatch, lambda command: (1, "", f"Error: No such container: {command[2]}")
    )

    assert main(_mismatch_args(snapshot)) == 1

    output = capsys.readouterr().out
    assert "PROBE ERROR" in output
    assert "No such container: clab-thapathali-campus-core-Student-Lab-PC" in output
    assert "errors 2" in output
    assert "[INCOMPLETE: SOME PROBES FAILED TO RUN]" in output


def test_cli_check_mismatch_input_validation(
    snapshot: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _patch_cli(monkeypatch, _lab_respond(ping_delivered=False))

    with pytest.raises(SystemExit) as error:
        main(_mismatch_args(snapshot, "--timeout", "0"))
    assert error.value.code == 2
    assert "--timeout must be positive" in capsys.readouterr().err

    with pytest.raises(SystemExit) as error:
        main(["check-mismatch", str(snapshot), str(_INTENTS)])
    assert error.value.code == 2
    assert "--evidence" in capsys.readouterr().err
