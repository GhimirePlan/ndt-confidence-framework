"""Low-level execution of probes inside a running Containerlab lab.

This is "the hands", not "the brain": it runs one given ``CandidateProbe`` with
``docker exec`` and reports what happened. Choosing which probe to run
(Component 06, ``probing.selector``) is deliberately out of scope.

Only containers of a local lab (``clab-<lab>-<node>``) are touched; commands are
argument lists, never shell strings, and no production device is contacted.
"""

from __future__ import annotations

from datetime import datetime, timezone
import re
import subprocess
from typing import Callable, Optional, Sequence
import uuid

from ._deps import CandidateProbe, ObservedDisposition, ProbeObservation

RunFunction = Callable[..., "subprocess.CompletedProcess[str]"]

_NAME_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")
_TRACEROUTE_MAX_HOPS = 5
_TOOL_WAIT_SECONDS = 1
_LATENCY = re.compile(r"time[=<]\s*([\d.]+)\s*ms")
_HOP_LINE = re.compile(r"^\s*(\d+)\s+(.*)$")
_IPV4 = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
_UNREACHABLE = re.compile(r"unreachable|no route", re.IGNORECASE)
_FILTERED = re.compile(r"prohibited|filtered|not permitted", re.IGNORECASE)
_REFUSED = re.compile(r"refused", re.IGNORECASE)
_TIMED_OUT = re.compile(r"timed? ?out", re.IGNORECASE)
_DOCKER_FAILURES = (
    "no such container",
    "error response from daemon",
    "is not running",
    "oci runtime exec failed",
    "executable file not found",
    "permission denied while trying to connect",
    "cannot connect to the docker daemon",
)


class ProbeExecutionError(RuntimeError):
    """Raised when a probe cannot be run at all (Docker, container, or tool missing)."""


class ContainerlabProbeRunner:
    """Execute ``CandidateProbe`` templates in ``clab-<lab_name>-<node>`` containers.

    ``docker_command`` may be ``("sudo", "docker")`` when the user is not in the
    docker group. ``run`` replaces :func:`subprocess.run` (used by tests).
    """

    def __init__(
        self,
        lab_name: str = "thapathali-campus-core",
        *,
        docker_command: Sequence[str] = ("docker",),
        run: Optional[RunFunction] = None,
    ) -> None:
        if not _NAME_PATTERN.fullmatch(lab_name):
            raise ValueError(f"Invalid Containerlab lab name: {lab_name!r}")
        if not docker_command:
            raise ValueError("docker_command must not be empty")
        self.lab_name = lab_name
        self.docker_command = tuple(docker_command)
        self._run = run if run is not None else subprocess.run

    def container_name(self, node: str) -> str:
        """Return Containerlab's default container name for ``node``."""
        return f"clab-{self.lab_name}-{node}"

    def build_command(self, probe_spec: CandidateProbe) -> list[str]:
        """Return the ``docker exec`` argument list for ``probe_spec``."""
        wait = str(_TOOL_WAIT_SECONDS)
        destination = probe_spec.destination_ip
        if probe_spec.probe_type == "icmp":
            tool = ["ping", "-c", "1", "-W", wait, destination]
        elif probe_spec.probe_type == "tcp_syn":
            tool = ["nc", "-zv", "-w", wait, destination, str(probe_spec.destination_port)]
        else:
            # -q 1 (one probe per hop) keeps the worst case at max_hops x wait seconds.
            tool = ["traceroute", "-n", "-q", "1", "-w", wait]
            tool += ["-m", str(_TRACEROUTE_MAX_HOPS), destination]
        return [
            *self.docker_command,
            "exec",
            self.container_name(probe_spec.source_node),
            *tool,
        ]

    def execute_probe(
        self,
        probe_spec: CandidateProbe,
        timeout: float = 2.0,
        *,
        intent_id: str = "AD-HOC",
        probe_id: Optional[str] = None,
    ) -> ProbeObservation:
        """Run ``probe_spec`` and return a validated ``ProbeObservation``.

        ``timeout`` bounds the ``docker exec`` call for ICMP/TCP probes; traceroute
        gets at least enough time for every hop. A probe that exceeds it is
        reported as ``TIMEOUT``. Raises :class:`ProbeExecutionError` when Docker,
        the container, or the probe tool is unavailable.
        """
        if timeout <= 0:
            raise ValueError("timeout must be positive")
        command = self.build_command(probe_spec)
        wall_clock = timeout
        if probe_spec.probe_type == "traceroute":
            wall_clock = max(timeout, _TRACEROUTE_MAX_HOPS * _TOOL_WAIT_SECONDS + 2.0)

        latency: Optional[float] = None
        hops: list[str] = []
        try:
            completed = self._run(
                command, capture_output=True, text=True, timeout=wall_clock, check=False
            )
        except FileNotFoundError as error:
            raise ProbeExecutionError(
                f"{self.docker_command[0]!r} was not found; Docker is required to run "
                "Containerlab probes"
            ) from error
        except subprocess.TimeoutExpired:
            disposition: ObservedDisposition = "TIMEOUT"
        else:
            output = f"{completed.stdout or ''}\n{completed.stderr or ''}"
            self._raise_for_docker_failure(completed.returncode, output, probe_spec)
            if probe_spec.probe_type == "icmp":
                disposition = _icmp_disposition(completed.returncode, output)
                if disposition == "DELIVERED":
                    match = _LATENCY.search(output)
                    latency = float(match.group(1)) if match else None
            elif probe_spec.probe_type == "tcp_syn":
                disposition = _tcp_disposition(completed.returncode, output)
            else:
                hops, disposition = _traceroute_result(output, probe_spec.destination_ip)

        return ProbeObservation(
            probe_id=probe_id or f"{intent_id}-{probe_spec.probe_type}-{uuid.uuid4().hex[:8]}",
            intent_id=intent_id,
            source_node=probe_spec.source_node,
            destination_ip=probe_spec.destination_ip,
            probe_type=probe_spec.probe_type,
            observed_disposition=disposition,
            timestamp=datetime.now(timezone.utc).isoformat(timespec="seconds"),
            source="containerlab",
            latency_ms=latency,
            observed_hops=hops,
        )

    def _raise_for_docker_failure(
        self, returncode: int, output: str, probe_spec: CandidateProbe
    ) -> None:
        container = self.container_name(probe_spec.source_node)
        lowered = output.lower()
        if returncode in (126, 127) or any(marker in lowered for marker in _DOCKER_FAILURES):
            detail = output.strip().splitlines()[-1] if output.strip() else f"exit {returncode}"
            raise ProbeExecutionError(
                f"Cannot run {probe_spec.probe_type} probe in {container}: {detail}. "
                f"Is the '{self.lab_name}' lab deployed (containerlab deploy) and does the "
                "container provide the probe tool?"
            )


def _icmp_disposition(returncode: int, output: str) -> ObservedDisposition:
    if returncode == 0:
        return "DELIVERED"
    if _UNREACHABLE.search(output):
        return "NO_ROUTE"
    if _FILTERED.search(output):
        return "DENIED"
    # A silently dropped echo (e.g. iptables DROP) is indistinguishable from loss.
    return "TIMEOUT"


def _tcp_disposition(returncode: int, output: str) -> ObservedDisposition:
    if returncode == 0:
        return "DELIVERED"
    if _REFUSED.search(output):
        # A RST came back: the network delivered the SYN; only the port is closed.
        return "DELIVERED"
    if _UNREACHABLE.search(output):
        return "NO_ROUTE"
    if _TIMED_OUT.search(output):
        return "TIMEOUT"
    return "DENIED"


def _traceroute_result(output: str, destination: str) -> tuple[list[str], ObservedDisposition]:
    hops: list[str] = []
    annotations: list[str] = []
    for line in output.splitlines():
        match = _HOP_LINE.match(line)
        if match is None:
            continue
        rest = match.group(2)
        address = _IPV4.search(rest)
        if address is not None:
            hops.append(address.group(1))
        annotations.extend(re.findall(r"!([A-Z])", rest))
    if destination in hops:
        return hops, "DELIVERED"
    if any(code in ("X", "A", "C") for code in annotations):
        return hops, "DENIED"
    if any(code in ("H", "N") for code in annotations):
        return hops, "NO_ROUTE"
    return hops, "TIMEOUT"
