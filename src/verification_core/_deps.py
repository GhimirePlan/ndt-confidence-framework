"""Access to Components 02 and 03 (and the probe runner) from the Verification Core.

Mirrors ``intent_library._twin``: relative imports in the ``src.`` layout (tests),
absolute imports when installed, so every component shares one copy of each class.
"""

from typing import Any

if __package__ and "." in __package__:
    from ..intent_library import (
        EndpointGroupRegistry,
        IntentResult,
        IntentStatus,
        IntentSuite,
        IntentType,
        SuiteEvaluationReport,
        auto_discover_groups,
    )
    from ..intent_library.evaluator import IntentEvaluator
    from ..intent_library.schema import CandidateProbe, CheckOutcome, Severity
    from ..twin_builder.schema import NetworkEvidence
    from ..twin_builder.verifier import TwinVerifier
else:
    from intent_library import (  # type: ignore[no-redef]
        EndpointGroupRegistry,
        IntentResult,
        IntentStatus,
        IntentSuite,
        IntentType,
        SuiteEvaluationReport,
        auto_discover_groups,
    )
    from intent_library.evaluator import IntentEvaluator  # type: ignore[no-redef]
    from intent_library.schema import (  # type: ignore[no-redef]
        CandidateProbe,
        CheckOutcome,
        Severity,
    )
    from twin_builder.schema import NetworkEvidence  # type: ignore[no-redef]
    from twin_builder.verifier import TwinVerifier  # type: ignore[no-redef]


def load_probe_runner() -> tuple[Any, type[Exception]]:
    """Return ``(ContainerlabProbeRunner, ProbeExecutionError)``, imported lazily.

    ``probing`` imports ``verification_core.schema``, so importing it at module
    load time would be circular.
    """
    if __package__ and "." in __package__:
        from ..probing.runner import ContainerlabProbeRunner, ProbeExecutionError
    else:
        from probing.runner import (  # type: ignore[no-redef]
            ContainerlabProbeRunner,
            ProbeExecutionError,
        )
    return ContainerlabProbeRunner, ProbeExecutionError


__all__ = [
    "CandidateProbe",
    "CheckOutcome",
    "EndpointGroupRegistry",
    "IntentEvaluator",
    "IntentResult",
    "IntentStatus",
    "IntentSuite",
    "IntentType",
    "NetworkEvidence",
    "Severity",
    "SuiteEvaluationReport",
    "TwinVerifier",
    "auto_discover_groups",
    "load_probe_runner",
]
