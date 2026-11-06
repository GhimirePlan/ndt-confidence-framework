"""Access to the Intent Library and Verification Core models from ``probing``.

Same layout shim as ``intent_library._twin``: relative imports in the ``src.``
layout (tests), absolute imports when installed.
"""

if __package__ and "." in __package__:
    from ..intent_library.schema import CandidateProbe
    from ..verification_core.schema import ObservedDisposition, ProbeObservation
else:
    from intent_library.schema import CandidateProbe  # type: ignore[no-redef]
    from verification_core.schema import (  # type: ignore[no-redef]
        ObservedDisposition,
        ProbeObservation,
    )

__all__ = ["CandidateProbe", "ObservedDisposition", "ProbeObservation"]
