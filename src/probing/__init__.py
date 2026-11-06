"""Probing: execution of authorised probes in the emulated twin.

``runner`` executes a given probe ("the hands"). Probe *selection* by expected
uncertainty reduction (Component 06) will live in ``probing.selector``.
"""

from .runner import ContainerlabProbeRunner, ProbeExecutionError

__all__ = ["ContainerlabProbeRunner", "ProbeExecutionError"]
