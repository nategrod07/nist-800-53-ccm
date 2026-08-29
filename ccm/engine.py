"""Runs the control catalog against its collectors and aggregates results.

Kept intentionally thin: it picks the collector matching the target's
platform, resolves a "module.function" string into a callable, and turns
whatever that callable returns (or raises) into a ControlResult. The
actual compliance logic lives in the collectors themselves
(ccm/collectors/<platform>/*.py).
"""

from __future__ import annotations

import importlib
import logging
from typing import Callable

from ccm.models import AssessmentObjective, Control, ControlResult, ObjectiveStatus
from ccm.target import Target
from ccm.transport import Transport

logger = logging.getLogger(__name__)

CollectorFn = Callable[[Transport], "list[AssessmentObjective]"]


class AssessmentEngine:
    """Executes every control in a catalog against one target.

    The engine owns the target and hands its transport to each collector,
    so the same catalog can be assessed against this machine or a remote
    host without any collector knowing the difference.
    """

    def __init__(self, controls: list[Control], target: Target) -> None:
        self._controls = controls
        self._target = target

    def run(self) -> list[ControlResult]:
        return [self._run_one(control) for control in self._controls]

    def _run_one(self, control: Control) -> ControlResult:
        implementation = control.implementation_for(self._target.platform)
        if implementation is None:
            # In scope for this catalog, but not automatable on this kind
            # of system yet. Reported as missing evidence rather than
            # skipped, so partial fleet coverage stays visible instead of
            # looking like a clean run.
            return ControlResult(
                control=control,
                objectives=[_no_collector_objective(self._target.platform)],
            )

        try:
            collector = self._resolve(implementation.collector)
        except (ImportError, AttributeError) as exc:
            return ControlResult(
                control=control,
                objectives=[_collector_error_objective(exc)],
                remediation=implementation.remediation,
            )

        try:
            objectives = collector(self._target.transport)
        except Exception as exc:
            # A single collector raising an exception (an unexpected command
            # result, a parsing edge case) shouldn't take down the whole
            # assessment run. It gets recorded as unavailable evidence for
            # this one control instead.
            logger.exception("collector for %s raised an unexpected error", control.id)
            objectives = [_collector_error_objective(exc)]

        return ControlResult(
            control=control,
            objectives=objectives,
            remediation=implementation.remediation,
        )

    @staticmethod
    def _resolve(dotted_path: str) -> CollectorFn:
        module_path, _, function_name = dotted_path.rpartition(".")
        module = importlib.import_module(module_path)
        return getattr(module, function_name)


def _no_collector_objective(platform: str) -> AssessmentObjective:
    return AssessmentObjective(
        description="Evidence collection",
        status=ObjectiveStatus.NOT_COLLECTED,
        evidence=f"No collector is implemented for platform '{platform}'.",
        remediation=(
            f"This control is in scope but cannot be assessed automatically on {platform}. "
            "Collect evidence manually, or add a collector for this platform to the catalog."
        ),
    )


def _collector_error_objective(exc: Exception) -> AssessmentObjective:
    return AssessmentObjective(
        description="Evidence collection",
        status=ObjectiveStatus.NOT_COLLECTED,
        evidence=f"collector raised an unexpected error: {exc!r}",
    )
