"""Runs the control catalog against its collectors and aggregates results.

Kept intentionally thin: it knows how to resolve a "module.function" string
into a callable, and how to turn whatever that callable returns (or raises)
into a ControlResult. The actual compliance logic lives in the collectors
themselves (ccm/collectors/*.py).
"""

from __future__ import annotations

import importlib
import logging
from typing import Callable

from ccm.models import AssessmentObjective, Control, ControlResult, ObjectiveStatus

logger = logging.getLogger(__name__)

CollectorFn = Callable[[], "list[AssessmentObjective]"]


class AssessmentEngine:
    """Executes every control in a catalog and collects its results."""

    def __init__(self, controls: list[Control]) -> None:
        self._controls = controls

    def run(self) -> list[ControlResult]:
        return [self._run_one(control) for control in self._controls]

    def _run_one(self, control: Control) -> ControlResult:
        try:
            collector = self._resolve(control.collector)
        except (ImportError, AttributeError) as exc:
            return ControlResult(control=control, objectives=[_collector_error_objective(exc)])

        try:
            objectives = collector()
        except Exception as exc:
            # A single collector raising an exception (an unexpected command
            # result, a parsing edge case) shouldn't take down the whole
            # assessment run. It gets recorded as unavailable evidence for
            # this one control instead.
            logger.exception("collector for %s raised an unexpected error", control.id)
            objectives = [_collector_error_objective(exc)]

        return ControlResult(control=control, objectives=objectives)

    @staticmethod
    def _resolve(dotted_path: str) -> CollectorFn:
        module_path, _, function_name = dotted_path.rpartition(".")
        module = importlib.import_module(module_path)
        return getattr(module, function_name)


def _collector_error_objective(exc: Exception) -> AssessmentObjective:
    return AssessmentObjective(
        description="Evidence collection",
        status=ObjectiveStatus.NOT_COLLECTED,
        evidence=f"collector raised an unexpected error: {exc!r}",
    )
