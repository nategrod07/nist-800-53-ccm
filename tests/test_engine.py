"""Tests for ccm/engine.py, specifically that it stays resilient.

A single broken collector should degrade to a NOT_COLLECTED result for its
own control, not blow up the entire assessment run.
"""

import sys
import types

from ccm.engine import AssessmentEngine
from ccm.models import AssessmentObjective, Control, ObjectiveStatus


def _register_fake_module(name: str, **attrs) -> None:
    module = types.ModuleType(name)
    for attr_name, value in attrs.items():
        setattr(module, attr_name, value)
    sys.modules[name] = module


def _passing_collector() -> list[AssessmentObjective]:
    return [AssessmentObjective(description="ok", status=ObjectiveStatus.PASS, evidence="evidence")]


def _broken_collector() -> list[AssessmentObjective]:
    raise RuntimeError("simulated collector failure")


def test_engine_runs_a_passing_collector():
    _register_fake_module("tests._fake_passing", passing=_passing_collector)
    control = Control(
        id="T-1", family="T", title="Test", description="d", collector="tests._fake_passing.passing"
    )

    results = AssessmentEngine([control]).run()

    assert len(results) == 1
    assert results[0].objectives[0].status == ObjectiveStatus.PASS


def test_engine_survives_a_collector_that_raises():
    _register_fake_module("tests._fake_broken", broken=_broken_collector)
    control = Control(
        id="T-2", family="T", title="Test", description="d", collector="tests._fake_broken.broken"
    )

    results = AssessmentEngine([control]).run()

    assert len(results) == 1
    assert results[0].objectives[0].status == ObjectiveStatus.NOT_COLLECTED


def test_engine_reports_unresolvable_collector_path():
    control = Control(
        id="T-3", family="T", title="Test", description="d", collector="tests.does_not_exist.nope"
    )

    results = AssessmentEngine([control]).run()

    assert results[0].objectives[0].status == ObjectiveStatus.NOT_COLLECTED
