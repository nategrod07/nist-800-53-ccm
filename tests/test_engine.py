"""Tests for ccm/engine.py, specifically that it stays resilient.

A single broken collector should degrade to a NOT_COLLECTED result for its
own control, not blow up the entire assessment run.
"""

import sys
import types

from ccm.engine import AssessmentEngine
from ccm.models import AssessmentObjective, Control, ObjectiveStatus
from tests.fakes import FakeTransport, result


def _register_fake_module(name: str, **attrs) -> None:
    module = types.ModuleType(name)
    for attr_name, value in attrs.items():
        setattr(module, attr_name, value)
    sys.modules[name] = module


def _transport() -> FakeTransport:
    return FakeTransport(result(stdout="unused"))


def _passing_collector(transport) -> list[AssessmentObjective]:
    return [AssessmentObjective(description="ok", status=ObjectiveStatus.PASS, evidence="evidence")]


def _broken_collector(transport) -> list[AssessmentObjective]:
    raise RuntimeError("simulated collector failure")


def _transport_using_collector(transport) -> list[AssessmentObjective]:
    outcome = transport.run(["some-command"])
    return [AssessmentObjective(description="ok", status=ObjectiveStatus.PASS, evidence=outcome.stdout)]


def test_engine_runs_a_passing_collector():
    _register_fake_module("tests._fake_passing", passing=_passing_collector)
    control = Control(
        id="T-1", family="T", title="Test", description="d", collector="tests._fake_passing.passing"
    )

    results = AssessmentEngine([control], _transport()).run()

    assert len(results) == 1
    assert results[0].objectives[0].status == ObjectiveStatus.PASS


def test_engine_survives_a_collector_that_raises():
    _register_fake_module("tests._fake_broken", broken=_broken_collector)
    control = Control(
        id="T-2", family="T", title="Test", description="d", collector="tests._fake_broken.broken"
    )

    results = AssessmentEngine([control], _transport()).run()

    assert len(results) == 1
    assert results[0].objectives[0].status == ObjectiveStatus.NOT_COLLECTED


def test_engine_reports_unresolvable_collector_path():
    control = Control(
        id="T-3", family="T", title="Test", description="d", collector="tests.does_not_exist.nope"
    )

    results = AssessmentEngine([control], _transport()).run()

    assert results[0].objectives[0].status == ObjectiveStatus.NOT_COLLECTED


def test_engine_hands_its_transport_to_the_collector():
    _register_fake_module("tests._fake_transport_user", uses=_transport_using_collector)
    control = Control(
        id="T-4", family="T", title="Test", description="d", collector="tests._fake_transport_user.uses"
    )
    transport = FakeTransport(result(stdout="evidence from the target"))

    results = AssessmentEngine([control], transport).run()

    # The collector's evidence came through the transport it was given,
    # which is what lets one catalog run against any reachable host.
    assert results[0].objectives[0].evidence == "evidence from the target"
    assert transport.calls == [["some-command"]]
