"""Tests for ccm/engine.py, specifically that it stays resilient.

A single broken collector should degrade to a NOT_COLLECTED result for its
own control, not blow up the entire assessment run.
"""

import sys
import types

from ccm.engine import AssessmentEngine
from ccm.models import AssessmentObjective, ObjectiveStatus, PlatformImplementation
from ccm.target import LINUX, MACOS
from tests.fakes import FakeTransport, make_control, make_target, result


def _register_fake_module(name: str, **attrs) -> None:
    module = types.ModuleType(name)
    for attr_name, value in attrs.items():
        setattr(module, attr_name, value)
    sys.modules[name] = module


def _passing_collector(transport) -> list[AssessmentObjective]:
    return [AssessmentObjective(description="ok", status=ObjectiveStatus.PASS, evidence="evidence")]


def _broken_collector(transport) -> list[AssessmentObjective]:
    raise RuntimeError("simulated collector failure")


def _transport_using_collector(transport) -> list[AssessmentObjective]:
    outcome = transport.run(["some-command"])
    return [AssessmentObjective(description="ok", status=ObjectiveStatus.PASS, evidence=outcome.stdout)]


def test_engine_runs_a_passing_collector():
    _register_fake_module("tests._fake_passing", passing=_passing_collector)
    control = make_control(id_="T-1", collector="tests._fake_passing.passing")

    results = AssessmentEngine([control], make_target()).run()

    assert len(results) == 1
    assert results[0].objectives[0].status == ObjectiveStatus.PASS


def test_engine_survives_a_collector_that_raises():
    _register_fake_module("tests._fake_broken", broken=_broken_collector)
    control = make_control(id_="T-2", collector="tests._fake_broken.broken")

    results = AssessmentEngine([control], make_target()).run()

    assert len(results) == 1
    assert results[0].objectives[0].status == ObjectiveStatus.NOT_COLLECTED


def test_engine_reports_unresolvable_collector_path():
    control = make_control(id_="T-3", collector="tests.does_not_exist.nope")

    results = AssessmentEngine([control], make_target()).run()

    assert results[0].objectives[0].status == ObjectiveStatus.NOT_COLLECTED


def test_engine_hands_its_transport_to_the_collector():
    _register_fake_module("tests._fake_transport_user", uses=_transport_using_collector)
    control = make_control(id_="T-4", collector="tests._fake_transport_user.uses")
    transport = FakeTransport(result(stdout="evidence from the target"))

    results = AssessmentEngine([control], make_target(transport=transport)).run()

    # The collector's evidence came through the transport it was given,
    # which is what lets one catalog run against any reachable host.
    assert results[0].objectives[0].evidence == "evidence from the target"
    assert transport.calls == [["some-command"]]


# --- per-platform dispatch ------------------------------------------------


def test_engine_picks_the_collector_matching_the_targets_platform():
    _register_fake_module("tests._fake_platform_macos", collect=_passing_collector)
    _register_fake_module("tests._fake_platform_linux", collect=_broken_collector)
    control = make_control(
        id_="T-5",
        platforms={
            MACOS: PlatformImplementation(collector="tests._fake_platform_macos.collect"),
            LINUX: PlatformImplementation(collector="tests._fake_platform_linux.collect"),
        },
    )

    macos_results = AssessmentEngine([control], make_target(platform=MACOS)).run()
    linux_results = AssessmentEngine([control], make_target(platform=LINUX)).run()

    # Same control, same catalog, different implementation per platform.
    assert macos_results[0].objectives[0].status == ObjectiveStatus.PASS
    assert linux_results[0].objectives[0].status == ObjectiveStatus.NOT_COLLECTED


def test_engine_reports_not_collected_when_the_platform_has_no_collector():
    control = make_control(id_="T-6", collector="tests._fake_passing.passing")  # macOS only

    results = AssessmentEngine([control], make_target(platform=LINUX)).run()

    # In scope but unassessable here. It must not silently disappear from
    # the run, and it must not look like a pass.
    assert results[0].objectives[0].status == ObjectiveStatus.NOT_COLLECTED
    assert "linux" in results[0].objectives[0].evidence


def test_engine_records_the_platform_specific_remediation():
    _register_fake_module("tests._fake_remediation", collect=_passing_collector)
    control = make_control(
        id_="T-7",
        platforms={
            MACOS: PlatformImplementation(
                collector="tests._fake_remediation.collect", remediation="macOS fix"
            ),
            LINUX: PlatformImplementation(
                collector="tests._fake_remediation.collect", remediation="Linux fix"
            ),
        },
    )

    results = AssessmentEngine([control], make_target(platform=LINUX)).run()

    assert results[0].remediation == "Linux fix"
