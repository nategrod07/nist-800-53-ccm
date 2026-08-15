"""Tests for collector parsing logic, with system commands mocked out.

These never touch the real machine. `run_command` is patched in each
collector module so the test suite gives the same result on any machine
(and in CI), regardless of that machine's actual security configuration.
"""

from unittest.mock import patch

from ccm.collectors import access_control as ac
from ccm.collectors import configuration_mgmt as cm
from ccm.collectors import identification_auth as ia
from ccm.collectors import system_comm_protection as sc
from ccm.collectors._shell import CommandResult
from ccm.models import ObjectiveStatus


def _result(stdout="", stderr="", returncode=0, ran=True, args=("cmd",)):
    return CommandResult(args=tuple(args), returncode=returncode, stdout=stdout, stderr=stderr, ran=ran)


# --- SC-28: FileVault -------------------------------------------------


def test_sc28_pass_when_filevault_on():
    with patch.object(sc, "run_command", return_value=_result(stdout="FileVault is On.")):
        objectives = sc.check_sc28()
    assert objectives[0].status == ObjectiveStatus.PASS


def test_sc28_fail_when_filevault_off():
    with patch.object(sc, "run_command", return_value=_result(stdout="FileVault is Off.")):
        objectives = sc.check_sc28()
    assert objectives[0].status == ObjectiveStatus.FAIL


def test_sc28_not_collected_when_command_missing():
    with patch.object(sc, "run_command", return_value=_result(ran=False, stderr="command not found: fdesetup")):
        objectives = sc.check_sc28()
    assert objectives[0].status == ObjectiveStatus.NOT_COLLECTED


# --- AC-2: guest account / auto-login ----------------------------------


def test_ac2_passes_when_guest_disabled_and_no_autologin():
    def fake_run_command(args):
        if "GuestEnabled" in args:
            return _result(stdout="0")
        if "autoLoginUser" in args:
            return _result(returncode=1, stderr="does not exist")
        raise AssertionError(f"unexpected command: {args}")

    with patch.object(ac, "run_command", side_effect=fake_run_command):
        objectives = ac.check_ac2()

    assert all(o.status == ObjectiveStatus.PASS for o in objectives)


def test_ac2_fails_when_guest_enabled():
    def fake_run_command(args):
        if "GuestEnabled" in args:
            return _result(stdout="1")
        if "autoLoginUser" in args:
            return _result(returncode=1)
        raise AssertionError(f"unexpected command: {args}")

    with patch.object(ac, "run_command", side_effect=fake_run_command):
        objectives = ac.check_ac2()

    guest_objective = next(o for o in objectives if "Guest" in o.description)
    assert guest_objective.status == ObjectiveStatus.FAIL


def test_ac2_fails_when_autologin_user_configured():
    def fake_run_command(args):
        if "GuestEnabled" in args:
            return _result(returncode=1)
        if "autoLoginUser" in args:
            return _result(stdout="jdoe")
        raise AssertionError(f"unexpected command: {args}")

    with patch.object(ac, "run_command", side_effect=fake_run_command):
        objectives = ac.check_ac2()

    autologin_objective = next(o for o in objectives if "automatic login" in o.description)
    assert autologin_objective.status == ObjectiveStatus.FAIL


# --- AC-6: admin group size ---------------------------------------------


def test_ac6_passes_within_threshold():
    with patch.object(ac, "run_command", return_value=_result(stdout="GroupMembership: alice", returncode=0)):
        objectives = ac.check_ac6()
    assert objectives[0].status == ObjectiveStatus.PASS


def test_ac6_fails_over_threshold():
    members = " ".join(f"user{i}" for i in range(ac.ADMIN_GROUP_THRESHOLD + 1))
    with patch.object(ac, "run_command", return_value=_result(stdout=f"GroupMembership: {members}")):
        objectives = ac.check_ac6()
    assert objectives[0].status == ObjectiveStatus.FAIL


# --- CM-7(5): Gatekeeper --------------------------------------------------


def test_cm7_5_pass_when_gatekeeper_enabled():
    with patch.object(cm, "run_command", return_value=_result(stdout="assessments enabled")):
        objectives = cm.check_cm7_5()
    assert objectives[0].status == ObjectiveStatus.PASS


def test_cm7_5_fail_when_gatekeeper_disabled():
    with patch.object(cm, "run_command", return_value=_result(stdout="assessments disabled")):
        objectives = cm.check_cm7_5()
    assert objectives[0].status == ObjectiveStatus.FAIL


# --- IA-2: generic account names -----------------------------------------


def test_ia2_flags_generic_account_name():
    dscl_output = "admin 501\njdoe 502\n_spotlight 89"
    with patch.object(ia, "run_command", return_value=_result(stdout=dscl_output)):
        objectives = ia.check_ia2()
    assert objectives[0].status == ObjectiveStatus.FAIL
    assert "admin" in objectives[0].evidence


def test_ia2_passes_with_only_named_human_accounts():
    dscl_output = "jdoe 502\n_spotlight 89"
    with patch.object(ia, "run_command", return_value=_result(stdout=dscl_output)):
        objectives = ia.check_ia2()
    assert objectives[0].status == ObjectiveStatus.PASS


# --- IA-11: Touch ID enrollment (two bioutil output formats seen in the wild) ---


def test_touch_id_enrolled_modern_output_format():
    modern_output = "User Touch ID configuration:\n\tBiometrics for unlock: 1\n\tEffective biometrics for unlock: 1"
    assert ia._touch_id_enrolled(modern_output) is True


def test_touch_id_not_enrolled_modern_output_format():
    modern_output = "User Touch ID configuration:\n\tBiometrics for unlock: 0"
    assert ia._touch_id_enrolled(modern_output) is False


def test_touch_id_enrolled_legacy_output_format():
    assert ia._touch_id_enrolled("2 fingerprint(s) registered.") is True


def test_touch_id_not_enrolled_legacy_output_format():
    assert ia._touch_id_enrolled("0 fingerprint(s) registered.") is False


def test_ia11_first_objective_reflects_touch_id_status():
    with patch.object(ia, "run_command", return_value=_result(stdout="Biometrics for unlock: 1")):
        objectives = ia.check_ia11()
    assert objectives[0].status == ObjectiveStatus.PASS
    # The second objective is always NOT_COLLECTED by design (see check_ia11's docstring).
    assert objectives[1].status == ObjectiveStatus.NOT_COLLECTED
