"""Tests for collector parsing logic, driven by a fake transport.

These never touch the real machine. Each collector is handed a
FakeTransport that replays canned command output, so the suite gives the
same result on any machine (and in CI), regardless of that machine's
actual security configuration.
"""

from ccm.collectors.macos import access_control as ac
from ccm.collectors.macos import configuration_mgmt as cm
from ccm.collectors.macos import identification_auth as ia
from ccm.collectors.macos import system_comm_protection as sc
from ccm.models import ObjectiveStatus
from tests.fakes import FakeTransport, result


# --- SC-28: FileVault -------------------------------------------------


def test_sc28_pass_when_filevault_on():
    objectives = sc.check_sc28(FakeTransport(result(stdout="FileVault is On.")))
    assert objectives[0].status == ObjectiveStatus.PASS


def test_sc28_fail_when_filevault_off():
    objectives = sc.check_sc28(FakeTransport(result(stdout="FileVault is Off.")))
    assert objectives[0].status == ObjectiveStatus.FAIL


def test_sc28_not_collected_when_command_missing():
    transport = FakeTransport(result(ran=False, stderr="command not found: fdesetup"))
    objectives = sc.check_sc28(transport)
    assert objectives[0].status == ObjectiveStatus.NOT_COLLECTED


# --- AC-2: guest account / auto-login ----------------------------------


def test_ac2_passes_when_guest_disabled_and_no_autologin():
    def responder(args):
        if "GuestEnabled" in args:
            return result(stdout="0")
        if "autoLoginUser" in args:
            return result(returncode=1, stderr="does not exist")
        raise AssertionError(f"unexpected command: {args}")

    objectives = ac.check_ac2(FakeTransport(responder))

    assert all(o.status == ObjectiveStatus.PASS for o in objectives)


def test_ac2_fails_when_guest_enabled():
    def responder(args):
        if "GuestEnabled" in args:
            return result(stdout="1")
        if "autoLoginUser" in args:
            return result(returncode=1)
        raise AssertionError(f"unexpected command: {args}")

    objectives = ac.check_ac2(FakeTransport(responder))

    guest_objective = next(o for o in objectives if "Guest" in o.description)
    assert guest_objective.status == ObjectiveStatus.FAIL


def test_ac2_fails_when_autologin_user_configured():
    def responder(args):
        if "GuestEnabled" in args:
            return result(returncode=1)
        if "autoLoginUser" in args:
            return result(stdout="jdoe")
        raise AssertionError(f"unexpected command: {args}")

    objectives = ac.check_ac2(FakeTransport(responder))

    autologin_objective = next(o for o in objectives if "automatic login" in o.description)
    assert autologin_objective.status == ObjectiveStatus.FAIL


# --- AC-6: admin group size ---------------------------------------------


def test_ac6_passes_within_threshold():
    objectives = ac.check_ac6(FakeTransport(result(stdout="GroupMembership: alice")))
    assert objectives[0].status == ObjectiveStatus.PASS


def test_ac6_fails_over_threshold():
    members = " ".join(f"user{i}" for i in range(ac.ADMIN_GROUP_THRESHOLD + 1))
    objectives = ac.check_ac6(FakeTransport(result(stdout=f"GroupMembership: {members}")))
    assert objectives[0].status == ObjectiveStatus.FAIL


# --- CM-7(5): Gatekeeper --------------------------------------------------


def test_cm7_5_pass_when_gatekeeper_enabled():
    objectives = cm.check_cm7_5(FakeTransport(result(stdout="assessments enabled")))
    assert objectives[0].status == ObjectiveStatus.PASS


def test_cm7_5_fail_when_gatekeeper_disabled():
    objectives = cm.check_cm7_5(FakeTransport(result(stdout="assessments disabled")))
    assert objectives[0].status == ObjectiveStatus.FAIL


# --- IA-2: generic account names -----------------------------------------


def test_ia2_flags_generic_account_name():
    dscl_output = "admin 501\njdoe 502\n_spotlight 89"
    objectives = ia.check_ia2(FakeTransport(result(stdout=dscl_output)))
    assert objectives[0].status == ObjectiveStatus.FAIL
    assert "admin" in objectives[0].evidence


def test_ia2_passes_with_only_named_human_accounts():
    dscl_output = "jdoe 502\n_spotlight 89"
    objectives = ia.check_ia2(FakeTransport(result(stdout=dscl_output)))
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
    objectives = ia.check_ia11(FakeTransport(result(stdout="Biometrics for unlock: 1")))
    assert objectives[0].status == ObjectiveStatus.PASS
    # The second objective is always NOT_COLLECTED by design (see check_ia11's docstring).
    assert objectives[1].status == ObjectiveStatus.NOT_COLLECTED
