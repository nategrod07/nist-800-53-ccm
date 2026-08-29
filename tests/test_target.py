"""Tests for ccm/target.py: platform detection and host identity."""

import pytest

from ccm.target import LINUX, MACOS, PlatformDetectionError, detect_platform, probe_host_facts
from tests.fakes import FakeTransport, make_target, result

OS_RELEASE = 'NAME="Ubuntu"\nPRETTY_NAME="Ubuntu 24.04.1 LTS"\nVERSION_ID="24.04"\n'


# --- detect_platform ----------------------------------------------------


def test_detect_platform_recognizes_macos():
    assert detect_platform(FakeTransport(result(stdout="Darwin"))) == MACOS


def test_detect_platform_recognizes_linux():
    assert detect_platform(FakeTransport(result(stdout="Linux"))) == LINUX


def test_detect_platform_rejects_an_unsupported_system():
    with pytest.raises(PlatformDetectionError, match="FreeBSD"):
        detect_platform(FakeTransport(result(stdout="FreeBSD")))


def test_detect_platform_reports_an_unreachable_target():
    transport = FakeTransport(result(ran=False, stderr="ssh to host failed: No route to host"))
    with pytest.raises(PlatformDetectionError, match="No route to host"):
        detect_platform(transport)


# --- probe_host_facts ---------------------------------------------------


def test_probe_host_facts_on_macos():
    def responder(args):
        if args == ["uname", "-n"]:
            return result(stdout="some-macbook.local")
        if args == ["id", "-u"]:
            return result(stdout="501")
        if args == ["sw_vers", "-productVersion"]:
            return result(stdout="26.3")
        raise AssertionError(f"unexpected command: {args}")

    facts = probe_host_facts(make_target(platform=MACOS, transport=FakeTransport(responder)))

    assert facts.hostname == "some-macbook.local"
    assert facts.os_version == "macOS 26.3"
    assert facts.is_root is False


def test_probe_host_facts_on_linux_reads_pretty_name():
    def responder(args):
        if args == ["uname", "-n"]:
            return result(stdout="web-01")
        if args == ["id", "-u"]:
            return result(stdout="0")
        if args == ["cat", "/etc/os-release"]:
            return result(stdout=OS_RELEASE)
        raise AssertionError(f"unexpected command: {args}")

    facts = probe_host_facts(make_target(platform=LINUX, transport=FakeTransport(responder)))

    assert facts.hostname == "web-01"
    assert facts.os_version == "Ubuntu 24.04.1 LTS"
    assert facts.is_root is True


def test_probe_host_facts_on_linux_falls_back_to_the_kernel_string():
    def responder(args):
        if args == ["uname", "-n"]:
            return result(stdout="minimal-box")
        if args == ["id", "-u"]:
            return result(stdout="1000")
        if args == ["cat", "/etc/os-release"]:
            return result(returncode=1, stderr="No such file or directory")
        if args == ["uname", "-sr"]:
            return result(stdout="Linux 6.8.0-31-generic")
        raise AssertionError(f"unexpected command: {args}")

    facts = probe_host_facts(make_target(platform=LINUX, transport=FakeTransport(responder)))

    assert facts.os_version == "Linux 6.8.0-31-generic"


def test_probe_host_facts_falls_back_to_the_target_name_when_hostname_is_unavailable():
    transport = FakeTransport(result(ran=False, stderr="unreachable"))

    facts = probe_host_facts(make_target(platform=MACOS, transport=transport, name="configured-name"))

    # Evidence still has to say which target it describes, even when the
    # host itself won't answer.
    assert facts.hostname == "configured-name"
