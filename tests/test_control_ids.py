"""Tests for ccm/control_ids.py."""

from ccm.control_ids import control_sort_key


def test_control_sort_key_orders_numerically_not_lexicographically():
    ids = ["AC-11", "AC-2", "AC-6", "AC-17", "AC-7"]
    assert sorted(ids, key=control_sort_key) == ["AC-2", "AC-6", "AC-7", "AC-11", "AC-17"]


def test_control_sort_key_orders_enhancement_after_base_control():
    ids = ["CM-7(5)", "CM-7", "CM-6"]
    assert sorted(ids, key=control_sort_key) == ["CM-6", "CM-7", "CM-7(5)"]


def test_control_sort_key_falls_back_for_unrecognized_id():
    assert control_sort_key("weird-id") == ("weird-id", 0, 0)
