import pytest

from auditor.prices import disk_cost, server_cost


def test_disk_cost_depends_on_region():
    assert disk_cost("us-east-1", "gp3", 100) == pytest.approx(8.00)
    assert disk_cost("ap-south-1", "gp3", 100) == pytest.approx(9.12)


def test_server_cost_is_for_a_full_month():
    assert server_cost("us-east-1", "t3.micro") == pytest.approx(0.0104 * 730)


def test_unknown_prices_are_not_guessed():
    assert disk_cost("eu-west-1", "gp3", 100) is None
    assert disk_cost("us-east-1", "new-type", 100) is None
    assert server_cost("us-east-1", "p5.48xlarge") is None
