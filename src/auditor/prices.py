"""Rough monthly costs, from prices saved in prices.json by scripts/update_prices.py.

These are estimates: storage only for disks, and ordinary Linux prices for servers. They leave out
tax, discounts, free allowances and extra paid performance.
"""

import json
from importlib.resources import files

HOURS_PER_MONTH = 730
PRICES = json.loads(files("auditor").joinpath("prices.json").read_text(encoding="utf-8"))


def disk_cost(region: str, disk_type: str, size_gib: int) -> float | None:
    """Returns None when the price is not known, so nobody mistakes a guess for a fact."""
    price = PRICES.get(region, {}).get("disk_gb_month", {}).get(disk_type)
    return None if price is None else price * size_gib


def server_cost(region: str, server_type: str) -> float | None:
    price = PRICES.get(region, {}).get("linux_server_hour", {}).get(server_type)
    return None if price is None else price * HOURS_PER_MONTH
