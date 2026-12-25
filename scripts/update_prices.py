"""Rebuilds src/auditor/prices.json from the public AWS price list.

Run by hand when prices need refreshing: python scripts/update_prices.py
"""

import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import boto3
from botocore.config import Config

REGIONS = ["us-east-1", "ap-south-1"]

# AWS lists several prices per disk type. The usage type picks the ordinary storage price.
DISK_USAGE_TYPES = {
    "gp2": "EBS:VolumeUsage.gp2",
    "gp3": "EBS:VolumeUsage.gp3",
    "io1": "EBS:VolumeUsage.piops",
    "io2": "EBS:VolumeUsage.io2",
    "st1": "EBS:VolumeUsage.st1",
    "sc1": "EBS:VolumeUsage.sc1",
    "standard": "EBS:VolumeUsage",
}

SMALL_SIZES = ["nano", "micro", "small", "medium", "large", "xlarge", "2xlarge"]
SERVER_TYPES = [f"{family}.{size}" for family in ("t2", "t3", "t3a", "t4g") for size in SMALL_SIZES]
SERVER_TYPES += [
    f"{family}.{size}"
    for family in ("m5", "m6i", "m7g", "c5", "c6i", "c7g", "r5", "r6i", "r7g")
    for size in ("large", "xlarge", "2xlarge")
]

# The price list is only served from a few regions, but covers all of them. It also limits how fast
# it can be read, so retry patiently.
pricing = boto3.client(
    "pricing",
    region_name="us-east-1",
    config=Config(retries={"mode": "adaptive", "max_attempts": 10}),
)


def products(**filters: str) -> list[dict]:
    pages = pricing.get_paginator("get_products").paginate(
        ServiceCode="AmazonEC2",
        Filters=[{"Type": "TERM_MATCH", "Field": k, "Value": v} for k, v in filters.items()],
    )
    return [json.loads(product) for page in pages for product in page["PriceList"]]


def only_price(items: list[dict], label: str) -> float | None:
    prices = {
        float(dimension["pricePerUnit"]["USD"])
        for item in items
        for term in item["terms"].get("OnDemand", {}).values()
        for dimension in term["priceDimensions"].values()
    }
    if len(prices) > 1:
        raise SystemExit(f"Expected one price for {label}, got {sorted(prices)}")
    return prices.pop() if prices else None


def disk_prices(region: str) -> dict[str, float]:
    found = products(regionCode=region, productFamily="Storage")
    prices = {}
    for disk_type, usage_type in DISK_USAGE_TYPES.items():
        # Outside us-east-1, usage types start with a region code, such as "APS3-".
        matches = [
            item
            for item in found
            if item["product"]["attributes"]["usagetype"].split("-", 1)[-1] == usage_type
        ]
        prices[disk_type] = only_price(matches, f"{disk_type} in {region}")
    return {name: price for name, price in prices.items() if price is not None}


def server_price(region: str, server_type: str) -> float | None:
    items = products(
        regionCode=region,
        instanceType=server_type,
        operatingSystem="Linux",
        tenancy="Shared",
        preInstalledSw="NA",
        capacitystatus="Used",
    )
    return only_price(items, f"{server_type} in {region}")


def main() -> None:
    table = {}
    with ThreadPoolExecutor(max_workers=3) as pool:
        for region in REGIONS:
            hourly = pool.map(lambda name, region=region: server_price(region, name), SERVER_TYPES)
            servers = zip(SERVER_TYPES, hourly, strict=True)
            table[region] = {
                "disk_gb_month": disk_prices(region),
                "linux_server_hour": {name: price for name, price in servers if price is not None},
            }
    path = Path(__file__).parent.parent / "src" / "auditor" / "prices.json"
    path.write_text(json.dumps(table, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(f"Wrote {path.name}")


if __name__ == "__main__":
    main()
