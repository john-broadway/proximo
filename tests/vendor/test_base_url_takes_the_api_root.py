"""A remote's `base_url` works with `/api2/json` and without it, for each product.

The example sites file gives PBS, PMG and PDM a URL with no `/api2/json`. Each of the four products
publishes its API under `/api2/json`, so Proximo adds the part when it is absent. Without the part,
the first read on a PBS answers 404 and the login on a PMG fails.
"""
from __future__ import annotations

import tomllib
from pathlib import Path

import httpx
import pytest

from proximo.vendor import wire

PRODUCTS = ("pve", "pbs", "pmg", "pdm")
PORT = {"pve": 8006, "pbs": 8007, "pmg": 8006, "pdm": 8443}
EXAMPLE = Path(__file__).resolve().parents[2] / "packaging" / "sites.example.toml"


@pytest.mark.parametrize("product", PRODUCTS)
@pytest.mark.parametrize("tail", ["", "/", "/api2/json", "/api2/json/"])
def test_the_api_root_is_there_one_time(product, tail):
    host = f"https://{product}.invalid:{PORT[product]}"
    assert wire._base_url(host + tail) == host + "/api2/json"


def test_the_control_a_path_with_another_path_is_not_taken_for_the_root():
    """The rule looks at the end of the URL, not for the word anywhere in it."""
    assert wire._base_url("https://x.invalid/api2/json/proxy") == "https://x.invalid/api2/json/proxy/api2/json"


@pytest.mark.parametrize("product", ["pve", "pbs", "pdm"])
@pytest.mark.parametrize("tail", ["", "/api2/json"])
def test_a_read_goes_to_the_api_root_on_the_wire(product, tail, tmp_path):
    """The whole client, not the helper alone: the request that leaves is under `/api2/json`."""
    token = tmp_path / "token"
    token.write_text("u@pam!t" + ("=" if product == "pve" else ":") + "00000000-0000-0000-0000-000000000000")
    token.chmod(0o600)
    seen: list[str] = []

    def answer(request: httpx.Request) -> httpx.Response:
        seen.append(request.url.path)
        return httpx.Response(200, json={"data": {"version": "1"}})

    config = wire.Remote(product, f"https://{product}.invalid:{PORT[product]}{tail}", str(token))
    client = wire.Client(config)
    client._client = httpx.Client(base_url=client._client.base_url, transport=httpx.MockTransport(answer))
    client.call("GET", "/version")
    assert seen == ["/api2/json/version"]


def test_each_path_of_the_example_file_reaches_the_api_root():
    """The example is what a new operator copies. Each `base_url` in it must be a URL that works."""
    sites = tomllib.loads(EXAMPLE.read_text())["sites"]
    found = [(table["product"], table["base_url"]) for site in sites.values() for table in site.values()]
    assert {product for product, _ in found} == set(PRODUCTS)
    for _, url in found:
        assert wire._base_url(url).endswith("/api2/json") and wire._base_url(url).count("/api2/json") == 1
