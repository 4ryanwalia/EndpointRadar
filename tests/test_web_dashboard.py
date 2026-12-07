"""Local dashboard security and saved-scan API checks."""

from __future__ import annotations

import json
from argparse import Namespace
from pathlib import Path

import pytest

pytest.importorskip("flask")
from endpointradar import server  # noqa: E402
from endpointradar.cli import EXIT_ERROR, EXIT_OK, Style, cmd_serve  # noqa: E402


def test_saved_findings_are_available_without_cross_origin_access(monkeypatch: pytest.MonkeyPatch) -> None:
    sample_path = Path(__file__).resolve().parents[1] / "examples" / "sample-scan.json"
    scan = json.loads(sample_path.read_text(encoding="utf-8"))[0]
    monkeypatch.setattr(server, "_load_results", lambda: [scan])
    monkeypatch.setattr(server, "_build_live_applications", lambda _scan: ([], "Test"))
    client = server.app.test_client()

    response = client.get("/device/10.0.0.51", headers={"Origin": "https://untrusted.example"})
    assert response.status_code == 200
    assert response.get_json()["scan"]["vulnerabilities"] == scan["vulnerabilities"]
    assert "Access-Control-Allow-Origin" not in response.headers


def test_zero_component_score_does_not_claim_security() -> None:
    scan = {"limited_visibility": True}
    assert all(card["status"] == "No risk scored" for card in server._build_component_cards(scan))


@pytest.mark.parametrize("host", ["localhost", "LOCALHOST:5000", "127.0.0.1:5000", "[::1]:5000"])
def test_dashboard_accepts_loopback_hosts(host: str) -> None:
    assert server.app.test_client().get("/", headers={"Host": host}).status_code == 200


@pytest.mark.parametrize("host", [
    "attacker.example", "attacker.example:5000", "localhost.attacker.example", "127.0.0.1.attacker.example",
    "localhost@attacker.example", "attacker.example@localhost", "localhost:0", "localhost:65536",
    "localhost:abc", "[::ffff:127.0.0.1]:5000", "localhost:5000:80", "127.0.0.2", "",
])
@pytest.mark.parametrize("route", ["/", "/devices", "/device/10.0.0.51", "/device/10.0.0.51/live-applications"])
def test_rebinding_host_cannot_access_dashboard(host: str, route: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(server, "_load_results", lambda: pytest.fail("Rejected host must not read scan data"))
    assert server.app.test_client().get(route, headers={"Host": host}).status_code == 403


@pytest.mark.parametrize("host", ["0.0.0.0", "::", "192.168.1.2", "example.com"])
def test_server_refuses_non_loopback_bind(host: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(server.app, "run", lambda **kwargs: pytest.fail("Must not start a public dashboard"))
    args = Namespace(host=host, port=5000, debug=False, quiet=False)
    assert cmd_serve(args, Style(False)) == EXIT_ERROR


@pytest.mark.parametrize("host", ["localhost", "127.0.0.1", "::1"])
def test_server_allows_loopback_bind(host: str, monkeypatch: pytest.MonkeyPatch) -> None:
    runs: list[dict] = []
    monkeypatch.setattr(server.app, "run", lambda **kwargs: runs.append(kwargs))
    args = Namespace(host=host, port=5000, debug=False, quiet=True)
    assert cmd_serve(args, Style(False)) == EXIT_OK
    assert runs == [{"host": host, "port": 5000, "debug": False}]
