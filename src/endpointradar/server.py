from __future__ import annotations

import re
from collections import Counter
from datetime import datetime
from typing import Any

from flask import Flask, abort, jsonify, render_template, request

from . import risk, scanner
from . import threats as threat_analysis

app = Flask(__name__, template_folder="templates")


@app.before_request
def reject_untrusted_host() -> None:
    """Reject DNS-rebinding hosts before exposing local scan data.

    This check complements a loopback-only bind; it is not authentication.
    Accept only exact loopback authorities, including optional TCP ports.
    """
    # Validate the raw header: Werkzeug may normalize malformed authorities.
    host = request.environ.get("HTTP_HOST", "")
    match = re.fullmatch(r"(?:localhost|127\.0\.0\.1|\[::1\])(?::([0-9]{1,5}))?", host, re.IGNORECASE)
    if not match or (match.group(1) is not None and not 1 <= int(match.group(1)) <= 65535):
        abort(403, description="The dashboard accepts loopback hosts only.")


def _load_results() -> list[dict[str, Any]]:
    results = scanner.load_scan_results()
    risk_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "UNKNOWN": 4}
    results.sort(
        key=lambda item: (
            risk_order.get(str(item.get("risk_level") or "UNKNOWN").upper(), 4),
            str(item.get("hostname") or scanner.get_device_id(item)).lower(),
        )
    )
    return results


def _device_identifier(scan: dict[str, Any]) -> str:
    return str(scanner.get_device_id(scan) or scan.get("target_ip") or scan.get("hostname") or "Unknown")


def _connection_status(scan: dict[str, Any]) -> str:
    raw_status = str(scan.get("connection_status") or "Unknown").strip()
    lowered = raw_status.lower()
    if lowered in {"local scan", "online", "scanned", "connected"}:
        return "Online"
    if "offline" in lowered:
        return "Offline"
    if "failed" in lowered:
        return "Connection Failed"
    return raw_status or "Unknown"


def _device_summary(scan: dict[str, Any]) -> dict[str, Any]:
    enriched_scan = scanner.enrich_device_metadata(scan)
    system_info = enriched_scan.get("system_info") or {}
    device_id = _device_identifier(enriched_scan)
    ip_address = str(enriched_scan.get("target_ip") or system_info.get("ip_address") or device_id).strip() or device_id
    return {
        "device_id": device_id,
        "hostname": str(enriched_scan.get("hostname") or system_info.get("hostname") or device_id),
        "ip_address": ip_address,
        "risk_level": str(enriched_scan.get("risk_level") or "UNKNOWN").upper(),
        "risk_score": int(enriched_scan.get("risk_score") or 0),
        "status": _connection_status(enriched_scan),
        "last_scan_at": enriched_scan.get("last_scan_at"),
        "device_type": str(enriched_scan.get("device_type") or "Unknown"),
        "device_type_label": str(
            enriched_scan.get("device_type_label") or scanner.describe_device_type(enriched_scan.get("device_type"))
        ),
        "scan_supported": bool(enriched_scan.get("scan_supported", True)),
    }


def _build_component_cards(scan: dict[str, Any]) -> list[dict[str, Any]]:
    scores = risk.compute_component_scores(scan)
    contributions = risk.compute_contributions(scores)
    firewall_profiles = scan.get("firewall", {}).get("profiles", {}) or {}
    firewall_off = [name for name in ("Domain", "Private", "Public") if str((firewall_profiles.get(name) or {}).get("state") or "").upper() == "OFF"]
    risky_ports = scan.get("open_ports", {}).get("risky_open", []) or []
    highlighted_services = scan.get("services", {}).get("highlighted", []) or []
    patches = scan.get("patches") or {}
    antivirus = scan.get("antivirus") or {}
    device_protection = scan.get("device_protection") or {}
    servicing_error = (scan.get("secure_boot_servicing") or {}).get("error_code")
    servicing_error_label = f"0x{servicing_error:08X}" if type(servicing_error) is int and 0 <= servicing_error <= 0xFFFFFFFF else "unknown"

    def _card(name: str, details: str) -> dict[str, Any]:
        score = int(scores.get(name, 0))
        return {
            "name": name,
            "score": score,
            "contribution": round(float(contributions.get(name, 0.0)), 1),
            "status": "Risk Detected" if score > 0 else "No risk scored",
            "details": details,
        }

    return [
        _card("Firewall", f"Profiles off: {', '.join(firewall_off) if firewall_off else 'None'}"),
        _card(
            "SMB / Open Ports",
            f"Risky ports: {', '.join(str(item.get('port')) for item in risky_ports[:6]) if risky_ports else 'None'}",
        ),
        _card(
            "Patching",
            f"Days since last visible HotFix: {patches.get('days_since_last_patch', 'Unknown')} | Update compliance not verified",
        ),
        _card(
            "Antivirus",
            f"Status: {antivirus.get('status', 'UNKNOWN')} | Real-time: {antivirus.get('realtime_protection')} | "
            f"Defender tamper protection: {'ENABLED' if antivirus.get('defender_tamper_protection') is True else 'DISABLED' if antivirus.get('defender_tamper_protection') is False else 'UNKNOWN'}",
        ),
        _card(
            "Services",
            f"Highlighted services: {', '.join(str(item.get('name') or '') for item in highlighted_services[:6]) or 'None'}",
        ),
        _card("Third-party Software", "Inventory only; vulnerability status not verified"),
        _card(
            "Device Protection",
            f"Secure Boot: {(device_protection.get('secure_boot') or {}).get('state', 'unknown')} | "
            f"2023 certificate servicing: {(scan.get('secure_boot_servicing') or {}).get('state', 'unknown')} | "
            f"Servicing error code: {servicing_error_label} (nonzero: investigate Windows Secure Boot events) | "
            f"System drive protection: {(device_protection.get('system_drive_encryption') or {}).get('state', 'unknown')}",
        ),
    ]


def _build_live_applications(scan: dict[str, Any]) -> tuple[list[dict[str, Any]], str]:
    if str(scan.get("connection_status") or "").strip().lower() == "local scan":
        try:
            return scanner.fetch_local_processes(limit=25), "Live snapshot collected from the local machine."
        except Exception as exc:
            return [], f"Unable to fetch live applications for the local machine: {exc}"
    return [], "Live monitoring is available in the desktop GUI. Saved remote scan results do not include active process snapshots."


def _find_scan(device_id: str) -> dict[str, Any] | None:
    target = str(device_id or "").strip().lower()
    for scan in _load_results():
        candidates = {
            _device_identifier(scan).lower(),
            str(scan.get("target_ip") or "").strip().lower(),
            str(scan.get("hostname") or "").strip().lower(),
        }
        if target in candidates:
            return scan
    return None


@app.route("/")
def home() -> str:
    return render_template("dashboard.html")


@app.route("/devices")
def devices() -> Any:
    summaries = [_device_summary(scan) for scan in _load_results()]
    return jsonify({"devices": summaries})


@app.route("/device/<path:device_id>/live-applications")
def device_live_applications(device_id: str) -> Any:
    scan = _find_scan(device_id)
    if scan is None:
        abort(404, description="Device not found.")

    live_apps, live_note = _build_live_applications(scan)
    return jsonify(
        {
            "device_id": _device_identifier(scan),
            "live_applications": live_apps,
            "live_applications_note": live_note,
            "fetched_at": datetime.now().astimezone().isoformat(),
        }
    )


@app.route("/device/<path:device_id>")
def device_details(device_id: str) -> Any:
    scan = _find_scan(device_id)
    if scan is None:
        abort(404, description="Device not found.")

    scores = risk.compute_component_scores(scan)
    contributions = risk.compute_contributions(scores)
    threats = threat_analysis.generate_threats(scan, max_threats=10)
    threat_breakdown = dict(Counter(str(item.get("category") or "Other") for item in threats))
    live_apps, live_note = _build_live_applications(scan)
    top_drivers = [
        {"component": name, "points": points, "contribution": round(percent, 1)}
        for name, points, percent in risk.top_risk_drivers(scan, limit=3)
    ]

    payload = {
        "summary": _device_summary(scan),
        "risk_summary": risk.summarize_risk_reason(scan),
        "component_scores": scores,
        "component_contributions": contributions,
        "security_components": _build_component_cards(scan),
        "top_drivers": top_drivers,
        "threats": threats,
        "threat_category_breakdown": threat_breakdown,
        "live_applications": live_apps,
        "live_applications_note": live_note,
        "scan": scan,
    }
    return jsonify(payload)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
