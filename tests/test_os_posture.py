"""Evidence-limited Windows posture checks; runs without Windows commands."""

import importlib.util
import unittest
from pathlib import Path
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("os_posture_test_module", Path(__file__).resolve().parents[1] / "src/endpointradar/os_check.py")
os_check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(os_check)


class PostureChecks(unittest.TestCase):
    def test_secure_boot_servicing_states_are_informational(self):
        for raw, expected in [("Updated", "updated"), ("NotStarted", "not_started"),
                              ("InProgress", "in_progress"), ("", "unknown"), ("other", "unknown")]:
            with self.subTest(raw=raw), patch.object(os_check, "_read_secure_boot_servicing_status", return_value=raw), \
                    patch.object(os_check, "_read_secure_boot_servicing_error", return_value=None):
                self.assertEqual(os_check.check_secure_boot_servicing(), {"state": expected, "error_code": None})
        for error in (FileNotFoundError(), PermissionError(), ImportError()):
            with self.subTest(error=type(error).__name__), patch.object(os_check, "_read_secure_boot_servicing_status", side_effect=error), \
                    patch.object(os_check, "_read_secure_boot_servicing_error", return_value=None):
                self.assertEqual(os_check.check_secure_boot_servicing(), {"state": "unknown", "error_code": None})

    def test_secure_boot_servicing_reads_only_string_registry_value(self):
        import sys
        from unittest.mock import MagicMock
        winreg = MagicMock()
        winreg.REG_SZ = 1
        winreg.QueryValueEx.return_value = ("Updated", 1)
        with patch.dict(sys.modules, {"winreg": winreg}):
            self.assertEqual(os_check._read_secure_boot_servicing_status(), "Updated")
            winreg.OpenKey.assert_called_once_with(winreg.HKEY_LOCAL_MACHINE,
                r"SYSTEM\CurrentControlSet\Control\SecureBoot\Servicing", 0, winreg.KEY_READ)
            winreg.QueryValueEx.return_value = (123, 4)
            with patch.object(os_check, "_read_secure_boot_servicing_error", return_value=None):
                self.assertEqual(os_check.check_secure_boot_servicing(), {"state": "unknown", "error_code": None})

    def test_secure_boot_error_read_is_independent_and_strict(self):
        import sys
        from unittest.mock import MagicMock
        winreg = MagicMock()
        winreg.REG_DWORD = 4
        with patch.dict(sys.modules, {"winreg": winreg}):
            for value, kind, expected in [(0, 4, 0), (0x1234, 4, 0x1234), ("5", 4, None), (5, 1, None), (True, 4, None), (-1, 4, None)]:
                with self.subTest(value=value, kind=kind):
                    winreg.QueryValueEx.return_value = (value, kind)
                    self.assertEqual(os_check._read_secure_boot_servicing_error(), expected)
            self.assertEqual(winreg.QueryValueEx.call_args.args[1], "UEFICA2023Error")

        with patch.object(os_check, "_read_secure_boot_servicing_status", return_value="InProgress"), \
                patch.object(os_check, "_read_secure_boot_servicing_error", return_value=0x1234):
            self.assertEqual(os_check.check_secure_boot_servicing(), {"state": "in_progress", "error_code": 0x1234})
        with patch.object(os_check, "_read_secure_boot_servicing_status", side_effect=PermissionError()), \
                patch.object(os_check, "_read_secure_boot_servicing_error", return_value=0):
            self.assertEqual(os_check.check_secure_boot_servicing(), {"state": "unknown", "error_code": 0})
        with patch.object(os_check, "_read_secure_boot_servicing_status", return_value="Updated"), \
                patch.object(os_check, "_read_secure_boot_servicing_error", side_effect=FileNotFoundError()):
            self.assertEqual(os_check.check_secure_boot_servicing(), {"state": "updated", "error_code": None})

    def test_os_version_never_claims_support_or_failure(self):
        for info in (
            {"os_name": "Windows", "os_release": "10", "os_version": "10.0.19045"},
            {"os_name": "Windows", "os_release": "10", "os_version": "10.0.26100"},
            {"os_name": "Windows", "os_release": "11", "os_version": ""},
            {"os_name": "Linux", "os_release": "", "os_version": ""},
        ):
            result = os_check.os_security_validation(info)
            self.assertIsNone(result["baseline_ok"])
            self.assertEqual(result["baseline"], "Not evaluated")
            self.assertIn("not evaluated", result["findings"][0])

    def test_scan_preserves_check_ids_and_explicit_coverage(self):
        import sys
        from contextlib import ExitStack
        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
        from endpointradar import scanner
        assessment = {
            "vulnerabilities": [{"title": "Windows Firewall OFF", "severity": "HIGH"},
                                {"title": "Risky port listening: 445", "severity": "HIGH"}],
            "secure_boot_servicing": {"state": "in_progress"},
            "posture_checks": [{"id": "windows.firewall.profiles.v1", "status": "fail", "evidence": "Public=OFF"}],
        }
        mocks = [
            patch.object(scanner.os_check, "get_system_info", return_value={"hostname": "test"}),
            patch.object(scanner.os_check, "check_antivirus", return_value={}),
            patch.object(scanner.os_check, "check_patches", return_value={}),
            patch.object(scanner.os_check, "vulnerability_check", return_value=assessment),
            patch.object(scanner, "get_third_party_software", return_value={}),
            patch.object(scanner.installed_apps, "get_installed_apps", return_value=[]),
            patch.object(scanner.risk, "analyze_software_risk", return_value=[]),
            patch.object(scanner.risk, "filter_risky_apps", return_value=[]),
            patch.object(scanner, "enrich_device_metadata", side_effect=lambda scan: scan),
        ]
        with ExitStack() as stack:
            for item in mocks:
                stack.enter_context(item)
            scan = scanner.run_single_scan()
        self.assertEqual(scan["posture_checks"], assessment["posture_checks"])
        self.assertEqual(scan["secure_boot_servicing"], {"state": "in_progress"})
        self.assertEqual(scan["vulnerabilities"][0]["check_id"], "windows.firewall.profiles.v1")
        self.assertNotIn("check_id", scan["vulnerabilities"][1])

    def test_retest_evidence_requires_complete_firewall_and_known_protection(self):
        def by_id(fw, av, protection):
            return {item["id"]: item for item in os_check.posture_check_evidence(fw, av, protection)}

        protection = {"secure_boot": {"state": "enabled"}, "system_drive_encryption": {"state": "unknown"}}
        fw = {"profiles": {"Domain": {"state": "ON"}, "Private": {"state": "ON"}, "Public": {"state": "ON"}}}
        av = {"found": True, "status": "ENABLED", "realtime_protection": True}
        checks = by_id(fw, av, protection)
        self.assertEqual(checks["windows.firewall.profiles.v1"]["status"], "pass")
        self.assertEqual(checks["windows.antivirus.enabled.v1"]["status"], "pass")
        self.assertEqual(checks["windows.secure_boot.v1"]["status"], "pass")
        self.assertEqual(checks["windows.system_drive_protection.v1"]["status"], "unknown")
        self.assertIn("Domain=ON", checks["windows.firewall.profiles.v1"]["evidence"])
        del fw["profiles"]["Public"]
        self.assertEqual(by_id(fw, av, protection)["windows.firewall.profiles.v1"]["status"], "unknown")
        fw["profiles"]["Private"]["state"] = "OFF"
        self.assertEqual(by_id(fw, av, protection)["windows.firewall.profiles.v1"]["status"], "fail")
        fw["error"] = "access denied"
        self.assertEqual(by_id(fw, av, protection)["windows.firewall.profiles.v1"]["status"], "unknown")
        av["found"] = False
        checks = by_id(fw, av, protection)
        self.assertEqual(checks["windows.antivirus.enabled.v1"]["status"], "unknown")
        self.assertEqual(checks["windows.antivirus.realtime.v1"]["status"], "unknown")

    def test_device_protection_is_strict_about_unknown_results(self):
        with patch.object(os_check, "_run_command", side_effect=[(0, "False", ""), (0, "Unknown", "")]):
            results = os_check.check_device_protection()
        self.assertEqual(results["secure_boot"]["state"], "disabled")
        self.assertEqual(results["system_drive_encryption"]["state"], "unknown")
        with patch.object(os_check, "_run_command", side_effect=[(1, "True", "error"), (0, "True", "")]):
            results = os_check.check_device_protection()
        self.assertEqual(results["secure_boot"]["state"], "unknown")
        self.assertEqual(results["system_drive_encryption"]["state"], "enabled")

    def test_passive_defender_does_not_override_third_party_antivirus(self):
        responses = [(0, "AntivirusEnabled=False\nRealTimeProtectionEnabled=False\nIsTamperProtected=False", ""),
                     (0, "Third Party AV  397568\nWindows Defender  397568", "")]
        with patch.object(os_check, "_run_command", side_effect=responses):
            result = os_check.check_antivirus()
        self.assertTrue(result["found"])
        self.assertIsNone(result["realtime_protection"])
        self.assertNotEqual(result["status"], "DISABLED")
        self.assertIs(result["defender_tamper_protection"], False)

    def test_defender_tamper_protection_states_and_unavailable(self):
        for output, code, expected in [
            ("IsTamperProtected=True", 0, True),
            ("IsTamperProtected=False", 0, False),
            ("IsTamperProtected=", 0, None),
            ("IsTamperProtected=not-a-boolean", 0, None),
            ("IsTamperProtected=True", 1, None),
            ("", 0, None),
        ]:
            with self.subTest(output=output, code=code):
                responses = [(code, output, "access denied" if code else ""), (0, "Windows Defender  397568", "")]
                with patch.object(os_check, "_run_command", side_effect=responses):
                    result = os_check.check_antivirus()
                self.assertIs(result["defender_tamper_protection"], expected)

    def test_defender_tamper_survives_unavailable_product_inventory(self):
        responses = [(0, "IsTamperProtected=True", ""), (1, "", "access denied"), (1, "", "unavailable")]
        with patch.object(os_check, "_run_command", side_effect=responses):
            result = os_check.check_antivirus()
        self.assertEqual(result["status"], "UNKNOWN")
        self.assertIs(result["defender_tamper_protection"], True)

    def test_antivirus_query_failure_is_unknown(self):
        with patch.object(os_check, "_run_command", return_value=(1, "", "access denied")):
            result = os_check.check_antivirus()
        self.assertFalse(result["found"])
        self.assertEqual(result["status"], "UNKNOWN")
        self.assertTrue(result["error"])

    def test_low_hotfix_count_and_unknown_av_do_not_add_risk(self):
        mocks = (
            patch.object(os_check, "check_firewall_status", return_value={"profiles": {}}),
            patch.object(os_check, "detect_open_ports", return_value={"risky_open": []}),
            patch.object(os_check, "check_running_services", return_value={"highlighted": []}),
            patch.object(os_check, "check_device_protection", return_value={"secure_boot": {"state": "unknown"}, "system_drive_encryption": {"state": "unknown"}}),
            patch.object(os_check, "os_security_validation", return_value={"baseline_ok": True}),
            patch.object(os_check, "check_admin_privileges", return_value={"is_admin": False}),
        )
        from contextlib import ExitStack
        with ExitStack() as stack:
            for item in mocks:
                stack.enter_context(item)
            assessment = os_check.vulnerability_check({}, {"found": False, "status": "UNKNOWN", "error": "access denied"}, {"total_patches": 1, "days_since_last_patch": 60})
        self.assertEqual(assessment["risk_score"], 0)
        self.assertEqual([v["title"] for v in assessment["vulnerabilities"]], ["Review update status"])
        self.assertTrue(any("antivirus" in warning.lower() for warning in assessment["warnings"]))

    def test_disabled_protection_adds_only_confirmed_risk(self):
        with patch.object(os_check, "check_firewall_status", return_value={"profiles": {}}), \
             patch.object(os_check, "detect_open_ports", return_value={"risky_open": []}), \
             patch.object(os_check, "check_running_services", return_value={"highlighted": []}), \
             patch.object(os_check, "check_device_protection", return_value={"secure_boot": {"state": "disabled"}, "system_drive_encryption": {"state": "unknown"}}), \
             patch.object(os_check, "os_security_validation", return_value={"baseline_ok": True}), \
             patch.object(os_check, "check_admin_privileges", return_value={"is_admin": False}):
            assessment = os_check.vulnerability_check({}, {"found": True, "status": "ENABLED"}, {"total_patches": 1, "days_since_last_patch": 4})
        self.assertEqual(assessment["risk_score"], 2)
        self.assertEqual([v["title"] for v in assessment["vulnerabilities"]], ["Secure Boot is disabled"])


if __name__ == "__main__":
    unittest.main()
