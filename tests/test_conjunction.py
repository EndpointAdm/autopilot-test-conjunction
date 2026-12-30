#!/usr/bin/env python3
"""Tests for autopilot-test-conjunction. Offline, stdlib only."""
import json
import subprocess
import sys
import unittest
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import conjunction as cj  # noqa: E402

EXAMPLES = ROOT / "examples"
TODAY = date(2026, 12, 30)

GO_APPS = [{"name": "Company Portal", "type": "Win32", "size_mb": "120",
            "dependencies": "", "reboot": "no", "detection": "file",
            "blocking": "yes"}]
REVIEW_APPS = [{"name": "Big Suite", "type": "Win32", "size_mb": "900",
                "dependencies": "", "reboot": "no", "detection": "script",
                "blocking": "yes"}]  # 15 + 10 = 25 -> GO; bump below
REVIEW_APPS[0]["size_mb"] = "1200"  # 30 -> REVIEW
NOGO_APPS = [{"name": "Legacy LOB Suite", "type": "LOB MSI", "size_mb": "1400",
              "dependencies": "SQL Runtime", "reboot": "yes",
              "detection": "unknown", "blocking": "yes"}]

GO_SPEC = {"app_bitness": 64,
           "rules": [{"type": "file", "path": "C:\\App\\app.exe"}],
           "state": {"files": {"C:\\App\\app.exe": {}}}}
FAIL_SPEC = {"app_bitness": 64,
             "rules": [{"type": "script"}],
             "state": {"script": {"exit_code": 0, "stdout": "", "stderr": "boom"}}}


class TestEsp(unittest.TestCase):
    def test_verdicts(self):
        self.assertEqual(cj.esp_result(GO_APPS)["verdict"], "GO")
        self.assertEqual(cj.esp_result(REVIEW_APPS)["verdict"], "REVIEW")
        result = cj.esp_result(NOGO_APPS)
        self.assertEqual(result["verdict"], "NO-GO")
        self.assertEqual(result["exit_code"], 2)
        self.assertTrue(result["watch_list"])
        self.assertIn("ESP stall", result["watch_list"][0]["watch_symptom"])

    def test_nonblocking_nogo_does_not_block_gate(self):
        rows = GO_APPS + [dict(NOGO_APPS[0], blocking="no")]
        self.assertEqual(cj.esp_result(rows)["verdict"], "GO")


class TestDetection(unittest.TestCase):
    def test_detected_go(self):
        result = cj.detection_result(GO_SPEC, return_code=3010)
        self.assertEqual(result["verdict"], "GO")
        self.assertTrue(result["summary"]["detected"])
        self.assertIn("reboot required", result["summary"]["return_code_meaning"])

    def test_script_contract_failure_is_nogo(self):
        result = cj.detection_result(FAIL_SPEC)
        self.assertEqual(result["verdict"], "NO-GO")
        self.assertFalse(result["summary"]["detected"])

    def test_and_logic_and_wow64_warning(self):
        spec = {"app_bitness": 32,
                "rules": [{"type": "file",
                           "path": "C:\\Windows\\System32\\app.exe"}],
                "state": {"files": {"C:\\Windows\\System32\\app.exe": {}}}}
        result = cj.detection_result(spec)
        self.assertEqual(result["verdict"], "REVIEW")
        self.assertTrue(result["items"][0]["warnings"])


class TestGpo(unittest.TestCase):
    def test_example_buckets(self):
        result = cj.gpo_result((EXAMPLES / "sample-gpo-report.xml")
                               .read_text(encoding="utf-8"))
        self.assertEqual(result["verdict"], "REVIEW")
        self.assertEqual(result["summary"]["settings"], 5)
        buckets = result["summary"]["buckets"]
        self.assertEqual(buckets.get("Likely supported"), 2)
        self.assertEqual(buckets.get("Needs alternative"), 2)


class TestDevices(unittest.TestCase):
    def test_legal_hold_is_stop_and_nogo(self):
        rows = cj._read_csv(EXAMPLES / "devices.csv")
        result = cj.devices_result(rows, 90, TODAY)
        self.assertEqual(result["verdict"], "NO-GO")
        self.assertEqual(result["summary"]["stop"], 1)
        hold = [i for i in result["items"] if i["name"] == "LAPTOP-HOLD"][0]
        self.assertEqual(hold["gate"], "STOP")

    def test_clear_device(self):
        rows = [{"device_name": "LAPTOP-1", "serial": "S1",
                 "owner": "a@example.com", "last_check_in": "2026-12-29",
                 "legal_hold": "no", "recovery_key_escrowed": "yes"}]
        result = cj.devices_result(rows, 90, TODAY)
        self.assertEqual(result["verdict"], "GO")
        self.assertEqual(result["items"][0]["gate"], "CLEAR")


class TestGate(unittest.TestCase):
    def test_aggregation_nogo_review_go(self):
        go = cj.gate_result({"esp": cj.esp_result(GO_APPS),
                             "detection": cj.detection_result(GO_SPEC)})
        self.assertEqual(go["verdict"], "GO")
        self.assertEqual(go["exit_code"], 0)

        review = cj.gate_result({"esp": cj.esp_result(REVIEW_APPS),
                                 "detection": cj.detection_result(GO_SPEC)})
        self.assertEqual(review["verdict"], "REVIEW")
        self.assertEqual(review["exit_code"], 1)
        self.assertTrue(review["watch_list"])

        nogo = cj.gate_result({"esp": cj.esp_result(GO_APPS),
                               "detection": cj.detection_result(FAIL_SPEC)})
        self.assertEqual(nogo["verdict"], "NO-GO")
        self.assertIn("STOP", nogo["summary"]["decision"])

    def test_empty_gate_raises(self):
        with self.assertRaises(ValueError):
            cj.gate_result({})

    def test_json_schema_fields(self):
        result = cj.gate_result({"esp": cj.esp_result(NOGO_APPS)})
        for field in ("schema", "tool", "version", "verdict", "exit_code",
                      "items", "summary", "notes", "watch_list", "parts"):
            self.assertIn(field, result)
        self.assertEqual(result["schema"], "endpointadm.conjunction/1")
        json.dumps(result)  # must be JSON-serializable end to end


class TestReport(unittest.TestCase):
    def test_report_merges_gate_and_cycle(self):
        gate = cj.gate_result({"esp": cj.esp_result(NOGO_APPS)})
        cycle = json.loads((EXAMPLES / "cycle-log.json").read_text(encoding="utf-8"))
        md = cj.cycle_report_md(gate, cycle)
        for needle in ("# Autopilot test cycle report", "Gate verdict: NO-GO",
                       "Legacy LOB Suite", "ESP device preparation",
                       "45m 00s", "Hardware verdict:** FAIL",
                       "two consecutive builds"):
            self.assertIn(needle, md)


class TestMcp(unittest.TestCase):
    def test_in_process_list_and_call(self):
        listing = cj.handle_mcp_message(
            {"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        names = [t["name"] for t in listing["result"]["tools"]]
        self.assertEqual(names, ["esp_audit", "detection_evaluate", "gpo_triage",
                                 "device_gate", "gate_run", "cycle_report"])
        call = cj.handle_mcp_message({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {"name": "gate_run", "arguments": {
                "apps_csv_text": (EXAMPLES / "apps.csv").read_text(encoding="utf-8"),
                "devices_csv_text": (EXAMPLES / "devices.csv").read_text(encoding="utf-8"),
                "today": "2026-12-30"}}})
        self.assertFalse(call["result"]["isError"])
        payload = json.loads(call["result"]["content"][0]["text"])
        self.assertEqual(payload["verdict"], "NO-GO")

    def test_stdio_roundtrip(self):
        requests = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize",
             "params": {"protocolVersion": "2024-11-05"}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
             "params": {"name": "device_gate", "arguments": {
                 "devices_csv_text": (EXAMPLES / "devices.csv").read_text(encoding="utf-8"),
                 "today": "2026-12-30"}}},
        ]
        proc = subprocess.run(
            [sys.executable, str(ROOT / "conjunction.py"), "mcp"],
            input="\n".join(json.dumps(r) for r in requests) + "\n",
            capture_output=True, text=True, timeout=30)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        responses = [json.loads(line) for line in proc.stdout.splitlines()]
        self.assertEqual([r["id"] for r in responses], [1, 2, 3])
        self.assertEqual(responses[0]["result"]["serverInfo"]["name"],
                         "autopilot-test-conjunction")
        payload = json.loads(responses[2]["result"]["content"][0]["text"])
        self.assertEqual(payload["summary"]["stop"], 1)


class TestCli(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run([sys.executable, str(ROOT / "conjunction.py"), *args],
                              capture_output=True, text=True, timeout=30)

    def test_gate_examples_json_nogo_exit2(self):
        proc = self.run_cli(
            "gate", "--apps", str(EXAMPLES / "apps.csv"),
            "--detection", str(EXAMPLES / "detection.json"),
            "--gpo", str(EXAMPLES / "sample-gpo-report.xml"),
            "--devices", str(EXAMPLES / "devices.csv"),
            "--today", "2026-12-30", "--json")
        self.assertEqual(proc.returncode, 2, proc.stderr)
        self.assertEqual(json.loads(proc.stdout)["verdict"], "NO-GO")

    def test_gate_no_inputs_error_exit3(self):
        proc = self.run_cli("gate", "--json")
        self.assertEqual(proc.returncode, 3)

    def test_report_cli(self):
        proc = self.run_cli("report", "--cycle", str(EXAMPLES / "cycle-log.json"))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("Autopilot test cycle report", proc.stdout)


if __name__ == "__main__":
    unittest.main()
