#!/usr/bin/env python3
"""Autopilot Test Conjunction — offline gate + cycle report + MCP server.

Unifies EndpointAdm's offline tools (ESP blocking-app auditor, Win32
detection lab, GPO-to-Intune triage, stale-device pre-delete gate) into
one CLI an AI hardware-test agent (e.g. JetKVM MCP + OSDCloud) can call
before, during, and after an Autopilot test cycle.

Offline by design: no tenant, no credentials, no network calls, Python 3
standard library only. Verdicts are heuristics/simulation — a GO never
proves install success. Hardware PASS is the proof; pilot evidence is
wipe-to-ready, zero touches, two consecutive builds.

Exit codes: 0 = GO, 1 = REVIEW, 2 = NO-GO, 3 = usage/IO/parse error.
"""
import argparse
import csv
import io
import json
import sys
import xml.etree.ElementTree as ET
from collections import Counter
from datetime import date, datetime
from pathlib import Path

__version__ = "0.1.0"
SCHEMA = "endpointadm.conjunction/1"
VERDICT_EXIT = {"GO": 0, "REVIEW": 1, "NO-GO": 2}
SEVERITY = {"GO": 0, "CLEAR": 0, "REVIEW": 1, "NO-GO": 2, "STOP": 2}


def _result(tool, verdict, items, summary, notes=None, watch_list=None):
    """Stable JSON envelope shared by every tool and the aggregate gate."""
    return {
        "schema": SCHEMA,
        "tool": tool,
        "version": __version__,
        "verdict": verdict,
        "exit_code": VERDICT_EXIT.get(verdict, 1),
        "items": items,
        "summary": summary,
        "notes": notes or [],
        "watch_list": watch_list or [],
    }


def _worst(verdicts):
    worst = "GO"
    for v in verdicts:
        if SEVERITY.get(v, 1) > SEVERITY[worst]:
            worst = "NO-GO" if SEVERITY[v] == 2 else "REVIEW"
    return worst


# ---------------------------------------------------------------- ESP audit
# Adapted from EndpointAdm/esp-blocking-app-auditor (MIT).

def _esp_score_app(row, names):
    score, reasons = 0, []
    typ = (row.get("type") or "").strip().lower()
    try:
        size = float(row.get("size_mb") or 0)
    except (TypeError, ValueError):
        size = 0
        reasons.append("size_mb unparseable — treated as 0, verify export")
    deps = [d.strip() for d in (row.get("dependencies") or "").split(";") if d.strip()]
    reboot = (row.get("reboot") or "").strip().lower() in ("yes", "true", "1", "required")
    detection = (row.get("detection") or "").strip().lower()
    if typ in ("lob msi", "msi", "lob"):
        score += 30
        reasons.append("LOB MSI in blocking set: mixing LOB MSI with Win32 can stall ESP")
    if size >= 1000:
        score += 30
        reasons.append(f"very large ({size:.0f} MB) blocks desktop for every user")
    elif size >= 300:
        score += 15
        reasons.append(f"large ({size:.0f} MB)")
    if reboot:
        score += 25
        reasons.append("reboot during ESP risks stall/loop")
    for d in deps:
        if d not in names:
            score += 20
            reasons.append(f"dependency '{d}' not in app list")
    if len(deps) >= 3:
        score += 10
        reasons.append("deep dependency chain")
    if detection in ("", "none", "unknown"):
        score += 25
        reasons.append("detection unknown — false negative stalls ESP")
    elif detection == "script":
        score += 10
        reasons.append("script detection: verify exit/stdout/stderr contract")
    return min(score, 100), reasons


def esp_result(rows):
    """Score ESP blocking apps GO/REVIEW/NO-GO from CSV-shaped rows."""
    names = {(r.get("name") or "").strip() for r in rows}
    items = []
    for r in rows:
        score, reasons = _esp_score_app(r, names)
        verdict = "GO" if score < 30 else ("REVIEW" if score < 60 else "NO-GO")
        blocking = (r.get("blocking") or "yes").strip().lower() in ("yes", "true", "1")
        items.append({
            "name": (r.get("name") or "").strip(),
            "type": (r.get("type") or "").strip(),
            "size_mb": r.get("size_mb", ""),
            "blocking": blocking,
            "risk_score": score,
            "verdict": verdict,
            "reasons": reasons or ["low risk"],
            "watch_symptom": ("ESP stall at device preparation/setup"
                              if verdict != "GO" and blocking else ""),
        })
    blocking_items = [i for i in items if i["blocking"]]
    notes = []
    if len(blocking_items) > 5:
        notes.append(f"{len(blocking_items)} blocking apps — keep the set minimal; "
                     "move the rest post-desktop")
    types = {i["type"].lower() for i in blocking_items}
    if any("msi" in t for t in types) and any("win32" in t for t in types):
        notes.append("LOB MSI + Win32 mixed in blocking set — known ESP stall "
                     "pattern; pilot proof required")
    verdict = _worst([i["verdict"] for i in blocking_items] or ["GO"])
    if len(blocking_items) > 5 and verdict == "GO":
        verdict = "REVIEW"
    counts = Counter(i["verdict"] for i in items)
    summary = {"apps": len(items), "blocking": len(blocking_items),
               "go": counts.get("GO", 0), "review": counts.get("REVIEW", 0),
               "no_go": counts.get("NO-GO", 0)}
    watch = [{"source": "esp", "name": i["name"], "verdict": i["verdict"],
              "watch_symptom": i["watch_symptom"], "reasons": i["reasons"]}
             for i in blocking_items if i["verdict"] != "GO"]
    return _result("esp-blocking-app-auditor", verdict, items, summary, notes, watch)


# ------------------------------------------------------------- detection lab
# Adapted from EndpointAdm/intune-win32-detection-lab (MIT).

RETURN_CODES = {
    0: "Success (detected / installed, per context)",
    1707: "Success — installation completed",
    1641: "Success — reboot initiated (hard)",
    3010: "Success — reboot required (soft)",
    1618: "Another installation already in progress — retry",
    1603: "Fatal error during installation",
    1605: "Product not installed (uninstall context)",
    1619: "Installation package could not be opened",
    1620: "Installation package could not be opened (invalid)",
    1638: "Another version of the product is already installed",
    2359302: "0x80070643 — fatal error during installation (common Win32 wrapper failure)",
}


def _wow64_warnings(rule, app_bitness):
    warns, path = [], (rule.get("path") or "")
    low = path.lower()
    if app_bitness == 32 and "\\system32\\" in low:
        warns.append("32-bit app checking System32: WOW64 redirects to SysWOW64 — "
                     "use Sysnative or check the 64-bit location explicitly")
    if app_bitness == 64 and "\\syswow64\\" in low:
        warns.append("64-bit app checking SysWOW64: confirm the app really "
                     "installs 32-bit files there")
    if rule.get("type") == "registry" and app_bitness == 32 and "wow6432node" not in low:
        warns.append("32-bit registry view: Intune agent is 64-bit; confirm "
                     "WOW6432Node vs native hive")
    return warns


def _eval_rule(rule, state):
    t = rule.get("type")
    if t == "file":
        entry = state.get("files", {}).get(rule.get("path", ""))
        if entry is None:
            return False, "path not present in simulated state"
        if rule.get("exists_only", True) and "version" not in rule:
            return True, "path exists"
        want, have = str(rule.get("version", "")), str(entry.get("version", ""))
        op = rule.get("operator", "greater_than_or_equal")
        ok = {"equal": have == want, "greater_than_or_equal": have >= want,
              "greater_than": have > want, "less_than": have < want}.get(op, False)
        return ok, f"version {have} vs {op} {want} (string comparison)"
    if t == "registry":
        entry = state.get("registry", {}).get(rule.get("path", ""), {})
        have = entry.get(rule.get("value_name", ""))
        if have is None:
            return False, "registry value not present in simulated state"
        if "value" not in rule:
            return True, "registry value exists"
        return str(have) == str(rule["value"]), f"value {have!r} vs expected {rule['value']!r}"
    if t == "script":
        s = state.get("script", {})
        code = s.get("exit_code", 1)
        out = (s.get("stdout") or "").strip()
        err = (s.get("stderr") or "").strip()
        detected = code == 0 and bool(out) and not err
        return detected, (f"exit={code} stdout={'yes' if out else 'empty'} "
                          f"stderr={'present' if err else 'empty'}")
    return False, f"unknown rule type {t!r}"


def detection_result(spec, return_code=None):
    """Evaluate Win32 detection rules (AND logic) against simulated state."""
    state, bitness = spec.get("state", {}), spec.get("app_bitness", 64)
    items = []
    for rule in spec.get("rules", []):
        ok, why = _eval_rule(rule, state)
        warnings = _wow64_warnings(rule, bitness)
        verdict = "NO-GO" if not ok else ("REVIEW" if warnings else "GO")
        items.append({
            "name": f"{rule.get('type', 'rule')}: {rule.get('path', '')}".strip(),
            "rule": rule,
            "detected": ok,
            "verdict": verdict,
            "reasons": [why] + warnings,
            "warnings": warnings,
            "watch_symptom": ("" if verdict == "GO" else
                              "ESP stall at device setup — detection never satisfied"),
        })
    detected = bool(items) and all(i["detected"] for i in items)
    verdict = _worst([i["verdict"] for i in items]) if items else "REVIEW"
    notes = ["Simulation only: installer, script, and IME are not run; "
             "version comparison is string-based."]
    if not items:
        notes.append("No detection rules supplied — nothing to evaluate.")
    if return_code is not None:
        notes.append(f"Return code {return_code}: "
                     f"{RETURN_CODES.get(return_code, 'Not in table — check vendor docs')}")
    summary = {"rules": len(items), "detected": detected,
               "passed": sum(1 for i in items if i["detected"]),
               "failed": sum(1 for i in items if not i["detected"])}
    if return_code is not None:
        summary["return_code"] = return_code
        summary["return_code_meaning"] = RETURN_CODES.get(
            return_code, "Not in table — check vendor docs")
    watch = [{"source": "detection", "name": i["name"], "verdict": i["verdict"],
              "watch_symptom": i["watch_symptom"], "reasons": i["reasons"]}
             for i in items if i["verdict"] != "GO"]
    return _result("intune-win32-detection-lab", verdict, items, summary, notes, watch)


# ---------------------------------------------------------------- GPO triage
# Adapted from EndpointAdm/gpo-to-intune-triage (MIT). Keyword heuristics,
# NOT Microsoft Group Policy Analytics.

GPO_RULES = [
    (("logon script", "logoff script", "startup script", "shutdown script"),
     "Needs alternative", "Platform script / remediation — review security and timing"),
    (("drive map", "mapped drive", "printer", "folder redirection"),
     "Needs alternative", "No direct MDM twin for many cases — design replacement, do not copy blindly"),
    (("password", "account lockout", "firewall", "bitlocker", "windows update",
      "screen lock", "inactivity", "removable", "usb", "defender", "antivirus"),
     "Likely supported", "Check Settings Catalog / Endpoint Security first"),
    (("registry", "admx", "administrative template"),
     "Review", "Settings Catalog or ADMX ingestion — verify per setting"),
    (("software installation", "assigned application"),
     "Needs alternative", "Win32 app packaging in Intune"),
]


def _local(tag):
    return tag.rsplit("}", 1)[-1]


def _child_text(elem, names):
    for child in elem.iter():
        if _local(child.tag) in names and child.text and child.text.strip():
            return child.text.strip()
    return ""


def _classify(name, category):
    hay = f"{name} {category}".lower()
    for keywords, bucket, route in GPO_RULES:
        if any(k in hay for k in keywords):
            return bucket, route
    return "Unknown — review", "Verify in Settings Catalog / Group Policy Analytics"


def gpo_result(xml_text):
    """Triage a GPMC report XML string into heuristic migration buckets."""
    root = ET.fromstring(xml_text)
    items, seen = [], set()
    for elem in root.iter():
        if _local(elem.tag) not in ("Policy", "Setting"):
            continue
        name = (elem.get("name") or elem.get("Name")
                or _child_text(elem, {"Name", "SettingName", "PolicyName"}))
        if not name:
            continue
        category = (elem.get("category") or elem.get("Category")
                    or _child_text(elem, {"Category", "CategoryPath", "Path"}))
        state = (elem.get("state") or elem.get("State")
                 or _child_text(elem, {"State", "Value", "SettingValue"}))
        scope = elem.get("scope") or elem.get("Scope") or ""
        key = (name, category, state, scope)
        if key in seen:
            continue
        seen.add(key)
        bucket, route = _classify(name, category)
        verdict = "GO" if bucket == "Likely supported" else "REVIEW"
        items.append({
            "name": name, "category": category, "state": state, "scope": scope,
            "heuristic_bucket": bucket, "suggested_route": route,
            "verdict": verdict,
            "reasons": [f"{bucket}: {route}"],
            "decision": "", "owner": "", "pilot_evidence": "",
            "watch_symptom": ("" if verdict == "GO" else
                              "Policy conflict or missing setting after enrollment"),
        })
    verdict = _worst([i["verdict"] for i in items]) if items else "REVIEW"
    counts = Counter(i["heuristic_bucket"] for i in items)
    notes = ["Buckets are keyword heuristics, NOT Microsoft Group Policy "
             "Analytics. Verify every setting before migrating."]
    if not items:
        notes.append("No Policy/Setting elements found — check this is a GPMC report XML.")
    summary = {"settings": len(items), "buckets": dict(sorted(counts.items())),
               "decisions_needed": sum(1 for i in items if i["verdict"] != "GO")}
    watch = [{"source": "gpo", "name": i["name"], "verdict": i["verdict"],
              "watch_symptom": i["watch_symptom"], "reasons": i["reasons"]}
             for i in items if i["verdict"] != "GO"]
    return _result("gpo-to-intune-triage", verdict, items, summary, notes, watch)


# --------------------------------------------------------------- device gate
# Adapted from EndpointAdm/stale-device-pre-delete-gate (MIT). Never deletes.

def _parse_date(value):
    value = (value or "").strip()
    for fmt in ("%Y-%m-%d", "%Y-%m-%dT%H:%M:%S", "%m/%d/%Y", "%d/%m/%Y"):
        try:
            return datetime.strptime(value[:19], fmt).date()
        except ValueError:
            pass
    return None


def devices_result(rows, stale_days=90, today=None):
    """Flag stale/duplicate/held device records STOP/REVIEW/CLEAR. Read-only."""
    today = today or date.today()
    serials = Counter((r.get("serial") or "").strip() for r in rows
                      if (r.get("serial") or "").strip())
    names = Counter((r.get("device_name") or "").strip().lower() for r in rows
                    if (r.get("device_name") or "").strip())
    items = []
    for r in rows:
        flags = []
        if (r.get("legal_hold") or "").strip().lower() in ("yes", "true", "1", "hold"):
            flags.append("STOP legal hold — do not wipe/retire/delete")
        last = _parse_date(r.get("last_check_in") or r.get("last_activity") or "")
        if last is None:
            flags.append("last check-in unknown/unparseable")
        elif (today - last).days >= stale_days:
            flags.append(f"stale {(today - last).days}d (>= {stale_days}d)")
        serial = (r.get("serial") or "").strip()
        if serial and serials[serial] > 1:
            flags.append(f"duplicate serial x{serials[serial]}")
        name = (r.get("device_name") or "").strip().lower()
        if name and names[name] > 1:
            flags.append(f"duplicate device name x{names[name]}")
        escrow = (r.get("recovery_key_escrowed") or "").strip().lower()
        if escrow not in ("yes", "true", "1"):
            flags.append("recovery-key escrow unknown/not confirmed — verify "
                         "before any wipe (never store keys here)")
        if not (r.get("owner") or "").strip():
            flags.append("owner blank — confirm before action")
        gate = ("STOP" if any(f.startswith("STOP") for f in flags)
                else ("REVIEW" if flags else "CLEAR"))
        items.append({
            "name": (r.get("device_name") or "").strip(),
            "serial": serial,
            "owner": (r.get("owner") or "").strip(),
            "last_check_in": r.get("last_check_in", ""),
            "gate": gate,
            "verdict": {"STOP": "NO-GO", "REVIEW": "REVIEW", "CLEAR": "GO"}[gate],
            "reasons": flags or ["no flag fired — CLEAR is not deletion approval"],
            "watch_symptom": ("" if gate == "CLEAR" else
                              "Duplicate device record / wrong profile on re-test"),
        })
    verdict = _worst([i["verdict"] for i in items]) if items else "REVIEW"
    counts = Counter(i["gate"] for i in items)
    summary = {"devices": len(items), "stop": counts.get("STOP", 0),
               "review": counts.get("REVIEW", 0), "clear": counts.get("CLEAR", 0),
               "stale_days": stale_days, "as_of": today.isoformat()}
    notes = ["Read-only: nothing is deleted. CLEAR means no flag fired, not "
             "that deletion is approved. A human decides."]
    watch = [{"source": "devices", "name": i["name"], "verdict": i["verdict"],
              "watch_symptom": i["watch_symptom"], "reasons": i["reasons"]}
             for i in items if i["verdict"] != "GO"]
    return _result("stale-device-pre-delete-gate", verdict, items, summary, notes, watch)


# ------------------------------------------------------------------ the gate

def gate_result(parts):
    """Aggregate per-tool results into one GO/REVIEW/NO-GO gate verdict.

    parts: dict of source name -> result envelope (any subset, non-empty).
    Any NO-GO stops the hardware cycle; REVIEW items form the watch list.
    """
    if not parts:
        raise ValueError("gate needs at least one input "
                         "(apps, detection, gpo, or devices)")
    verdict = _worst([p["verdict"] for p in parts.values()])
    watch, notes, items = [], [], []
    for source, part in parts.items():
        watch.extend(part.get("watch_list", []))
        notes.extend(f"[{source}] {n}" for n in part.get("notes", []))
        items.append({"name": source, "tool": part["tool"],
                      "verdict": part["verdict"], "summary": part["summary"]})
    summary = {
        "sources": sorted(parts),
        "go": sum(1 for p in parts.values() if p["verdict"] == "GO"),
        "review": sum(1 for p in parts.values() if p["verdict"] == "REVIEW"),
        "no_go": sum(1 for p in parts.values() if p["verdict"] == "NO-GO"),
        "watch_items": len(watch),
        "decision": {"GO": "proceed to hardware cycle",
                     "REVIEW": "proceed only with watch list briefed to agent",
                     "NO-GO": "STOP — fix blockers and re-gate before spending "
                              "a hardware cycle"}[verdict],
    }
    result = _result("autopilot-test-conjunction gate", verdict, items,
                     summary, notes, watch)
    result["parts"] = parts
    return result


# -------------------------------------------------------------- cycle report

def _phase_seconds(phase):
    if phase.get("duration_seconds") is not None:
        return float(phase["duration_seconds"])
    start, end = phase.get("started_at"), phase.get("ended_at")
    if start and end:
        try:
            fmt = lambda s: datetime.fromisoformat(str(s).replace("Z", "+00:00"))
            return (fmt(end) - fmt(start)).total_seconds()
        except ValueError:
            return None
    return None


def _fmt_duration(seconds):
    if seconds is None:
        return "—"
    seconds = int(round(seconds))
    return f"{seconds // 60}m {seconds % 60:02d}s" if seconds >= 60 else f"{seconds}s"


def cycle_report_md(gate, cycle):
    """Merge gate JSON + agent cycle-log JSON into a Markdown evidence record."""
    lines = ["# Autopilot test cycle report", ""]
    lines.append(f"- **Cycle:** {cycle.get('cycle_id', '—')}")
    lines.append(f"- **Device:** {cycle.get('device', '—')}")
    lines.append(f"- **Started:** {cycle.get('started_at', '—')}")
    verdict = str(cycle.get("verdict", "—")).upper()
    lines.append(f"- **Hardware verdict:** {verdict}")
    lines.append(f"- **Human touches:** {cycle.get('touches', '—')}")
    if cycle.get("consecutive_passes") is not None:
        lines.append(f"- **Consecutive zero-touch passes:** "
                     f"{cycle['consecutive_passes']} (pilot proof = 2)")
    lines += ["", "## Gate (offline, before cycle)", ""]
    if gate:
        lines.append(f"**Gate verdict: {gate.get('verdict', '—')}** — "
                     f"{gate.get('summary', {}).get('decision', '')}")
        lines += ["", "| Source | Tool | Verdict |", "|---|---|---|"]
        for item in gate.get("items", []):
            lines.append(f"| {item.get('name', '')} | {item.get('tool', '')} "
                         f"| {item.get('verdict', '')} |")
        watch = gate.get("watch_list", [])
        if watch:
            lines += ["", "### Watch list briefed to agent", "",
                      "| Source | Item | Verdict | Watch symptom |",
                      "|---|---|---|---|"]
            for w in watch:
                lines.append(f"| {w.get('source', '')} | {w.get('name', '')} "
                             f"| {w.get('verdict', '')} | {w.get('watch_symptom', '')} |")
    else:
        lines.append("_No gate result supplied._")
    phases = cycle.get("phases", [])
    lines += ["", "## Phases", ""]
    if phases:
        lines += ["| Phase | Duration | Status | Notes |", "|---|---|---|---|"]
        total = 0.0
        for p in phases:
            secs = _phase_seconds(p)
            total += secs or 0
            lines.append(f"| {p.get('name', '')} | {_fmt_duration(secs)} "
                         f"| {p.get('status', '')} | {p.get('notes', '')} |")
        lines += ["", f"**Total phase time:** {_fmt_duration(total)}"]
    else:
        lines.append("_No phases logged._")
    failures = cycle.get("failures", [])
    lines += ["", "## Failures", ""]
    if failures:
        for f in failures:
            lines.append(f"- **{f.get('phase', '—')}:** {f.get('observation', '')}")
            if f.get("suspected_cause"):
                lines.append(f"  - Suspected cause: {f['suspected_cause']}")
            if f.get("evidence"):
                lines.append(f"  - Evidence: {f['evidence']}")
    else:
        lines.append("None recorded.")
    fixes = cycle.get("fixes", [])
    if fixes:
        lines += ["", "## Fixes applied", ""] + [f"- {f}" for f in fixes]
    links = cycle.get("evidence_links", [])
    if links:
        lines += ["", "## Evidence", ""] + [f"- {link}" for link in links]
    lines += ["", "---",
              "Gate verdicts are offline heuristics/simulation, not proof. "
              "Hardware PASS is the proof; pilot evidence is wipe-to-ready, "
              "zero touches, two consecutive builds. Failures are reported, "
              "not hidden.", ""]
    return "\n".join(lines)


# ---------------------------------------------------------------- MCP server
# Stdio JSON-RPC (newline-delimited). Read-only and offline: tools take
# text/JSON arguments, never file paths, credentials, or tenant access.

def _csv_rows(text):
    return list(csv.DictReader(io.StringIO(text or "")))


def _parse_today(value):
    return _parse_date(value) if value else None


MCP_TOOLS = [
    {"name": "esp_audit",
     "description": "Score ESP blocking apps GO/REVIEW/NO-GO from CSV text "
                    "(name,type,size_mb,dependencies,reboot,detection,blocking). "
                    "Offline heuristic; returns verdict + watch list.",
     "inputSchema": {"type": "object", "properties": {
         "apps_csv_text": {"type": "string"}},
         "required": ["apps_csv_text"]}},
    {"name": "detection_evaluate",
     "description": "Evaluate Win32 detection rules (AND logic) against a "
                    "simulated device state. Offline simulation.",
     "inputSchema": {"type": "object", "properties": {
         "spec": {"type": "object",
                  "description": "{app_bitness, rules[], state{files,registry,script}}"},
         "return_code": {"type": "integer"}},
         "required": ["spec"]}},
    {"name": "gpo_triage",
     "description": "Triage GPMC report XML text into heuristic Intune "
                    "migration buckets. Not Group Policy Analytics.",
     "inputSchema": {"type": "object", "properties": {
         "gpmc_xml_text": {"type": "string"}},
         "required": ["gpmc_xml_text"]}},
    {"name": "device_gate",
     "description": "Flag stale/duplicate/held device records STOP/REVIEW/CLEAR "
                    "from CSV text. Read-only; never deletes.",
     "inputSchema": {"type": "object", "properties": {
         "devices_csv_text": {"type": "string"},
         "stale_days": {"type": "integer"},
         "today": {"type": "string", "description": "YYYY-MM-DD, optional"}},
         "required": ["devices_csv_text"]}},
    {"name": "gate_run",
     "description": "Run all supplied gates and aggregate one GO/REVIEW/NO-GO "
                    "decision with a watch list for the hardware-test agent. "
                    "Supply any subset of inputs; at least one required.",
     "inputSchema": {"type": "object", "properties": {
         "apps_csv_text": {"type": "string"},
         "detection_spec": {"type": "object"},
         "gpmc_xml_text": {"type": "string"},
         "devices_csv_text": {"type": "string"},
         "stale_days": {"type": "integer"},
         "today": {"type": "string"}}}},
    {"name": "cycle_report",
     "description": "Merge a gate result and an agent cycle log into a "
                    "Markdown evidence report.",
     "inputSchema": {"type": "object", "properties": {
         "gate": {"type": "object"},
         "cycle_log": {"type": "object"}},
         "required": ["cycle_log"]}},
]


def mcp_call_tool(name, args):
    """Dispatch one MCP tool call. Returns (text, is_error)."""
    args = args or {}
    try:
        if name == "esp_audit":
            result = esp_result(_csv_rows(args["apps_csv_text"]))
        elif name == "detection_evaluate":
            result = detection_result(args["spec"], args.get("return_code"))
        elif name == "gpo_triage":
            result = gpo_result(args["gpmc_xml_text"])
        elif name == "device_gate":
            result = devices_result(_csv_rows(args["devices_csv_text"]),
                                    int(args.get("stale_days", 90)),
                                    _parse_today(args.get("today")))
        elif name == "gate_run":
            parts = {}
            if args.get("apps_csv_text"):
                parts["esp"] = esp_result(_csv_rows(args["apps_csv_text"]))
            if args.get("detection_spec"):
                parts["detection"] = detection_result(args["detection_spec"])
            if args.get("gpmc_xml_text"):
                parts["gpo"] = gpo_result(args["gpmc_xml_text"])
            if args.get("devices_csv_text"):
                parts["devices"] = devices_result(
                    _csv_rows(args["devices_csv_text"]),
                    int(args.get("stale_days", 90)),
                    _parse_today(args.get("today")))
            result = gate_result(parts)
        elif name == "cycle_report":
            return cycle_report_md(args.get("gate"), args["cycle_log"]), False
        else:
            return f"unknown tool: {name}", True
    except (KeyError, ValueError, TypeError, ET.ParseError) as exc:
        return f"error: {exc}", True
    return json.dumps(result, indent=2), False


def handle_mcp_message(msg):
    """Handle one JSON-RPC message; returns response dict or None."""
    method = msg.get("method", "")
    msg_id = msg.get("id")
    if method.startswith("notifications/"):
        return None
    if method == "initialize":
        params = msg.get("params") or {}
        result = {
            "protocolVersion": params.get("protocolVersion", "2024-11-05"),
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "autopilot-test-conjunction",
                           "version": __version__},
        }
    elif method == "ping":
        result = {}
    elif method == "tools/list":
        result = {"tools": MCP_TOOLS}
    elif method == "tools/call":
        params = msg.get("params") or {}
        text, is_error = mcp_call_tool(params.get("name", ""),
                                       params.get("arguments"))
        result = {"content": [{"type": "text", "text": text}],
                  "isError": is_error}
    else:
        if msg_id is None:
            return None
        return {"jsonrpc": "2.0", "id": msg_id,
                "error": {"code": -32601, "message": f"method not found: {method}"}}
    if msg_id is None:
        return None
    return {"jsonrpc": "2.0", "id": msg_id, "result": result}


def run_mcp(stdin=None, stdout=None):
    stdin = stdin or sys.stdin
    stdout = stdout or sys.stdout
    for line in stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        response = handle_mcp_message(msg)
        if response is not None:
            stdout.write(json.dumps(response) + "\n")
            stdout.flush()
    return 0


# ----------------------------------------------------------------------- CLI

def _read_csv(path):
    with open(path, newline="", encoding="utf-8-sig") as fh:
        return list(csv.DictReader(fh))


def _print_json(result):
    print(json.dumps(result, indent=2))
    return result["exit_code"]


def _gate_human(result):
    print(f"Gate verdict: {result['verdict']} — {result['summary']['decision']}")
    for item in result["items"]:
        print(f"  [{item['verdict']}] {item['name']} ({item['tool']})")
    if result["watch_list"]:
        print("Watch list for agent:")
        for w in result["watch_list"]:
            print(f"  - [{w['verdict']}] {w['source']}: {w['name']} — "
                  f"{w['watch_symptom']}")
    return result["exit_code"]


def main(argv=None):
    p = argparse.ArgumentParser(
        description="Autopilot Test Conjunction — offline gate, cycle "
                    "report, and MCP server for AI-driven Autopilot testing.")
    p.add_argument("--version", action="version",
                   version=f"autopilot-test-conjunction {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    g = sub.add_parser("gate", help="run all supplied gates, aggregate verdict")
    g.add_argument("--apps", help="ESP blocking-apps CSV")
    g.add_argument("--detection", help="detection-rule spec JSON")
    g.add_argument("--gpo", help="GPMC report XML")
    g.add_argument("--devices", help="device CSV export")
    g.add_argument("--stale-days", type=int, default=90)
    g.add_argument("--today", help="YYYY-MM-DD override for device staleness")
    g.add_argument("--json", action="store_true", help="stable JSON schema output")

    e = sub.add_parser("esp", help="ESP blocking-app audit (JSON)")
    e.add_argument("apps_csv")

    d = sub.add_parser("detection", help="Win32 detection evaluation (JSON)")
    d.add_argument("spec_json")
    d.add_argument("--return-code", type=int)

    gp = sub.add_parser("gpo", help="GPO-to-Intune triage (JSON)")
    gp.add_argument("gpmc_xml")

    dv = sub.add_parser("devices", help="stale-device gate (JSON, never deletes)")
    dv.add_argument("devices_csv")
    dv.add_argument("--stale-days", type=int, default=90)
    dv.add_argument("--today", help="YYYY-MM-DD override")

    r = sub.add_parser("report", help="gate JSON + cycle-log JSON -> Markdown")
    r.add_argument("--gate", help="gate result JSON file (from: gate --json)")
    r.add_argument("--cycle", required=True, help="agent cycle-log JSON file")
    r.add_argument("--out", help="write Markdown here instead of stdout")

    sub.add_parser("mcp", help="stdio MCP server (JSON-RPC, read-only, offline)")

    a = p.parse_args(argv)
    try:
        if a.command == "mcp":
            return run_mcp()
        if a.command == "esp":
            return _print_json(esp_result(_read_csv(a.apps_csv)))
        if a.command == "detection":
            spec = json.loads(Path(a.spec_json).read_text(encoding="utf-8"))
            return _print_json(detection_result(spec, a.return_code))
        if a.command == "gpo":
            return _print_json(gpo_result(Path(a.gpmc_xml).read_text(encoding="utf-8")))
        if a.command == "devices":
            return _print_json(devices_result(_read_csv(a.devices_csv),
                                              a.stale_days, _parse_today(a.today)))
        if a.command == "gate":
            parts = {}
            if a.apps:
                parts["esp"] = esp_result(_read_csv(a.apps))
            if a.detection:
                parts["detection"] = detection_result(
                    json.loads(Path(a.detection).read_text(encoding="utf-8")))
            if a.gpo:
                parts["gpo"] = gpo_result(Path(a.gpo).read_text(encoding="utf-8"))
            if a.devices:
                parts["devices"] = devices_result(_read_csv(a.devices),
                                                  a.stale_days, _parse_today(a.today))
            result = gate_result(parts)
            return _print_json(result) if a.json else _gate_human(result)
        if a.command == "report":
            gate = (json.loads(Path(a.gate).read_text(encoding="utf-8"))
                    if a.gate else None)
            cycle = json.loads(Path(a.cycle).read_text(encoding="utf-8"))
            md = cycle_report_md(gate, cycle)
            if a.out:
                Path(a.out).write_text(md, encoding="utf-8")
                print(f"cycle report -> {a.out}")
            else:
                print(md)
            return 0
    except (OSError, ValueError, ET.ParseError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 3
    return 3


if __name__ == "__main__":
    raise SystemExit(main())
