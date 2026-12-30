# Autopilot Test Conjunction

**Pre-flight + ESP audit for AI-driven Autopilot testing.** Offline gate,
cycle report, and MCP server that sit in conjunction with an AI agent
driving real hardware through Windows Autopilot (for example JetKVM MCP +
OSDCloud): the agent proves a deployment works on metal; this tool decides
whether the deployment **deserves** to run, what will likely block it, and
why it failed.

By EndpointAdm / The Endpoint Admin. **Offline tool: no Microsoft tenant,
no credentials, no network calls.** Python 3 standard library only.

## The loop

```
EXPORT   blocking-apps CSV, detection-rule JSON, GPMC XML, device CSV
GATE     conjunction.py gate ...        any NO-GO -> stop, fix, re-gate
CYCLE    AI agent + JetKVM boots OSDCloud, OOBE -> pre-provisioning -> ESP
VERDICT  PASS (desktop, zero touches) or FAIL (phase + evidence captured)
REPORT   conjunction.py report          gate + cycle log -> Markdown record
RE-RUN   fix, re-gate, stale-device check, agent re-cycles unattended
```

Two consecutive zero-touch PASS builds = pilot proof. One PASS is an anecdote.

## Quick start

```bash
# Aggregate gate on the bundled examples (expected: NO-GO, exit 2 —
# the example set deliberately contains a legacy LOB MSI blocker and a
# legal-hold device)
python3 conjunction.py gate \
  --apps examples/apps.csv \
  --detection examples/detection.json \
  --gpo examples/sample-gpo-report.xml \
  --devices examples/devices.csv \
  --today 2026-12-30

# Same gate as stable JSON for an agent to consume
python3 conjunction.py gate --apps examples/apps.csv --json > gate.json

# Individual tools (JSON out)
python3 conjunction.py esp examples/apps.csv
python3 conjunction.py detection examples/detection.json --return-code 3010
python3 conjunction.py gpo examples/sample-gpo-report.xml
python3 conjunction.py devices examples/devices.csv --today 2026-12-30

# Cycle report: gate JSON + agent cycle log -> Markdown evidence record
python3 conjunction.py report --gate gate.json --cycle examples/cycle-log.json
```

Exit codes everywhere: `0` GO, `1` REVIEW, `2` NO-GO, `3` usage/IO error.
An agent can branch on the exit code alone; `--json` adds the watch list —
REVIEW/NO-GO items with the symptom to watch for during ESP.

## MCP server

```bash
python3 conjunction.py mcp   # stdio JSON-RPC, read-only, offline
```

Tools: `esp_audit`, `detection_evaluate`, `gpo_triage`, `device_gate`,
`gate_run`, `cycle_report`. Arguments are text/JSON payloads, never file
paths or credentials. A JetKVM-class agent can call `gate_run` before a
cycle and `cycle_report` after it, natively over MCP.

## JSON schema

Every tool and the aggregate gate return the same envelope
(`schema: endpointadm.conjunction/1`):

```json
{
  "schema": "endpointadm.conjunction/1",
  "tool": "autopilot-test-conjunction gate",
  "version": "0.1.0",
  "verdict": "NO-GO",
  "exit_code": 2,
  "items": [{"name": "esp", "tool": "esp-blocking-app-auditor", "verdict": "NO-GO", "summary": {}}],
  "summary": {"decision": "STOP — fix blockers and re-gate before spending a hardware cycle"},
  "notes": [],
  "watch_list": [{"source": "esp", "name": "Legacy LOB Suite", "verdict": "NO-GO",
                  "watch_symptom": "ESP stall at device preparation/setup", "reasons": ["..."]}],
  "parts": {}
}
```

Verdicts: `GO | REVIEW | NO-GO` (device gate items also carry
`STOP | REVIEW | CLEAR`; STOP maps to NO-GO in aggregation).

## Inputs

| Input | Format | Columns / shape |
|---|---|---|
| `--apps` | CSV | `name,type,size_mb,dependencies,reboot,detection,blocking` |
| `--detection` | JSON | `{app_bitness, rules[], state{files,registry,script}}` |
| `--gpo` | XML | GPMC report export (`Policy`/`Setting` elements) |
| `--devices` | CSV | `device_name,serial,owner,last_check_in,legal_hold,recovery_key_escrowed` |
| `--cycle` | JSON | `{cycle_id, device, verdict, touches, phases[], failures[], fixes[]}` |

See `examples/` — all fictional/synthetic, no real tenant data.
**Never put recovery keys in any CSV or log.**

## What each gate checks

- **ESP blocking-app auditor** — LOB MSI mixing, size, reboot, missing/deep
  dependencies, unknown/script detection; blocking-set size.
- **Win32 detection lab** — file/registry/script rules simulated with AND
  logic, script exit/stdout/stderr contract, WOW64 traps, installer
  return-code meanings.
- **GPO-to-Intune triage** — keyword-heuristic migration buckets with
  suggested routes and blank decision/owner/pilot-evidence fields.
- **Stale-device gate** — legal hold STOP, stale, duplicate serial/name,
  escrow-unknown, blank owner. **Never deletes anything.**

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## Honest limitations

- **Heuristics and simulation, not proof.** Scores come from the fields you
  supply; detection is simulated (installer/script/IME are not run, version
  comparison is string-based); GPO buckets are keyword heuristics, **not**
  Microsoft Group Policy Analytics. A GO verdict never proves an app
  installs cleanly — hardware PASS is the proof.
- **Not live-tenant tested.** No tenant, credentials, or network access is
  used or required. Adapt to your environment, pilot ring first, verify
  against current Microsoft Learn guidance before production use.
- The device gate is read-only: CLEAR means no flag fired, **not** that
  deletion is approved. A human decides wipe vs retire vs delete.
- An AI agent identity with Intune access is a privileged identity: least
  privilege, dedicated test tenant/ring, human approval for tenant changes,
  wipe/reset authority scoped to lab hardware only.
- Publish cycle reports with failures included. A test loop that only
  reports green is marketing, not QA.

## Attribution

Gate logic adapted from EndpointAdm's MIT-licensed offline tools:
[esp-blocking-app-auditor](https://github.com/EndpointAdm/esp-blocking-app-auditor),
[intune-win32-detection-lab](https://github.com/EndpointAdm/intune-win32-detection-lab),
[gpo-to-intune-triage](https://github.com/EndpointAdm/gpo-to-intune-triage),
[stale-device-pre-delete-gate](https://github.com/EndpointAdm/stale-device-pre-delete-gate).
Companion pre-flight checks:
[autopilot-preflight](https://github.com/EndpointAdm/autopilot-preflight).
Hardware-cycle approach inspired by Niklas Rast's JetKVM MCP + OSDCloud
Autopilot testing demonstration (Dec. 2026).

MIT licensed. See `LICENSE`.
