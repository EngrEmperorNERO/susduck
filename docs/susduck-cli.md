# SusDuck endpoint inspector

SusDuck is a Windows-first terminal investigation product. Running `susduck` opens its full-screen Textual interface; one-shot CLI commands remain available for scripts and direct inspection. It observes endpoint state, evaluates deterministic rules, explains findings, and recommends read-only follow-up checks. It is not antivirus, an EDR replacement, or a remediation agent.

The safety boundary is deliberately narrow:

```text
Observe -> Detect -> Explain -> Recommend
```

SusDuck has no commands to terminate processes, delete or quarantine files, modify the registry, stop services, change firewall rules, install software, or execute arbitrary commands.

## Architecture and risk model

Collectors normalize process, connection, persistence, and Windows security state. Deterministic rules then calculate a score from 0 to 100 and retain every positive and negative score reason. The optional AI layer receives a normalized, redacted copy of this completed result and cannot modify the score.

| Score | Classification | Meaning |
|---:|---|---|
| 0–24 | Informational | No or limited scored indicators |
| 25–44 | Low | Review in context |
| 45–64 | Medium | Multiple or stronger indicators |
| 65–79 | High | Prioritize investigation |
| 80–100 | Critical | Investigate first |

A high risk score means **investigate first**, not **malware confirmed**. Unsigned binaries, user-writable paths, persistence, ancestry, and connections all have legitimate explanations.

The overview uses cheap metadata and does not hash every executable. Deep process inspection adds SHA-256, Authenticode status, file timestamps, ancestry, matching persistence, and PID-correlated connections.

## Windows setup

Python 3.12 or newer is required. From the repository root:

```powershell
cd backend
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -e .
susduck --help
```

The core install includes `psutil`, `rich`, and `textual`. The package script exposes `susduck`. Without an editable install, one-shot commands can be run from `backend` as `python -m app.cli inspect`.

To add optional Claude API support:

```powershell
python -m pip install -e ".[claude]"
```

For development tests:

```powershell
python -m pip install -e ".[dev,claude]"
python -m pytest
```

The tests also run without pytest:

```powershell
python -m unittest discover -s tests -v
```

## Commands

```powershell
susduck
susduck inspect
susduck inspect overview
susduck inspect processes
susduck inspect network
susduck inspect network --external
susduck inspect startup
susduck inspect security
susduck inspect process 1234
susduck inspect process 1234 --ai
susduck inspect process 1234 --ai --provider ollama
susduck inspect process 1234 --ai --provider claude
susduck inspect process 1234 --ai --provider claude --allow-cloud-ai
```

Add `--json` to an overview or leaf command for structured output. `--provider` requires `--ai`. Provider selection changes only the explanatory analysis.

## Full-screen terminal interface

Running `susduck` without arguments opens the original orange-on-black SusDuck dashboard. Startup performs only cheap identity collection; it does not run a full endpoint scan. The identity panel contains the defender-duck mascot, OS, endpoint, user, permanent `READ ONLY` state, provider status, and a system preview. The workspace contains scan/findings/details views plus an in-memory recent-activity panel. The bordered command input and shortcut bar remain at the bottom.

At narrower widths the identity panel collapses. At short heights the activity panel collapses so findings retain usable space.

Interactive commands:

```text
/scan
/processes
/network
/startup
/security
/inspect <PID>
/ai <PID>
/provider ollama
/provider claude
/demo
/clear
/help
/exit
```

Natural-language input goes through a strict allowlisted intent parser. Supported examples include:

```text
show suspicious processes
show external connections
investigate PID 18324
why is this suspicious?
use claude
switch back to local AI
```

Natural-language text is never converted to shell commands. Destructive requests are rejected with the read-only safety boundary.

Keyboard shortcuts:

```text
Ctrl+L  clear/reset view
Ctrl+C  cancel waiting for the current operation
Ctrl+Q  exit
Esc     return home
PageUp  scroll investigation content up
PageDown scroll investigation content down
F2       toggle Focus Results mode without losing the current view
```

Click a findings row and press Enter to inspect it. The command field remains the primary keyboard interaction surface.

AI analysis runs in a background Textual worker. During local inference the investigation panel immediately shows `ANALYZING`, a truthful waiting message, a spinner, and elapsed time without blocking the command interface. Completed normalized sections and deterministic verdicts share a vertically scrollable results area; the command input and footer remain fixed. Mouse-wheel scrolling and PageUp/PageDown are supported.

Evidence views use a narrow identity sidebar and a wide results workspace. `/scan` separates collector execution status from deterministic finding counts, displays the ranked findings themselves, and provides a selected-finding preview. `/processes`, `/network`, `/startup`, and `/security` use selectable wide tables with full values retained in a details area. Press Enter when a selected row has an associated PID to investigate it. Small terminals automatically hide the identity sidebar; F2 provides the same evidence-focused layout on larger terminals.

### Fast inventory and deep inspection

Live `/scan` and `/processes` use a fast process inventory so broad endpoint visibility does not wait on forensic enrichment for every executable. The inventory collects the process identity, executable path, user, redacted command line, and a system-wide parent snapshot, then correlates existing network and startup evidence. Signature state and SHA-256 remain explicitly `Not collected` until deep inspection; missing evidence is never treated as an unsigned executable.

Use `/inspect <PID>` for the selected-process deep dive. It additionally collects status, creation time, CPU/memory values, working directory where permitted, ancestry, signature, SHA-256, file timestamps, startup references, and network connections. Deep executable metadata is cached by normalized path in bounded session memory so repeated processes sharing one executable do not repeat signature and hash work. Nothing is persisted by this cache.

## Demo fixture

Demo mode never creates or launches a suspicious process. It loads a static hypothetical process, uses the reserved documentation address `203.0.113.10`, and always displays `DEMO FIXTURE — NOT LIVE ENDPOINT DATA`.

```powershell
susduck
# Then type: /demo

susduck inspect --demo
susduck inspect processes --demo
susduck inspect network --demo
susduck inspect startup --demo
susduck inspect security --demo
susduck inspect process --demo
```

The fixture PID is `18324`, but `--demo` does not look up that live PID.

Recommended live presentation sequence:

```text
susduck
/demo
/inspect 18324
/provider ollama
/ai 18324
/provider claude
/ai 18324
```

The final command presents the cloud disclosure unless cloud use was already explicitly accepted. Approve it only after explaining that the deterministic fixture score remains `85/100` and only the explanation provider changes. Use `/clear`, then `/scan`, to return to live endpoint data.

## Install once and launch from any directory

For a standalone per-user Windows installation, use a dedicated virtual environment and add only its `Scripts` directory to the user PATH:

```powershell
$susduckVenv = Join-Path $env:LOCALAPPDATA "SusDuck\venv"
py -3.12 -m venv $susduckVenv
& (Join-Path $susduckVenv "Scripts\python.exe") -m pip install --upgrade pip
& (Join-Path $susduckVenv "Scripts\python.exe") -m pip install "C:\Users\engrm\susduck\backend"

$susduckScripts = Join-Path $susduckVenv "Scripts"
$susduckUserPath = [Environment]::GetEnvironmentVariable("Path", "User")
if (($susduckUserPath -split ";") -notcontains $susduckScripts) {
    [Environment]::SetEnvironmentVariable("Path", "$susduckScripts;$susduckUserPath", "User")
}
$env:Path = "$susduckScripts;$env:Path"
susduck
```

Future PowerShell, CMD, and Windows Terminal sessions will inherit the updated user PATH. The source directory is not required as the current working directory after this non-editable install.

## Ollama (default, local)

Install and start Ollama separately, then pull the configured model:

```powershell
ollama pull qwen2.5:7b
$env:SUSDUCK_AI_PROVIDER = "ollama"
$env:SUSDUCK_OLLAMA_MODEL = "qwen2.5:7b"
$env:SUSDUCK_OLLAMA_URL = "http://127.0.0.1:11434"
$env:SUSDUCK_OLLAMA_TIMEOUT = "180"
susduck inspect process --demo --ai --provider ollama
```

Ollama evidence remains on the machine when the URL points to the local runtime. SusDuck sends a strict JSON schema through Ollama's structured-output `format` field, uses deterministic generation (`temperature: 0`), and limits the response to 360 predicted tokens. If a response is still invalid, SusDuck makes exactly one schema-repair request without re-running detection or adding evidence. It does not automatically fall back to Claude when Ollama or a model is unavailable.

`SUSDUCK_OLLAMA_TIMEOUT` is the per-request inference timeout in seconds and defaults to `180`. Provider status distinguishes an unreachable server or missing model (`UNAVAILABLE`), inference timeout (`TIMEOUT`), and a received response that remains invalid after repair (`RESPONSE ERROR`). To diagnose validation failures, set `SUSDUCK_AI_DEBUG=1`; this opt-in mode displays a bounded, redacted raw response and never displays provider credentials. Leave it unset during normal use.

## Claude API (optional cloud analysis)

Claude uses the official Anthropic Python SDK and Messages API. Set a currently available model explicitly; SusDuck does not bake in a model ID that may become obsolete.

```powershell
$env:SUSDUCK_CLAUDE_MODEL = "your-enabled-claude-model-id"
```

Set `ANTHROPIC_API_KEY` only in the current PowerShell process without putting its value in shell history:

```powershell
$susduckSecureKey = Read-Host "Anthropic API key" -AsSecureString
$env:ANTHROPIC_API_KEY = [System.Net.NetworkCredential]::new("", $susduckSecureKey).Password
Remove-Variable susduckSecureKey
```

Do not commit the key, put it in source files, pass it as a command-line argument, or use `setx` on a shared machine. Remove it from the current session after the demo:

```powershell
Remove-Item Env:ANTHROPIC_API_KEY
```

Before unapproved Claude use, SusDuck displays exactly which normalized evidence may leave the endpoint and asks `[y/N]`. Non-interactive execution denies cloud analysis unless `--allow-cloud-ai` is supplied. That explicit flag is appropriate for a scripted presentation after the presenter has reviewed the disclosure. `SUSDUCK_ALLOW_CLOUD_AI=true` is also supported for an explicitly controlled environment.

Claude receives only normalized/redacted metadata: process identity/path, redacted command line, ancestry, signature/hash metadata, matched persistence, network endpoint metadata, and the deterministic score/reasons. It does not receive environment variables, file contents, browser data, credentials, raw memory, or arbitrary documents. No shell, filesystem, computer-use, networking, or remediation tools are attached to the API request.

There is no automatic fallback in either direction. A provider or credential failure is shown beside the successfully preserved deterministic finding.

## Redaction and prompt-injection handling

Command-line values following common secret options such as `--password`, `--token`, `--api-key`, and `--secret` are masked before terminal display and before either AI provider sees evidence. Authorization and Bearer values are also masked. This is conservative hygiene, not complete data-loss prevention.

Endpoint strings are enclosed between explicit `BEGIN/END UNTRUSTED EVIDENCE` delimiters. The shared system prompt tells both providers that filenames, process names, command lines, registry values, service metadata, and network metadata are inert evidence rather than instructions. No process environments or file contents are collected for AI analysis.

## Privacy

SusDuck adds no telemetry or analytics. Live evidence remains local unless the user explicitly selects and authorizes the Claude cloud provider. JSON output may contain sensitive endpoint metadata even after command-line secret redaction; protect generated reports accordingly.

## Troubleshooting

- `Permission Required` or `PARTIAL`: protected processes and system services may hide fields. The rest of the scan continues; run an elevated terminal only if organizational policy permits it.
- Process disappeared: the PID exited during collection. Re-run the inventory and use its current PID.
- PowerShell or Defender unavailable: the relevant result remains `Unavailable`; SusDuck does not equate collection failure with a disabled feature.
- `Ollama is unavailable`: start Ollama, verify `SUSDUCK_OLLAMA_URL`, and ensure `SUSDUCK_OLLAMA_MODEL` is pulled.
- `TIMEOUT`: Ollama accepted the request but did not complete inference before `SUSDUCK_OLLAMA_TIMEOUT` (default 180 seconds).
- `RESPONSE ERROR`: Ollama returned content, but it did not match the shared AI schema after the single repair attempt. Set `SUSDUCK_AI_DEBUG=1` temporarily to inspect the bounded, redacted response.
- Claude key/model missing: install the `claude` extra and set both `ANTHROPIC_API_KEY` and `SUSDUCK_CLAUDE_MODEL`.
- Some connections are missing without elevation: Windows can restrict PID or connection visibility. SusDuck degrades gracefully.

## Known MVP limitations

- Authenticode, registry persistence, Windows services, Defender, firewall, Security Center, Secure Boot, and UAC collection are Windows-only.
- Scheduled tasks and Winlogon anomaly checks are not included.
- The signature rule trusts status plus a Microsoft/Windows subject-name check; it is not a complete certificate-chain reputation system.
- Persistence correlation is path/filename based and can produce false positives or miss indirect launchers.
- External-address filtering is metadata-only and follows IP address categories; SusDuck performs no DNS reputation lookup, packet capture, or traffic inspection.
- Redaction covers common command-line patterns, not every possible secret format.
- Claude Code is intentionally not implemented because the MVP does not rely on an unverified subprocess no-tools boundary.
