# SusDuck

**Giving weird processes the side-eye.**

SusDuck is a Windows-first endpoint investigation tool with a full-screen terminal interface and a script-friendly CLI. It collects process, network, startup/persistence, and security-posture evidence, correlates that evidence with deterministic rules, and can optionally use a local LLM through Ollama to explain the result.

> **READ ONLY:** SusDuck observes, correlates, and explains. It does not remediate or change endpoint state.

The core architectural rule is simple:

> **SusDuck detects and scores. The LLM explains.**

## Why SusDuck?

Modern endpoints increasingly interact with AI agents, MCP servers, APIs, browser extensions, local LLMs, automation tools, cloud applications, and long-running background services. These systems are useful, but they also increase endpoint complexity and attack surface. A reviewer may need to understand not only which processes are running, but also how they started, where their executables live, what they connect to, and whether they are tied to persistence.

SusDuck provides a transparent investigation workflow. It does not ask an LLM to decide whether a machine is compromised. Read-only collectors gather evidence, deterministic rules produce reproducible scores with exact reasons, and the optional AI layer interprets those already-computed findings. Analysts can inspect the underlying evidence and reach their own conclusion.

## Architecture

```text
Windows Endpoint
      |
      v
Read-only Collectors
      |
      v
Processes + Network + Startup + Security
      |
      v
Deterministic Rules
      |
      v
Risk Findings
      |
      v
 /inspect PID
      |
      v
Deep Evidence
      |
      v
   /ai PID
      |
      v
Local LLM Explanation
```

Deterministic findings are authoritative within SusDuck. The AI provider receives normalized, redacted evidence after scoring. It cannot change the score, invoke collectors, execute commands, or perform remediation. Its output is advisory and is displayed separately from the deterministic verdict.

## Features

- Full-screen Textual TUI with a dark, evidence-first design
- Windows-first live endpoint collection
- Clearly labeled, controlled demo fixture
- Fast broad endpoint scanning and process triage
- Running process and network connection inventories
- Startup/persistence and security-posture inspection
- Deterministic risk scoring with exact score reasons
- Deep PID investigation with parent and ancestry evidence
- SHA-256, Authenticode status, and file metadata during deep inspection
- PID-based network and startup correlation
- Local Ollama AI analyst with structured responses
- AI assessment, confidence, and human-review indicator
- Benign possibilities, missing evidence, and recommended checks
- Responsive tables, scrolling details, and Focus Results mode
- Graceful handling of permissions, disappearing processes, partial Windows features, and unavailable AI providers
- Explicit read-only safety boundaries

## Installation

SusDuck requires Python 3.12 or newer. The Python project is in `backend`; from the repository root, run:

```powershell
cd backend
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install .
susduck
```

The core package installs `psutil`, Rich, and Textual. The package entry point creates the command `susduck` inside the active environment.

If PowerShell prevents activation, use the environment directly without changing execution policy:

```powershell
.\.venv\Scripts\python.exe -m pip install .
.\.venv\Scripts\susduck.exe
```

## Standalone per-user installation

A dedicated environment under `%LOCALAPPDATA%` lets future PowerShell, CMD, and Windows Terminal sessions launch SusDuck without changing into the repository directory. Run this from the repository root:

```powershell
$susduckSource = (Resolve-Path ".\backend").Path
$susduckVenv = Join-Path $env:LOCALAPPDATA "SusDuck\venv"

py -3.12 -m venv $susduckVenv
& (Join-Path $susduckVenv "Scripts\python.exe") -m pip install --upgrade pip
& (Join-Path $susduckVenv "Scripts\python.exe") -m pip install $susduckSource

$susduckScripts = Join-Path $susduckVenv "Scripts"
$userPath = [Environment]::GetEnvironmentVariable("Path", "User")
if (($userPath -split ";") -notcontains $susduckScripts) {
    [Environment]::SetEnvironmentVariable("Path", "$susduckScripts;$userPath", "User")
}
$env:Path = "$susduckScripts;$env:Path"

susduck
```

The PATH update is per-user. Existing terminals do not automatically receive it, so open a new terminal or keep the temporary `$env:Path` assignment shown above.

## Commands

Run the interactive application:

```powershell
susduck
```

The TUI accepts these commands:

| Command | Purpose |
|---|---|
| `/scan` | Collect a fast endpoint overview and rank findings. |
| `/processes` | Show prioritized running-process findings. |
| `/network` | Show external network connections and owning PIDs where available. |
| `/startup` | Inspect implemented startup and persistence sources. |
| `/security` | Show implemented Windows security-posture checks. |
| `/inspect <PID>` | Deeply inspect one process and its correlated evidence. |
| `/ai <PID>` | Explain the selected process finding with the active AI provider. |
| `/provider ollama` | Select the local Ollama provider. |
| `/demo` | Load the controlled fixture instead of live endpoint data. |
| `/help` | Show command help. |
| `/clear` | Reset the current view. |

One-shot commands are available for direct inspection and scripting:

```powershell
susduck inspect
susduck inspect processes
susduck inspect network
susduck inspect network --external
susduck inspect startup
susduck inspect security
susduck inspect process 12345
susduck inspect process --demo --ai --provider ollama
```

## Investigation workflow

```text
/scan
  -> /processes
  -> /network
  -> /startup
  -> /security
  -> choose an interesting PID
  -> /inspect PID
  -> /ai PID
```

This is progressive enrichment:

- `/scan` and `/processes` provide fast triage using process identity, path, user, redacted command line, parent snapshots, and existing network/startup correlations.
- `/inspect PID` performs the more expensive deep collection for a selected process, including signature, SHA-256, file timestamps, detailed process state, ancestry, persistence references, and connections.
- `/ai PID` interprets the normalized finding. It does not recollect evidence or rescore the process.

Deferred broad-scan evidence is shown as `Not collected` or `Unavailable`; it is not treated as negative evidence.

## Deterministic findings vs. AI analysis

The deterministic engine calculates risk from collected evidence and retains every scoring reason. The controlled demo fixture produces:

```text
85 / 100
CRITICAL
```

Its correlated indicators include an unsigned executable, AppData execution, startup persistence, an unusual parent-child relationship, an external connection, and a recently created executable. These are conditions worth investigating, not proof that a process is malware. Legitimate software can exhibit one or more of them.

The optional LLM receives the normalized result and returns a validated structure containing:

- Assessment
- Why it matters
- Benign possibilities
- Missing evidence
- Recommended checks
- Confidence
- Human-review requirement

> **AI DOES NOT MODIFY THE DETERMINISTIC SCORE.**

Provider errors, timeouts, or imperfect wording do not invalidate the underlying deterministic investigation.

## Local AI with Ollama

Ollama is installed and run separately; it does not ship with SusDuck. Configure any compatible model that is installed in your Ollama runtime:

```powershell
$env:SUSDUCK_OLLAMA_URL = "http://127.0.0.1:11434"
$env:SUSDUCK_OLLAMA_MODEL = "llama3.2:latest"
$env:SUSDUCK_OLLAMA_TIMEOUT = "180"
```

Then select and use it in the TUI:

```text
/provider ollama
/ai 12345
```

Model names depend on the models installed locally. SusDuck uses Ollama structured output, bounded generation, shared response validation, and one limited schema-repair attempt. It does not automatically fall back to a cloud provider.

An optional Claude API adapter remains available through the `claude` package extra:

```powershell
cd backend
python -m pip install ".[claude]"
```

Claude requires `ANTHROPIC_API_KEY` and an explicitly configured `SUSDUCK_CLAUDE_MODEL`. SusDuck displays a disclosure and requires cloud authorization before sending normalized/redacted endpoint evidence. Claude is not required, and Claude Code login credentials are not used as API credentials.

## Demo

Start the TUI and run:

```text
susduck
/demo
/scan
/inspect 18324
/provider ollama
/ai 18324
```

The interface clearly displays:

```text
DEMO FIXTURE  NOT LIVE ENDPOINT DATA
```

The fixture is intentionally suspicious and provides a repeatable presentation path. It is static hypothetical evidence; it does not create malware, launch a process, or represent malware detected on the host.

## Live investigation

```text
susduck
/scan
/processes
/inspect 12345
/ai 12345
```

Replace `12345` with a PID visible in the current process or network table. AI analysis is optional. An indicator such as AppData execution should prompt contextual review; by itself, it does not establish malicious activity.

## Performance

Measurements from one development Windows endpoint after fast-inventory optimization were:

| Operation | Observed duration |
|---|---:|
| Process inventory command | approximately 1.2 s |
| Startup inventory command | approximately 0.9 s |
| Security posture command | approximately 2.5 s |
| Full endpoint scan | approximately 3.2 s |
| Deep PID inspection | approximately 1.7 s |

These are development measurements, not guaranteed benchmarks. Hardware, Windows state, endpoint load, process count, permissions, security products, PowerShell availability, and filesystem performance all affect collection time.

## Keyboard controls

| Key | Action |
|---|---|
| Up / Down | Move the selected table row. |
| Enter | Open or investigate the selected row. |
| Page Up / Page Down | Scroll investigation content. |
| F2 | Toggle Focus Results mode. |
| Ctrl+L | Clear/reset the current view. |
| Ctrl+Q | Exit SusDuck. |

Mouse-wheel scrolling is also supported by Textual where the terminal exposes mouse events.

## Security boundaries

SusDuck does **not**:

- Kill, suspend, or otherwise control processes
- Delete, quarantine, or modify files
- Terminate or block network connections
- Alter the registry or disable startup entries
- Modify firewall rules or Windows security configuration
- Execute arbitrary PowerShell, CMD, or shell commands
- Give an AI provider tools, computer control, or remediation authority

SusDuck is an investigation tool, not an automated remediation platform.

## Permissions and limitations

- SusDuck is Windows-first; several collectors are Windows-specific.
- Protected processes and system services can return `Access Denied`. The collector may report `PARTIAL` while preserving accessible evidence.
- `Unknown` or `Unavailable` does not mean a security control is disabled.
- Broad scans intentionally defer expensive signature, hashing, and file metadata work to `/inspect PID`.
- Authenticode collection depends on Windows and available PowerShell functionality.
- Local LLM response quality depends on the selected model and available hardware.
- LLM explanations can contain imperfect wording. Deterministic evidence and human review remain authoritative.
- SusDuck is experimental and does not perform reputation lookup, packet capture, memory analysis, or comprehensive malware detection.

## Testing

From `backend`, run the complete standard-library test suite:

```powershell
python -m unittest discover -s tests -v
```

Tests cover collectors, scoring, redaction, CLI behavior, TUI workflows, staged collection performance, and AI response normalization. Provider calls are mocked where appropriate; tests do not require a live Claude API request.

## Project status

SusDuck is an experimental proof-of-concept endpoint investigation project. It is not antivirus, an EDR replacement, a production SOC platform, or a malware-certification engine.

## Roadmap

- Additional read-only Windows evidence sources
- Improved deterministic correlations
- Evaluation across additional local models
- Exportable investigation reports
- Configurable organization policies
- Improved security telemetry visualization

Automated remediation is intentionally outside the roadmap and current safety boundary.

## Contributing

Focused issues and pull requests are welcome, particularly for collector correctness, deterministic-rule tests, permission handling, terminal accessibility, and documentation. Changes should preserve the read-only boundary and keep AI analysis separate from deterministic scoring.

## License

No open-source license has yet been specified. Until a license is added, repository access alone does not grant general permission to use, modify, or redistribute the code.

## Disclaimer

SusDuck is intended for authorized security investigation, education, and research. Findings identify conditions worth reviewing and do not by themselves establish that a process or application is malicious. Validate evidence in context and follow the policies applicable to the endpoint you are examining.
