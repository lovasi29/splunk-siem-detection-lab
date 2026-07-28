# Roadmap

The goal is to build a small number of well-tested, understandable, and documented detections instead of collecting many untested rules.

## Principles

- Every detection has a clear purpose and data source.
- Every detection includes a positive and negative test.
- False positives and limitations are documented.
- Tuning is based on observed data.
- Planned work is clearly separated from completed work.

## Phase 1 — SIEM foundation

**Status: Completed**

- Splunk Enterprise on Ubuntu Server
- Splunk Universal Forwarder on Windows 11
- Windows and Sysmon indexes
- TCP 9997 receiving
- Sysmon ingestion
- Custom Sysmon field extraction
- Core field validation

## Phase 2 — PowerShell Detection V1

**Status: Completed**

- EncodedCommand
- ExecutionPolicy Bypass
- Hidden PowerShell
- Download-related keywords
- In-memory execution keywords
- Benign positive and negative tests
- Five-minute scheduled Splunk alert
- Triggered Alerts action
- Documentation and evidence

## Phase 3 — PowerShell visibility V2

**Status: Planned**

- Enable PowerShell Script Block Logging
- Ingest PowerShell Operational Event ID 4104
- Validate script-block fields
- Detect suspicious script content
- Correlate Sysmon Event ID 1 with Event ID 4104

Candidate patterns:

- `FromBase64String`
- `Invoke-Expression`
- `DownloadString`
- `System.Net.WebClient`
- `Reflection.Assembly`
- suspicious string concatenation
- obfuscated PowerShell

## Phase 4 — Process behavior

**Status: Planned**

- Office application spawning PowerShell or CMD
- Script interpreters spawning command shells
- CMD launching suspicious PowerShell
- Browser spawning a script interpreter
- Rare parent-child process relationships
- LOLBin execution

## Phase 5 — Windows authentication

**Status: Planned**

- Multiple failed logons
- Successful logon following repeated failures
- Unusual logon types
- New account creation
- User added to a privileged group
- Security event log cleared

Candidate event IDs: 4624, 4625, 4720, 4732, and 1102.

## Phase 6 — Persistence

**Status: Planned**

- Scheduled task creation
- Service creation
- Run and RunOnce registry changes
- Startup-folder file creation
- Suspicious WMI persistence indicators

## Phase 7 — Network and DNS correlation

**Status: Planned**

- Validate Sysmon network and DNS telemetry
- Detect PowerShell network connections
- Detect unusual DNS activity from script interpreters
- Correlate process, DNS, network, and file events
- Build timelines using `ProcessGuid`

## Phase 8 — Detection as code

**Status: Planned**

- Store SPL searches in version control
- Use a standard detection template
- Record tuning changes in a changelog
- Translate selected rules to Sigma
- Document Sigma-to-Splunk field mapping
- Attach test evidence

## Phase 9 — Dashboards and playbooks

**Status: Planned**

- Windows endpoint dashboard
- PowerShell activity dashboard
- Authentication dashboard
- Investigation checklist for each alert
- Severity and confidence model
- Basic analyst triage workflow

## Phase 10 — Portfolio completion

**Status: Planned**

Targets:

- 8–12 tested detections
- 2–3 correlation searches
- 1–2 dashboards
- documented architecture
- screenshots
- clear README
- accurate CV bullet points
- short interview walkthrough

## Suggested next order

1. PowerShell 4104 ingestion
2. Suspicious parent-child process detection
3. Failed logon detection
4. New account and privileged-group modification
5. Scheduled task creation
6. Service creation
7. Registry persistence
8. Suspicious file creation
9. DNS and network correlation
10. Dashboard and portfolio cleanup
