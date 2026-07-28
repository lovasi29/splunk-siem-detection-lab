# Cybersecurity SIEM & Detection Lab

> A hands-on home lab for learning Splunk, Windows telemetry, Sysmon, detection  testing, and security monitoring.

## Project status

**Current stage:** Active development  
**Completed milestone:** Suspicious PowerShell Execution Detection V1



## Objectives

- Build and operate a small Splunk-based SIEM environment.
- Collect Windows Security and Sysmon telemetry.
- Create reusable field extractions and structured searches.
- Develop, test, tune, and document security detections.
- Map detections to MITRE ATT&CK where appropriate.
- Build a public portfolio showing the complete detection lifecycle.

## Lab architecture

```mermaid
flowchart LR
    W11[Windows 11 Endpoint]
    SYSMON[Sysmon]
    UF[Splunk Universal Forwarder]
    SPLUNK[Splunk Enterprise on Ubuntu Server]
    IDX1[(windows index)]
    IDX2[(sysmon index)]

    SYSMON --> W11
    W11 --> UF
    UF -->|TCP 9997| SPLUNK
    SPLUNK --> IDX1
    SPLUNK --> IDX2
```

More detail: [Lab Architecture](architecture/LAB_ARCHITECTURE.md)

## Technology stack

- Splunk Enterprise
- Splunk Universal Forwarder
- Ubuntu Server
- Windows 11
- Sysmon
- VirtualBox
- SPL
- Regular expressions
- MITRE ATT&CK

## Implemented detections

| ID | Detection | Data source | Status |
|---|---|---|---|
| DET-001 | Suspicious PowerShell Execution | Sysmon Event ID 1 | Completed V1 |

- [DET-001 documentation](detections/DET-001-suspicious-powershell-execution.md)
- [DET-001 SPL query](queries/DET-001-suspicious-powershell-execution.spl)
- [DET-001 test plan](tests/DET-001-test-plan.md)

## Detection lifecycle

1. Select an attacker behavior.
2. Identify required telemetry.
3. Validate available fields.
4. Write the first SPL version.
5. Create benign positive tests.
6. Create negative tests.
7. Review false positives.
8. Tune the detection.
9. Save the search as an alert.
10. Document limitations and improvements.

## Current capabilities

- Windows Security event collection
- Sysmon process creation collection
- Custom Sysmon field extraction
- SPL filtering and categorization
- Regex-based command-line detection
- Scheduled Splunk alert
- Positive and negative detection tests
- Detection documentation

## Evidence

### Sysmon data ingestion

![Sysmon data ingestion](screenshots/01-sysmon-data-ingestion.png)

Sysmon telemetry is successfully forwarded from the Windows endpoint to Splunk.

### Automatic Sysmon field extraction

![Sysmon field extraction](screenshots/02-sysmon-field-extraction.png)

Custom search-time field extractions populate process and parent-process fields without using inline `rex` commands.

### PowerShell detection results

![PowerShell detection results](screenshots/03-powershell-detection-results.png)

The SPL detection categorizes suspicious PowerShell command-line patterns.

### Scheduled alert configuration

![PowerShell alert configuration](screenshots/04-powershell-alert-configuration.png)

The detection runs every five minutes and evaluates the previous five-minute window.

### Triggered alert

![Triggered PowerShell alert](screenshots/05-triggered-powershell-alert.png)

The scheduled alert successfully generated a medium-severity entry in Splunk Triggered Alerts.

## Roadmap

See [ROADMAP.md](ROADMAP.md).

Planned areas include PowerShell Event ID 4104, suspicious process relationships, Windows authentication, persistence, DNS and network correlation, Sigma, dashboards, and investigation playbooks.

## Repository structure

```text
.
├── README.md
├── ROADMAP.md
├── CHANGELOG.md
├── .gitignore
├── architecture/
│   └── LAB_ARCHITECTURE.md
├── detections/
│   └── DET-001-suspicious-powershell-execution.md
├── queries/
│   └── DET-001-suspicious-powershell-execution.spl
├── tests/
│   └── DET-001-test-plan.md
└── screenshots/
    ├── 01-sysmon-data-ingestion.png
    ├── 02-sysmon-field-extraction.png
    ├── 03-powershell-detection-results.png
    ├── 04-powershell-alert-configuration.png
    └── 05-triggered-powershell-alert.png
```

## Disclaimer

All tests are intended for an isolated personal lab. The included test commands are benign and are used only to validate telemetry and detection logic.
