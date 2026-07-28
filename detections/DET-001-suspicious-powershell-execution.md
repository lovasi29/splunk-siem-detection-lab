# DET-001 — Suspicious PowerShell Execution

## Status

**Implemented and tested — Version 1**

## Summary

This detection identifies potentially suspicious PowerShell process executions using Sysmon Process Create events. It searches PowerShell command lines for encoded commands, execution-policy bypass, hidden execution, download-related keywords, and in-memory execution keywords.

## Objective

Detect PowerShell executions containing command-line patterns commonly associated with evasion, payload retrieval, or in-memory execution.

## Data source

- Product: Sysmon
- Event: Process Create
- Event ID: 1
- Splunk index: `sysmon`
- Source: `XmlWinEventLog:Microsoft-Windows-Sysmon/Operational`

## Required fields

- `EventID`
- `Image`
- `CommandLine`
- `ParentImage`
- `ParentCommandLine`
- `User`
- `host`
- `_time`

## MITRE ATT&CK mapping

Primary mapping:

- **T1059.001 — Command and Scripting Interpreter: PowerShell**

Possible supporting mappings depend on the observed behavior and should not be applied automatically:

- T1027 — Obfuscated/Compressed Files and Information
- T1105 — Ingress Tool Transfer

## Detection categories

| Category | Examples searched |
|---|---|
| Encoded PowerShell | `EncodedCommand`, `-enc` |
| Execution policy bypass | `ExecutionPolicy Bypass`, `-ep Bypass` |
| Download command | `Invoke-WebRequest`, `iwr`, `wget` |
| In-memory execution | `DownloadString`, `Invoke-Expression`, `iex` |
| Hidden PowerShell | `WindowStyle Hidden`, `-w Hidden` |

The current `mvappend()` implementation stores every matching category in the multivalue `detection_reason` field.

## SPL query

See [the query file](../queries/DET-001-suspicious-powershell-execution.spl).

## Alert configuration

Lab configuration:

- Name: `Suspicious PowerShell Execution`
- Type: Scheduled
- Schedule: Every 5 minutes
- Cron expression: `*/5 * * * *`
- Search window: `earliest=-5m@m latest=now`
- Trigger condition: Number of results greater than 0
- Trigger mode: Once / Digest
- Severity: Medium
- Throttle: 5 minutes
- Trigger action: Add to Triggered Alerts

## Test coverage

Positive tests:

- EncodedCommand
- ExecutionPolicy Bypass
- WindowStyle Hidden
- Invoke-WebRequest keyword
- DownloadString keyword
- Invoke-Expression keyword
- IEX keyword

Negative test:

- Normal `Get-Date` execution

See [the test plan](../tests/DET-001-test-plan.md).

## Investigation guidance

Review:

1. User and host
2. Parent process and parent command line
3. Full PowerShell command line
4. Whether the activity belongs to an approved tool
5. Encoded content, decoded safely
6. DNS and network connections
7. Created files or child processes
8. Similar activity on other hosts
9. Host and user role
10. Known automation or software deployment

## Potential false positives

- administrative scripts
- software deployment
- endpoint-management tools
- configuration-management systems
- legitimate automation
- security testing
- encoded parameters used for compatibility

## Tuning ideas

- known service accounts
- approved management servers
- approved parent processes
- approved script paths
- code-signing information
- known command-line patterns
- host role
- user role
- command frequency
- rare or first-seen parent-child relationships

Avoid broad exclusions without evidence.

## Limitations

- Event ID 1 shows the process command line, not necessarily the full content of a `.ps1` file.
- Keyword matching can produce false positives.
- Attackers can use aliases, abbreviations, alternate syntax, or obfuscation.
- No DNS, network, file, or child-process correlation is included yet.
- PowerShell Script Block Logging is not yet included.
- The five-minute throttle suppresses repeated alert actions during the throttle window, but matching events remain indexed and searchable.

## Planned V2 improvements

- Ingest PowerShell Event ID 4104.
- Detect suspicious script-block content.
- Add parent-child context.
- Add severity and confidence fields.
- Add evidence-based allowlists.
- Correlate process, DNS, and network events.

## Evidence

- [Sysmon data ingestion](../screenshots/01-sysmon-data-ingestion.png)
- [Automatic Sysmon field extraction](../screenshots/02-sysmon-field-extraction.png)
- [PowerShell detection results](../screenshots/03-powershell-detection-results.png)
- [Scheduled alert configuration](../screenshots/04-powershell-alert-configuration.png)
- [Triggered alert](../screenshots/05-triggered-powershell-alert.png)
