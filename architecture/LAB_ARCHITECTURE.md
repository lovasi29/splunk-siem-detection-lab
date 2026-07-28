# Lab Architecture

## Components

### Splunk server

- Operating system: Ubuntu Server 24.04
- Splunk Enterprise: 10.4.1
- Role: Lab indexer, search head, and alerting platform
- Receiving port: TCP 9997
- Indexes:
  - `windows`
  - `sysmon`
  - `linux`
  - `network`
  - `attack`

### Windows endpoint

- Operating system: Windows 11
- Splunk Universal Forwarder
- Sysmon
- Windows event forwarding
- Sysmon Operational events sent to `index=sysmon`

## Data flow

```text
Windows event logs and Sysmon
        ↓
Splunk Universal Forwarder
        ↓
TCP 9997
        ↓
Splunk Enterprise
        ↓
Searches, detections, alerts, dashboards
```

## Sysmon metadata

```text
source=XmlWinEventLog:Microsoft-Windows-Sysmon/Operational
sourcetype=XmlWinEventLog
index=sysmon
```

## Custom field extraction

Custom application:

```text
/opt/splunk/etc/apps/TA-sysmon-lab
```

Extracted fields include:

- `EventID`
- `EventCode`
- `Image`
- `CommandLine`
- `ParentImage`
- `ParentCommandLine`
- `User`
- `ProcessGuid`
- `ProcessId`
- `Hashes`
- `IntegrityLevel`

## Current detection flow

```text
Sysmon Event ID 1
        ↓
Search-time field extraction
        ↓
PowerShell process filtering
        ↓
Regex-based behavior classification
        ↓
Scheduled search every five minutes
        ↓
Medium-severity Triggered Alert
```
