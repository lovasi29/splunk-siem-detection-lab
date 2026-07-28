# DET-001 Test Plan

## Purpose

Validate that the detection matches expected command-line patterns and does not match a simple normal PowerShell command.

## Safety

These commands are for an isolated personal lab. Several tests only place suspicious keywords inside `Write-Output`; they validate regex matching but do not reproduce the complete attacker behavior.

## Prerequisites

- Sysmon is running.
- Event ID 1 is collected.
- Splunk Universal Forwarder is connected.
- Events are searchable in `index=sysmon`.
- `Image` and `CommandLine` are populated.

## Positive tests

### EncodedCommand

```powershell
$command = "Write-Output 'Encoded PowerShell laboratory test'"
$encoded = [Convert]::ToBase64String(
    [Text.Encoding]::Unicode.GetBytes($command)
)
powershell.exe -NoProfile -EncodedCommand $encoded
```

Expected: `Encoded PowerShell`

### ExecutionPolicy Bypass

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Write-Output 'Splunk bypass test'"
```

Expected: `Execution policy bypass`

### Hidden PowerShell

```powershell
powershell.exe -NoProfile -WindowStyle Hidden -Command "Start-Sleep -Seconds 5"
```

Expected: `Hidden PowerShell`

### Invoke-WebRequest keyword

```powershell
powershell.exe -NoProfile -Command "Write-Output 'Invoke-WebRequest laboratory test'"
```

Expected: `Download command`

### DownloadString keyword

```powershell
powershell.exe -NoProfile -Command "Write-Output 'DownloadString laboratory test'"
```

Expected: `In-memory execution`

### Invoke-Expression keyword

```powershell
powershell.exe -NoProfile -Command "Write-Output 'Invoke-Expression laboratory test'"
```

Expected: `In-memory execution`

### IEX keyword

```powershell
powershell.exe -NoProfile -Command "Write-Output 'iex test'"
```

Expected: `In-memory execution`

## Negative test

```powershell
powershell.exe -NoProfile -Command "Get-Date"
```

Expected: no match.

## Validation query

```spl
index=sysmon earliest=-15m EventID=1
(Image="*\\powershell.exe" OR Image="*\\pwsh.exe")
| eval detection_reason=mvappend(
    if(match(CommandLine,"(?i)(encodedcommand|-enc\s)"),"Encoded PowerShell",null()),
    if(match(CommandLine,"(?i)(executionpolicy\s+bypass|-ep\s+bypass)"),"Execution policy bypass",null()),
    if(match(CommandLine,"(?i)(invoke-webrequest|iwr\s|wget\s)"),"Download command",null()),
    if(match(CommandLine,"(?i)(downloadstring|invoke-expression|\biex\b)"),"In-memory execution",null()),
    if(match(CommandLine,"(?i)(windowstyle\s+hidden|-w\s+hidden)"),"Hidden PowerShell",null())
)
| where mvcount(detection_reason)>0
| table _time host User detection_reason Image CommandLine ParentImage ParentCommandLine
| sort - _time
```

## Evidence table

| Test | Expected | Actual | Pass/Fail | Evidence |
|---|---|---|---|---|
| EncodedCommand | Encoded PowerShell | Encoded PowerShell | Pass | `screenshots/03-powershell-detection-results.png` |
| ExecutionPolicy Bypass | Execution policy bypass | Execution policy bypass | Pass | Manual validation |
| Hidden PowerShell | Hidden PowerShell | Hidden PowerShell | Pass | `screenshots/03-powershell-detection-results.png` |
| Invoke-WebRequest | Download command | Download command | Pass | `screenshots/03-powershell-detection-results.png` |
| DownloadString | In-memory execution | In-memory execution | Pass | Manual validation |
| Invoke-Expression | In-memory execution | In-memory execution | Pass | Manual validation |
| IEX | In-memory execution | In-memory execution | Pass | Manual validation |
| Get-Date | No match | No match | Pass | Manual validation |

## Alert validation

- The scheduled search ran every five minutes.
- A matching test event generated a medium-severity Triggered Alert.
- The alert appeared in the Search & Reporting application context.
