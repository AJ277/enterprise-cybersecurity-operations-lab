# Investigation 007 — PowerShell Execution Monitoring and Process Correlation

**Project:** Enterprise Cybersecurity Operations & Detection Engineering Lab  
**Environment:** Isolated Windows Server 2025 Active Directory laboratory  
**Monitored host:** DC01 (`corp.example.test`)  
**Evidence source:** Microsoft Sysmon, Event ID 1 (Process Create)  
**Activity date:** December 3, 2026  
**Evidence export:** December 4, 2026  
**Investigation classification:** Controlled administrative and detection-engineering lab activity; no confirmed malicious activity

## 1. Executive Summary

This investigation demonstrates the use of Microsoft Sysmon process-creation telemetry to examine Windows PowerShell execution, distinguish interactive launches from PowerShell-initiated child processes, and verify process ancestry using Sysmon Process GUIDs rather than Windows process identifiers alone.

A review of DC01 Sysmon Event ID 1 identified PowerShell executions from `explorer.exe` and from another `powershell.exe` process. Eleven child PowerShell records were correlated to a parent PowerShell process through a matching `ParentProcessGuid`. The child command lines referenced four detection-engineering and testing scripts from the lab portfolio. The activity is consistent with known authorized lab work; process telemetry alone cannot independently establish user authorization or exclude other activity.

A reduced, locally retained CSV evidence export contains **11 correlated records**. Its record count, size, timestamp, and SHA-256 hash were verified.

## 2. Scope and Objectives

The objectives were to:

1. Confirm that Sysmon records PowerShell process creation on DC01.
2. Review process image, command line, parent image, process ID, and parent process ID.
3. Identify PowerShell child processes launched from another PowerShell process.
4. Correlate these children to a specific parent using the Sysmon `ParentProcessGuid` field.
5. Export a minimized event summary and record an evidence integrity reference.
6. Distinguish an execution-policy bypass *indicator* from a determination of malicious behavior.

**In scope:** The observed PowerShell and Sysmon records described below.  
**Out of scope:** Comprehensive threat hunting across every endpoint, independently verifying script contents at each execution time, attributing actions to a human operator, or asserting a production SOC detection.

## 3. Monitoring Environment

Previous Sysmon verification on DC01 established:

| Item | Observed configuration |
|---|---|
| Sysmon service | `Sysmon64`, running, automatic startup |
| Sysmon executable version | 15.22 (`C:\Windows\Sysmon64.exe`) |
| Sysmon Operational log | Enabled |
| SHA-256 process hash collection | Configured |
| Process creation telemetry | Event ID 1 present |
| Network connection telemetry | Disabled in reported configuration |
| Image-load telemetry | Disabled in reported configuration |

These findings establish the availability of process-creation telemetry, not the completeness of all possible endpoint security telemetry.

## 4. Initial PowerShell Observations

The ten most recent matching PowerShell process-creation records at the time of the initial check included:

| Parent image | Records in sample | Interpretation |
|---|---:|---|
| `explorer.exe` | 5 | Consistent with an interactive desktop launch |
| `powershell.exe` | 5 | PowerShell launched another PowerShell process |
| **Total** | **10** | Sample only, not a full population count |

The five most recent interactive-launch records contained the Windows PowerShell executable path as their command line without additional arguments. Their presence alone does not establish suspicious activity.

The nested PowerShell events included command lines of the general form:

```text
powershell.exe -NoProfile -ExecutionPolicy Bypass -File <lab-script>.ps1
```

The observed `-ExecutionPolicy Bypass` option is a **behavioral indicator requiring context**; it is not proof that a security control was defeated or that an attacker was present. The referenced scripts matched the lab's detection and testing workflow.

## 5. Verified Parent Process

A Sysmon Event ID 1 record identified the parent PowerShell process:

| Field | Recorded value |
|---|---|
| Start time | December 3, 2026, 11:35:36 AM |
| Image | `powershell.exe` |
| Process ID | `5852` |
| Command line | Standard Windows PowerShell executable |
| Parent image field | `-` (not populated in retrieved record) |
| Process GUID | `{0aa99a06-c488-6b11-ce00-000000000e00}` |

The eleven identified child records had `ParentProcessId = 5852` **and** `ParentProcessGuid` equal to the parent process GUID shown above. Matching the GUID supports the specific process-instance relationship, while PID alone can be ambiguous because operating systems may reuse process IDs.

## 6. Correlated Child Process Timeline

All timestamps below are as recorded by DC01 on December 3, 2026.

| Time | Child PID | Script (filename only) |
|---|---:|---|
| 11:40:28 AM | 2152 | `Correlate-SecurityEvents.ps1` |
| 11:47:05 AM | 6316 | `Detect-SuspiciousPowerShell.ps1` |
| 11:53:02 AM | 3392 | `Score-PowerShellRisk.ps1` |
| 11:56:10 AM | 6676 | `Score-PowerShellRisk.ps1` |
| 11:58:09 AM | 1348 | `Score-PowerShellRisk.ps1` |
| 12:04:43 PM | 6036 | `Score-PowerShellRisk.ps1` |
| 12:06:19 PM | 3356 | `Test-PowerShellRisk.ps1` |
| 12:22:07 PM | 4660 | `Test-PowerShellRisk.ps1` |
| 12:23:43 PM | 5912 | `Test-PowerShellRisk.ps1` |
| 12:25:26 PM | 764 | `Detect-SuspiciousPowerShell.ps1` |
| 12:27:33 PM | 2664 | `Correlate-SecurityEvents.ps1` |

**All eleven child records:** Sysmon Event ID 1; parent PID `5852`; parent image `powershell.exe`; common `ParentProcessGuid` verified in the event records. The published table omits full command lines and user-specific filesystem paths.

### Script execution counts

| Script | Correlated launches |
|---|---:|
| `Correlate-SecurityEvents.ps1` | 2 |
| `Detect-SuspiciousPowerShell.ps1` | 2 |
| `Score-PowerShellRisk.ps1` | 4 |
| `Test-PowerShellRisk.ps1` | 3 |
| **Total** | **11** |

These are process **launch counts**, not proof of successful script completion or a measurement of detection effectiveness.

## 7. Reproducible Investigation Method

The investigation used read-only event retrieval and XML parsing to extract Sysmon's named event fields. The essential correlation test was:

```powershell
$ParentGuid = '{0aa99a06-c488-6b11-ce00-000000000e00}'

Get-WinEvent -FilterHashtable @{
    LogName = 'Microsoft-Windows-Sysmon/Operational'
    Id      = 1
} | ForEach-Object {
    $record = $_
    $xml = [xml]$record.ToXml()
    $fields = @{}
    foreach ($item in $xml.Event.EventData.Data) {
        $fields[$item.Name] = $item.'#text'
    }

    if ($fields['ParentProcessGuid'] -eq $ParentGuid -and
        $fields['Image'] -match '\\powershell\.exe$') {
        [PSCustomObject]@{
            TimeCreated = $record.TimeCreated
            ChildPID    = $fields['ProcessId']
            ParentPID   = $fields['ParentProcessId']
            ParentGuid  = $fields['ParentProcessGuid']
        }
    }
} | Sort-Object TimeCreated
```

For public-facing evidence minimization, the actual export retained only event time, event ID, child process ID, parent PID, and script filename. **Note:** this minimized CSV does not itself contain the GUID; that relationship was verified from the underlying Sysmon records and is documented here.

## 8. Evidence Preservation and Integrity

**Local evidence path (DC01 only):**

```text
C:\ITLab\Investigation007\PowerShell-Process-Correlation.csv
```

| Evidence property | Verified value |
|---|---|
| File name | `PowerShell-Process-Correlation.csv` |
| Records | **11** |
| File size | **846 bytes** |
| File last-write time | **December 4, 2026, 9:34:50 PM** |
| Algorithm | SHA-256 |
| SHA-256 | `A035143E6C6730C607353F917C54C92FC149FBDE3950CAE181DA70B48D7618BA` |

The hash is an integrity reference for the exported CSV as it existed when hashed. It does not independently prove when the events occurred, who authorized them, or that the Security/Sysmon logs were tamper-proof. The raw event logs and environment-specific details remain on the isolated lab system.

To re-check the preserved file:

```powershell
(Import-Csv 'C:\ITLab\Investigation007\PowerShell-Process-Correlation.csv').Count
Get-FileHash 'C:\ITLab\Investigation007\PowerShell-Process-Correlation.csv' -Algorithm SHA256
```

## 9. Findings and Analyst Disposition

**Finding 007-01 — Process creation logging is operational.** Sysmon Event ID 1 populated command-line, image, parent-image, PID, and GUID fields for reviewed PowerShell launches.

**Finding 007-02 — Parent/child execution chain verified.** Eleven child PowerShell launches mapped to one parent process instance through a matching `ParentProcessGuid`.

**Finding 007-03 — Administrative execution indicator requires context.** Some child command lines included `-ExecutionPolicy Bypass`. The file paths and script names align with the lab's documented detection/testing tools, so these observations are **consistent with authorized lab activity**. No evidence in this investigation establishes malicious PowerShell execution.

**Disposition:** Documented controlled-lab execution; no confirmed security incident. Authorization is assessed from the known lab context, not conclusively proven by Sysmon telemetry alone.

## 10. Limitations and Future Improvements

- The evidence export contains eleven correlated events, not all PowerShell activity on DC01.
- The CSV is deliberately minimized and does not contain full event XML, complete commands, or Process GUIDs.
- Process creation does not prove the script ran successfully or identify its results.
- The parent record did not populate `ParentImage`; its parent ancestry was not reconstructed further.
- The observed `-ExecutionPolicy Bypass` argument alone does not indicate exploitation.
- Sysmon process-creation telemetry should be paired with PowerShell Script Block Logging (Event ID 4104) and additional sources when investigating script content; such cross-source matching is outside this report's verified scope.
- For stronger forensic defensibility, future work could preserve a controlled native `.evtx` export locally with its own SHA-256 reference and document the event-record identifiers used.

## 11. Conclusion

Investigation 007 demonstrates practical Sysmon-based PowerShell monitoring, process-tree investigation, Process GUID correlation, evidence minimization, and SHA-256 integrity recording. Eleven verified PowerShell child processes were linked to a specific parent session on DC01, and their script names are consistent with detection engineering and test execution in the isolated laboratory. This is a reproducible defensive security case study—not a claim of a real intrusion or production SOC operation.
