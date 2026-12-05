# Investigation 008 — Encoded PowerShell Detection

**Project:** Enterprise Cybersecurity Operations & Detection Engineering Lab  
**Environment:** Isolated Windows Server 2025 / Active Directory laboratory  
**Host:** DC01 (`corp.example.test`)  
**Evidence source:** Microsoft Sysmon Operational log, Event ID 1 (Process Creation)  
**Investigation status:** Evidence collected and verified; analyst review disposition retained  
**Data classification:** Controlled lab evidence; sanitized public write-up

## 1. Executive Summary

This investigation examines a Sysmon process-creation event that recorded an encoded PowerShell command on **November 21, 2026, at 12:15:52 PM**. The event identifies `powershell.exe` (PID **4444**) launched by a second `powershell.exe` instance (PID **4960**) under `CORP\Administrator`. The child's `ParentProcessGuid` exactly matches the independently located parent's `ProcessGuid`, confirming the process relationship beyond a potentially reused PID.

The indicator was observed during the cybersecurity lab's earlier controlled PowerShell testing. The event was classified **Requires analyst review** because an encoded command is an investigative indicator, not proof of malicious activity. The encoded payload was not decoded or evaluated in this investigation, and no real compromise is claimed.

## 2. Objectives

- Locate existing Sysmon Event ID 1 evidence of encoded PowerShell execution without generating new activity.
- Identify the execution context and parent-child process relationship.
- Confirm parent-child linkage using Sysmon Process GUIDs.
- Export a reduced, non-payload evidence record and verify its integrity.
- Document evidence-supported findings and limitations for a public portfolio.

## 3. Monitoring Context

Sysmon was previously verified on DC01 as **version 15.22**, with the `Sysmon64` service **Running** and startup type **Automatic**. The `Microsoft-Windows-Sysmon/Operational` log was enabled. Sysmon Event ID 1 captured process images, command lines, process identifiers, Process GUIDs, parent-process details, and process hashes in the laboratory.

These observations describe this isolated laboratory, not a production SIEM or a live enterprise detection system.

## 4. Detection Evidence

The existing Sysmon log contained the following matching event:

| Field | Observed value |
|---|---|
| Timestamp | November 21, 2026, 12:15:52 PM (DC01 local time) |
| Sysmon event ID | 1 — Process Creation |
| Image | `powershell.exe` |
| Process ID | `4444` |
| Parent image | `powershell.exe` |
| Parent process ID | `4960` |
| Executing user | `CORP\Administrator` |
| Process GUID | `{0aa99a06-fbf8-6b01-d000-000000000b00}` |
| Encoded-command argument indicator | Present (`True`) |
| Analyst classification | Requires analyst review |

**Interpretation:** The process-creation command line contained an encoded PowerShell command-line indicator. The full command line and encoded data are intentionally omitted from this public report. Presence of an encoding argument does not establish intent or payload behavior.

## 5. Parent Process and Correlation

A separate Sysmon Event ID 1 record identified the parent PowerShell process:

| Field | Observed value |
|---|---|
| Parent start time | November 21, 2026, 12:07:30 PM |
| Parent image | `powershell.exe` |
| Parent PID | `4960` |
| Recorded parent image | `explorer.exe` |
| Parent's Process GUID | `{0aa99a06-fa02-6b01-a200-000000000b00}` |
| Child start time | November 21, 2026, 12:15:52 PM |
| Child PID | `4444` |
| Child ParentProcessGuid | `{0aa99a06-fa02-6b01-a200-000000000b00}` |
| Parent GUIDs identical | **True** |

**Observed execution relationship:**

```text
explorer.exe
  └── powershell.exe  (PID 4960; started 12:07:30 PM)
        └── powershell.exe  (PID 4444; encoded-command indicator; 12:15:52 PM)
```

The parent and child event timestamps are **8 minutes, 22 seconds** apart. This is elapsed time between process starts, **not** execution duration or detection-response time. The exact Process GUID match is the central correlation evidence; PID and time alone would be less reliable because Windows can reuse process IDs.

## 6. Investigation Methodology

The investigation used read-only PowerShell queries against existing Sysmon Operational log records. The analyst:

1. Filtered Sysmon Event ID 1 records for `powershell.exe` or `pwsh.exe` and an encoded-command argument indicator.
2. Identified the matching November 21 event and reviewed its non-sensitive context.
3. Located the potential parent process with PID `4960` and the appropriate timestamp.
4. Compared the child's `ParentProcessGuid` with the parent's `ProcessGuid`, confirming `ParentGuidMatches : True`.
5. Exported only sanitized metadata from the matching child event.
6. Verified the exported record and calculated its SHA-256 integrity reference.

The export retained the process and parent executable basenames, PIDs, event time and ID, and Boolean indicator/correlation fields. The exported data did **not** include the encoded command, full command lines, username, or complete Process GUIDs.

### Read-only Sysmon detection and correlation example

The following PowerShell example illustrates how to retrieve Sysmon Event ID 1 records and correlate encoded PowerShell activity with its parent process. It is a reproducible example based on the documented investigation methodology, **not a verbatim record of the commands originally executed**.

```powershell
# Query existing Sysmon process-creation events in the documented time window
$Events = @(Get-WinEvent -FilterHashtable @{
    LogName   = 'Microsoft-Windows-Sysmon/Operational'
    Id        = 1
    StartTime = [datetime]'2026-11-21T12:00:00'
    EndTime   = [datetime]'2026-11-21T12:30:00'
})

# Extract relevant event fields for correlation
$Records = @(
    foreach ($Event in $Events) {
        [xml]$Xml = $Event.ToXml()
        $Fields = @{}

        foreach ($Data in $Xml.Event.EventData.Data) {
            $Fields[$Data.Name] = $Data.'#text'
        }

        [PSCustomObject]@{
            TimeCreated       = $Event.TimeCreated
            Image             = [string]$Fields['Image']
            CommandLine       = [string]$Fields['CommandLine']
            ProcessGuid       = [string]$Fields['ProcessGuid']
            ParentProcessGuid = [string]$Fields['ParentProcessGuid']
        }
    }
)

# Locate encoded PowerShell activity
$Matches = @($Records | Where-Object {
    $_.Image -match '(?i)\\(?:powershell|pwsh)\.exe$' -and
    $_.CommandLine -match '(?i)(?:^|\s)-(?:EncodedCommand|enc)(?=\s|$)'
})

# Match the child's ParentProcessGuid to the parent's ProcessGuid
foreach ($Child in $Matches) {
    $Parents = @($Records | Where-Object {
        $_.ProcessGuid -eq $Child.ParentProcessGuid
    })

    [PSCustomObject]@{
        TimeCreated       = $Child.TimeCreated
        EncodedIndicator  = $true
        ParentGuidMatches = ($Parents.Count -eq 1)
        Classification    = 'Requires analyst review'
    }
}
...

**Evidence handling:** The example reads existing event records and does not execute encoded commands. Full command lines and Process GUIDs are processed in memory but omitted from the displayed results. A `False` parent match can indicate that the parent event was not available in the queried time window; it does not independently establish that the recorded relationship is invalid. Results depend on the Sysmon events still being available locally.

### Sanitized evidence export example

```powershell
# Read-only verification of the previously created evidence CSV
Import-Csv 'C:\ITLab\Investigation008\Encoded-PowerShell-Evidence.csv' |
    Format-List

# Count records consistently in Windows PowerShell 5.1
@(Import-Csv 'C:\ITLab\Investigation008\Encoded-PowerShell-Evidence.csv').Count

# Check file integrity
Get-FileHash 'C:\ITLab\Investigation008\Encoded-PowerShell-Evidence.csv' -Algorithm SHA256
```

## 7. Evidence Integrity

| Property | Verified result |
|---|---|
| File | `Encoded-PowerShell-Evidence.csv` |
| Evidence location | `C:\ITLab\Investigation008\` on DC01 |
| Exported record count | **1** |
| File size | **258 bytes** |
| Last modified | December 4, 2026, 9:46:35 PM (DC01 local time) |
| SHA-256 | `8016932853A450C85887885BED9807F680BFEF136150C85D86717946794C7942` |

The hash is an integrity reference for the exported CSV in its verified state. It does not independently authenticate the original event, prove chain of custody, or establish whether the behavior was authorized.

### Exported record summary

| TimeCreated | EventID | ProcessImage | ProcessID | ParentImage | ParentPID | EncodedCommandDetected | ParentGuidMatches | Classification |
|---|---:|---|---:|---|---:|---|---|---|
| 2026-11-21 12:15:52 PM | 1 | powershell.exe | 4444 | powershell.exe | 4960 | True | True | Requires analyst review |

## 8. Detection Engineering Context

The repository includes `detections/Detect-SuspiciousPowerShell.ps1`, an existing **Investigation 012** multi-indicator detector. Its inspected source searches Sysmon Event ID 1 PowerShell process records for encoded-command, execution-policy bypass, hidden-window, and dynamic execution indicators, and assigns a **Requires analyst review** classification to findings. Candidate MITRE ATT&CK mappings in that later script include **T1059.001** (PowerShell) and **T1027.010** (Command Obfuscation).

**Scope distinction:** This Investigation 008 report documents an earlier, separately verified encoded-command observation and GUID correlation. It does **not** claim that the Investigation 012 script was executed as part of the present evidence collection, that its detection quality was benchmarked, or that the observed event constitutes an ATT&CK-confirmed attack.

## 9. Findings and Disposition

**Finding 008-01 — Encoded PowerShell process observed.** Sysmon recorded a `powershell.exe` process (PID 4444) with an encoded-command argument indicator. The process ran in the context of the domain Administrator account.

**Finding 008-02 — Parent-child linkage verified.** The child's `ParentProcessGuid` exactly matched the earlier parent PowerShell process's `ProcessGuid`; `ParentGuidMatches` returned `True`.

**Finding 008-03 — Event contextualization required.** The execution is consistent with the lab's controlled detection-testing history, but the underlying encoded content was not analyzed in this investigation. Accordingly, the documented disposition remains **Requires analyst review**, not confirmed malicious activity.

**Finding 008-04 — Evidence integrity reference obtained.** The reduced CSV contains one verified record, with file size and SHA-256 captured for reproducibility checks.

## 10. Limitations and Recommended Next Steps

- The encoded command was **not decoded, executed, or behaviorally assessed** in this investigation.
- Process creation plus an encoded-command argument does not establish unauthorized activity, threat actor attribution, or compromise.
- The public CSV is a **sanitized derivative** of Sysmon records rather than a raw `.evtx` export. Preserve original Sysmon logs locally for further investigation.
- Confirmation of authorization would require administrative change records, a lab test plan, or other independent context.
- A future regression suite should test encoded-command argument variants, no-event handling, duplicate findings, safe CSV output behavior, and false positives before modifying the established Investigation 012 detector.
- Do not publish raw command lines containing credentials, tokens, private paths, or other sensitive values.

## 11. Conclusion

Investigation 008 demonstrates evidence-based PowerShell process monitoring and forensic correlation using actual Sysmon Event ID 1 records from an isolated Windows Server laboratory. The encoded-command indicator was observed, the parent-child relationship was independently confirmed through Process GUIDs, and a sanitized single-record evidence export was verified using SHA-256. The case remains **Requires analyst review** because technical indicators alone cannot determine authorization or malicious intent.

---

*Defensive cybersecurity training. No live incident, production SOC deployment, or confirmed malware activity is claimed.*
