# Investigation 006 — Sysmon Process Creation Monitoring

**Project:** Enterprise Cybersecurity Operations & Detection Engineering Lab  
**Environment:** Isolated Windows Server 2025 Active Directory laboratory  
**Host:** DC01 (`corp.example.test`)  
**Investigation date:** December 4, 2026  
**Classification:** Authorized defensive lab investigation; no confirmed malicious activity

## 1. Executive Summary

This investigation assessed Microsoft Sysmon's operational status, event coverage, and process-creation telemetry on the DC01 laboratory domain controller. The Sysmon service was running automatically, its Operational log was enabled, and 5,144 records were reported at the time of the baseline query. Sysmon Event ID 1 accounted for 2,810 of those records.

Analyst review of existing Event ID 1 records confirmed the presence of process image, command-line, parent-process, execution-user, process GUID, parent GUID, process ID, parent PID, and SHA-256 hash fields. A reduced, five-record CSV evidence sample was exported and hashed for integrity verification. These records reflect routine-looking Windows process activity; their appearance alone does not establish benignness or maliciousness.

## 2. Objective and Scope

- Verify that Sysmon is installed, running, and logging on DC01.
- Enumerate event types currently present in the Sysmon Operational log.
- Inspect actual process-creation records for useful forensic fields.
- Record the visible Sysmon configuration and its monitoring limitations.
- Export a reduced event sample without sensitive command-line arguments or account identities.
- Preserve a SHA-256 reference hash for the exported evidence.

**Scope limitation:** This is a point-in-time review of one isolated domain controller, not an enterprise-wide logging assessment or performance test. The five exported events are a recent sample, not a representative statistical sample of all processes.

## 3. System and Sysmon Baseline

| Property | Observed value |
|---|---|
| Operating environment | Windows Server 2025 domain controller, DC01 |
| Service name | `Sysmon64` |
| Service state | Running |
| Start type | Automatic |
| Sysmon version | 15.22 (`Sysmon64.exe` file version 15.22.0.0) |
| Sysmon executable | `C:\Windows\Sysmon64.exe` |
| Driver | `SysmonDrv` |
| Event log | `Microsoft-Windows-Sysmon/Operational` |
| Event log enabled | True |
| Operational log records at baseline query | 5,144 |

### Active configuration observed with `Sysmon64.exe -c`

| Configuration field | Observed value |
|---|---|
| Config file displayed | `"C:\ITLab\Sysmon64.exe" -accepteula -i` |
| Hash algorithm | SHA256 |
| Network connection monitoring | Disabled |
| Image loading monitoring | Disabled |
| CRL checking | Enabled |
| DNS lookup | Enabled |
| Archive directory | `-` |

The displayed config-file entry is an installation-command string, not evidence of a separately maintained XML rule set. We did **not** modify or replace the current Sysmon configuration during this investigation. Active Event ID 1 collection is confirmed by recorded events; no claim is made that other event categories were comprehensively evaluated.

## 4. Sysmon Event Distribution

The following counts were observed when the Operational log held 5,144 records:

| Event ID | Event type | Count |
|---|---|---:|
| 1 | Process creation | 2,810 |
| 4 | Sysmon service state change | 10 |
| 5 | Process termination | 2,323 |
| 16 | Sysmon configuration change | 1 |
| **Total** | | **5,144** |

Counts describe events present in the log at query time, not an overall lifetime total or incident count.

## 5. Process Creation Field Verification

The Event ID 1 query returned populated fields including `Image`, `CommandLine`, `ParentImage`, `User`, and `ProcessGuid`. A separate single-event field inspection also verified:

| Field | Example observed |
|---|---|
| Image | `C:\Windows\System32\RuntimeBroker.exe` |
| ProcessId | `2632` |
| ParentImage | `C:\Windows\System32\svchost.exe` |
| ParentProcessId | `992` |
| ProcessGuid | Present |
| ParentProcessGuid | Present |
| Hashes | SHA-256 present |

Process GUIDs are useful for correlating process activity across records and avoiding ambiguity when operating-system PIDs are reused. Command lines and hashes add forensic context, but a filename or hash alone does not establish authorization or maliciousness.

## 6. Sanitized Five-Event Evidence Sample

A reduced CSV was exported from the five most recent Sysmon Event ID 1 records at collection time. The export omitted full user names, full process GUIDs, complete executable paths, and command-line arguments.

| Time (DC01 local) | Process | Parent | Process ID | Parent PID | Hash field | GUID field |
|---|---|---|---:|---:|---|---|
| 2026-12-04 21:19:03 | `WmiPrvSE.exe` | `svchost.exe` | 5332 | 992 | Present | Present |
| 2026-12-04 21:20:48 | `MoUsoCoreWorker.exe` | `svchost.exe` | 7880 | 8056 | Present | Present |
| 2026-12-04 21:20:48 | `svchost.exe` | `services.exe` | 3660 | 784 | Present | Present |
| 2026-12-04 21:20:48 | `backgroundTaskHost.exe` | `svchost.exe` | 5532 | 992 | Present | Present |
| 2026-12-04 21:20:48 | `RuntimeBroker.exe` | `svchost.exe` | 2632 | 992 | Present | Present |

**Verification results:** Five records were read back from the exported CSV; five of five contained a hash field and five of five contained a process GUID field. The report does not characterize these records as detections or confirmed incidents.

## 7. Evidence Preservation and Integrity

| Evidence attribute | Verified result |
|---|---|
| Evidence filename | `Sysmon-Process-Events.csv` |
| Location on DC01 | `C:\ITLab\Investigation006\Sysmon-Process-Events.csv` |
| File size | 549 bytes |
| Last write time | December 4, 2026, 9:23:14 PM (DC01 local time) |
| Verified records | 5 |
| Hash algorithm | SHA-256 |

**SHA-256:**

```text
7BC979EDA074CC3CF3BE85B3CA39A2147DD162A2DC32B3F8884ED23CB4B05F33
```

The hash is an integrity reference for the specific reduced CSV export; it is not a hash of the source Sysmon event log or a proof of event authenticity. The file should remain on DC01 or in approved lab evidence storage. Do not publish raw event logs or unreviewed command lines to the public repository.

## 8. Reproduction and Verification Commands

Run these read-only commands in an elevated PowerShell session on DC01:

```powershell
# Verify Sysmon service and log status
Get-Service -Name Sysmon64,Sysmon -ErrorAction SilentlyContinue |
    Select-Object Name,Status,StartType
Get-WinEvent -ListLog 'Microsoft-Windows-Sysmon/Operational' |
    Select-Object LogName,IsEnabled,RecordCount

# Inspect event distribution
Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' |
    Group-Object Id | Sort-Object Name |
    Select-Object @{Name='EventID';Expression={$_.Name}},Count

# Inspect installed configuration without changing it
Sysmon64.exe -c

# Verify this specific export on DC01
$Evidence = 'C:\ITLab\Investigation006\Sysmon-Process-Events.csv'
(Import-Csv $Evidence).Count
Get-Item $Evidence | Select-Object Name,Length,LastWriteTime
Get-FileHash $Evidence -Algorithm SHA256 | Format-List Path,Hash
```

## 9. Security Assessment

**Observations**

1. Sysmon service and Operational logging were enabled during the assessment.
2. Process-creation logging was active and returned complete, useful forensic fields in inspected records.
3. SHA-256 hashes and process GUIDs were present in each of the five exported samples.
4. Network connection and image-loading monitoring were disabled in the displayed configuration.
5. No confirmed threat, unauthorized activity, or suspicious process chain was established from this five-record sample.

**Assessment:** The lab supports foundational endpoint process monitoring and forensic analysis, but its current telemetry coverage is narrower than a purpose-built enterprise Sysmon configuration. Enabling additional event categories requires deliberate configuration, logging-volume planning, and testing; those changes were not performed in this investigation.

## 10. Limitations and Recommended Follow-up

- Investigate log retention and rollover, if future exercises require reliable historic evidence.
- Consider a version-controlled, reviewed Sysmon configuration in a separate change-controlled lab exercise.
- Evaluate network connection, DNS, file, and module-load telemetry according to monitoring goals and expected event volume; no such coverage is claimed here.
- Add reproducible parsing and validation tests for exported Sysmon events.
- For later investigations, correlate Sysmon process GUIDs and process IDs with PowerShell Script Block Logging Event ID 4104 when timestamps and process contexts support the match.
- Retain full raw evidence privately; publish only sanitized excerpts and verifiable reference hashes.

## 11. Conclusion

Investigation 006 verified operational Sysmon process-creation logging on DC01, documented the observed configuration, inspected forensic event fields, and preserved a five-record reduced evidence export with a SHA-256 integrity reference. The results establish a defensible baseline for subsequent PowerShell detection and event-correlation work, without claiming malware detection or production SOC coverage.
