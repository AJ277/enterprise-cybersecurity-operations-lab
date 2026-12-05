# Investigation 004 — Microsoft Defender Detection and Remediation

## Executive Summary

This investigation examined Microsoft Defender Antivirus telemetry from an isolated Windows Server 2025 Active Directory lab. Two existing records from the **Microsoft-Windows-Windows Defender/Operational** log documented detection of the harmless **EICAR antivirus test file** (Event ID **1116**) and a subsequent successful quarantine action (Event ID **1117**) on **November 21, 2026**. Both records identify the same test threat and affected path. The interval between the recorded event timestamps was **19 seconds**.

The evidence demonstrates that Defender's real-time protection detected this controlled test artifact and recorded a successful protective action. **This was not a real malware infection, a confirmed adversary intrusion, or a benchmark of Defender performance against real threats.**

## 1. Environment and Scope

| Component | Verified information |
|---|---|
| System | DC01, isolated Windows Server 2025 lab domain controller |
| Data source | `Microsoft-Windows-Windows Defender/Operational` |
| Event IDs | 1116 (detection), 1117 (action) |
| Test artifact | EICAR antivirus test file (harmless validation artifact) |
| Collection method | Windows PowerShell `Get-WinEvent` and `wevtutil epl` |
| Evidence location | `C:\ITLab\Investigation004\Defender-EICAR-Events.evtx` on DC01 |

The investigation analyzed previously recorded events; no malware was created or executed as part of this report preparation.

## 2. Investigation Objectives

1. Identify existing Defender detection and remediation events.
2. Correlate the event records using threat metadata, file path, process, and timestamp.
3. Examine Defender's reported remediation outcome.
4. Check current Defender service and real-time protection status.
5. Preserve a native log export and record its SHA-256 integrity reference.

## 3. Evidence Timeline

| Local event time (November 21, 2026) | Event ID | Observed record |
|---|---|---|
| 10:44:29 AM | 1116 | Microsoft Defender detected `Virus:DOS/EICAR_Test_File` through real-time protection. |
| 10:44:48 AM | 1117 | Microsoft Defender recorded a `Quarantine` action with success code `0x00000000` and status `No additional actions required`. |

**Observed timestamp difference: 19 seconds.** This is the elapsed time between the two log entries, not a validated end-to-end response-time metric.

### Correlated event attributes

| Attribute | Detection / remediation evidence |
|---|---|
| Threat name | `Virus:DOS/EICAR_Test_File` in both records |
| Threat ID | `2147519003` in both records |
| Reported severity / category | `Severe` / `Virus` — Defender's classification of the test signature |
| Affected path | `C:\ITLab\LocaleMetaData\eicar.com.txt` (event's resource path) |
| Process | `C:\Windows\System32\notepad.exe` in both records |
| Detection source | Real-Time Protection |
| Detection user context | `CORP\Administrator` |
| Action user context | `NT AUTHORITY\SYSTEM` |
| Action and result | Quarantine; `No additional actions required`; `0x00000000` (success) |
| Security intelligence at detection | `1.463.404.0` |
| Defender engine at detection | `1.1.26100.4` |

The matching threat ID, resource path, and process, together with the close timestamps, support treating these records as one controlled test sequence. The two different user contexts are preserved as reported; they do not by themselves establish which person initiated the test or the complete execution chain.

## 4. Protection Status Verification

A later `Get-MpComputerStatus` check returned:

| Property | Observed value |
|---|---|
| `AMServiceEnabled` | `True` |
| `AntivirusEnabled` | `True` |
| `RealTimeProtectionEnabled` | `True` |
| `AntivirusSignatureVersion` | `1.463.404.0` |
| `AntivirusSignatureLastUpdated` | November 21, 2026, 4:33:48 AM |

The reported signature version matches the version present in the event records. These values describe the status returned at the time of the check; they do **not** establish that security intelligence was up to date on December 4, 2026. Follow-up review of update connectivity and currency is recommended.

## 5. Read-Only Investigation and Evidence Commands

Inspect the existing detection and action records:

```powershell
Get-WinEvent -FilterHashtable @{
    LogName = 'Microsoft-Windows-Windows Defender/Operational'
    Id = 1116,1117
} -MaxEvents 10 |
    Select-Object TimeCreated,Id,Message |
    Format-List
```

Check Defender's reported protection status:

```powershell
Get-MpComputerStatus |
    Select-Object AMServiceEnabled,AntivirusEnabled,RealTimeProtectionEnabled,AntivirusSignatureVersion,AntivirusSignatureLastUpdated |
    Format-List
```

Preserve a native event-log export on the domain controller:

```powershell
New-Item -ItemType Directory -Path 'C:\ITLab\Investigation004' -Force
wevtutil epl 'Microsoft-Windows-Windows Defender/Operational' 'C:\ITLab\Investigation004\Defender-EICAR-Events.evtx' /q:'*[System[(EventID=1116 or EventID=1117)]]'
```

Verify the exported records and calculate the SHA-256 integrity reference:

```powershell
Get-WinEvent -Path 'C:\ITLab\Investigation004\Defender-EICAR-Events.evtx' |
    Select-Object TimeCreated,Id

(Get-WinEvent -Path 'C:\ITLab\Investigation004\Defender-EICAR-Events.evtx').Count

Get-FileHash 'C:\ITLab\Investigation004\Defender-EICAR-Events.evtx' -Algorithm SHA256 |
    Format-List Path,Hash
```

**Evidence handling:** Keep the original `.evtx` on DC01. It can contain host-specific event metadata and should not be committed to the public repository. The command shown exports all event IDs 1116 and 1117 in the log at the time of execution; the verified result for this specific export was two records.

## 6. Evidence Integrity

| Evidence item | Verified result |
|---|---|
| File name | `Defender-EICAR-Events.evtx` |
| Storage location | `C:\ITLab\Investigation004\` |
| File size | **69,632 bytes** |
| File last-written timestamp | **December 4, 2026, 8:51:38 PM** (DC01 local time) |
| Record count | **2** |
| Algorithm | **SHA-256** |

**SHA-256:**

```text
C9C9AB3B10AE3CE40E0FA3BBAD1C0F26B104D3FD23FAA9AE878DE35ABE89951F
```

This hash is an integrity reference for the exported file in its verified state. It does not establish the precise time of the original antivirus actions or independently authenticate the system that produced them.

## 7. Findings and Analyst Disposition

**Finding 004-01 — Controlled antivirus test successfully detected and quarantined.** Defender reported the EICAR test-file signature in Event 1116 and recorded a successful quarantine in Event 1117. **Disposition:** consistent with authorized lab validation, based on the known harmless EICAR test context; not a confirmed malware incident.

**Finding 004-02 — Real-time protection enabled when checked.** `Get-MpComputerStatus` returned enabled values for the Defender service, antivirus, and real-time protection. **Disposition:** configuration observation; continued protection and update currency should be monitored.

**Finding 004-03 — Signature currency not established.** The reported latest signature update was November 21, 2026, while the evidence-export activity occurred December 4, 2026. **Disposition:** follow up on signature-update health; no claim of successful updating since November 21.

## 8. Limitations and Next Steps

- EICAR is a harmless test artifact; the findings must not be presented as a real infection or adversarial attack.
- The 19-second difference measures event timestamps only, not general detection or remediation latency.
- The investigation did not independently examine Defender quarantine inventory, cloud security console telemetry, or additional host evidence.
- The original log export is retained locally. Public documentation includes sanitized descriptions and the integrity reference rather than the raw event file.
- Recommended follow-up: confirm security intelligence update health, re-check Defender event retention, and consider automated alerting or evidence correlation for IDs 1116/1117.

## 9. Conclusion

Investigation 004 demonstrates evidence-based endpoint security monitoring in a controlled Active Directory lab: retrieving Defender telemetry, correlating detection and remediation events, verifying the reported action result, checking protection status, and preserving native event-log evidence with a SHA-256 hash. It provides a reproducible SOC analyst case study without implying a real-world malware compromise or production SOC deployment.
