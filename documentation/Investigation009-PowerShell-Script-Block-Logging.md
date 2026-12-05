# Investigation 009 — PowerShell Script Block Logging and Sysmon Correlation

**Enterprise Cybersecurity Operations Lab**  
**System:** DC01 (`DC01.corp.example.test`)  
**Investigation date:** December 4, 2026  
**Status:** Evidence collected; analyst review required  
**Assessment:** Logging and process correlation demonstrated. No malicious activity confirmed.

## 1. Executive Summary

This investigation verified PowerShell Script Block Logging on the lab domain controller, identified retained Windows PowerShell Operational Event ID **4104** records, and correlated a set of script block events to a likely originating PowerShell process using Sysmon Event ID **1** process-creation telemetry. A check for a matching Sysmon Event ID **5** process-termination event returned no results in the retained data.

An important finding was **process ID reuse**: two different processes used PID `2824` on December 4. The process-start times, executable names, and distinct Sysmon Process GUIDs distinguished these instances. The correlation is strongly supported by timing, PID, executable, and account context; PowerShell Event ID 4104 does **not** itself include the Sysmon Process GUID.

Only sanitized event metadata was exported. The investigation did not determine that any observed activity was malicious.

## 2. Objectives and Scope

- Verify that Script Block Logging is configured and that Event ID 4104 records are present.
- Examine event metadata without collecting or publishing script block contents.
- Correlate PowerShell event execution metadata with Sysmon process creation telemetry.
- Evaluate PID reuse and the limits of a PID-only correlation.
- Preserve a minimal, sanitized CSV and record its SHA-256 digest.

**Scope:** Authorized Windows Server 2025 Active Directory laboratory domain controller, `DC01.corp.example.test`. Results describe retained local telemetry, not an enterprise-wide detection rollout.

## 3. Logging Configuration and Event Availability

The registry value at:

`HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging`

returned:

| Setting | Observed value | Interpretation |
|---|---|---|
| `EnableScriptBlockLogging` | `1` | Script Block Logging enabled by policy |
| `EnableScriptBlockInvocationLogging` | No value displayed | Not verified as enabled; not assumed disabled universally |

The `Microsoft-Windows-PowerShell/Operational` log contained **1,086 retained Event ID 4104 records** when counted. This count represents the log at the time of the query, not the lifetime total.

## 4. Observed Script Block Metadata

The initial five most recent events were records **1408–1412**, dated December 4, 2026, approximately 9:52–9:57 PM. All identified `DC01.corp.example.test`; their account SID ended in `-500`, consistent with the domain's built-in Administrator account. The complete SID is intentionally omitted from this public report.

A subsequent five-event metadata query returned newer records **1448–1452** around 9:59 PM:

| Record ID | Timestamp (local) | Message number / total | Script path (sanitized) |
|---|---|---|---|
| 1448 | 2026-12-04 9:59:38 PM | 1 / 1 | `TS_DiagnosticHistory.ps1` |
| 1449 | 2026-12-04 9:59:38 PM | 1 / 1 | `TS_DiagnosticHistory.ps1` |
| 1450 | 2026-12-04 9:59:38 PM | 1 / 1 | `TS_DiagnosticHistory.ps1` |
| 1451 | 2026-12-04 9:59:41 PM | 1 / 1 | No path recorded |
| 1452 | 2026-12-04 9:59:41 PM | 1 / 1 | No path recorded |

Each of these five entries had a distinct `ScriptBlockId`. The three script-file records used a path under `C:\WINDOWS\TEMP\SDIAG_...\`, but the filename and directory pattern alone do not prove that the activity was benign, malicious, or initiated by a particular Windows component. Script contents were not examined in this workflow.

A later execution-metadata query returned **records 1451–1455**, with all five reporting:

- **Execution Process ID:** `2824`
- **Execution Thread ID:** `7348`
- **Timestamps:** December 4, 2026, 9:59:41–9:59:57 PM

These are the five records exported as investigation evidence. The observed content/path details for records 1448–1450 are contextual findings and **are not included** in the exported five-record CSV.

## 5. Sysmon Process Correlation

Sysmon Event ID 1 queries returned two different process creations bearing PID `2824` on December 4, 2026:

| Attribute | Earlier instance | Relevant later instance |
|---|---|---|
| Creation time (local) | 5:30:49 PM | 9:50:20 PM |
| Image | `svchost.exe` | `powershell.exe` |
| PID | `2824` | `2824` |
| Parent image | `services.exe` | `explorer.exe` |
| Parent PID | `752` | `4384` |
| Sysmon Process GUID | `{0aa99a06-693f-6b13-3a00-000000001100}` | `{0aa99a06-a61c-6b13-a100-000000001400}` |

The Sysmon creation record for the 9:50:20 PM `powershell.exe` instance identified its user as **`CORP\Administrator`**. This is consistent with the Administrator SID on the earlier inspected PowerShell 4104 records.

**Assessment:** The 9:50 PM `powershell.exe` instance is the supported candidate for the 9:59 PM Event ID 4104 records: it has the matching PID, launched before those events, and has the expected executable and user context. The 5:30 PM `svchost.exe` event demonstrates PID reuse and is not interchangeable with the later PowerShell process. Because Event ID 4104 lacks a Sysmon Process GUID, this is **time- and context-based correlation**, not a direct GUID join. The investigation did not establish the earlier instance's exact termination time.

A search of retained Sysmon Event ID 5 records for the later PowerShell Process GUID returned **no match**. This is a finding about available logs only; it does **not** prove that the process remained running.

## 6. Evidence Export and Integrity

A sanitized CSV was generated from **PowerShell Event ID 4104 records 1451–1455**. Exported fields were:

`TimeCreated`, `EventID`, `RecordId`, `Computer`, `ExecutionProcessID`, `MessageNumber`, `MessageTotal`, `ScriptBlockId`, and `ScriptFileName`.

The export excluded `ScriptBlockText`, full script paths, account SIDs, and command-line arguments. The five-record export command reported `Records exported: 5`.

| Evidence property | Verified value |
|---|---|
| Source system | DC01 |
| Evidence path on lab VM | `C:\ITLab\Investigation009\PowerShell-ScriptBlock-Evidence.csv` |
| File name | `PowerShell-ScriptBlock-Evidence.csv` |
| Exported row count | 5 |
| File size | 792 bytes |
| Last write time (local) | December 4, 2026, 10:04:23 PM |
| Hash algorithm | SHA-256 |
| SHA-256 | `96D119F59746C249C89423CFE53E8C80CB6964690C7FA783121BF8D70D9EBDB2` |

**Integrity note:** This SHA-256 hash identifies the exported file at verification time. The CSV remains on DC01; the hash is not a substitute for secure retention of the source logs or a full chain-of-custody record. The CSV itself has not been independently uploaded or rehashed here.

## 7. Detection and Investigation Value

This exercise demonstrates:

1. **Host telemetry validation:** Confirmation of both policy configuration and actual 4104 record production.
2. **Metadata-first triage:** Use of event IDs, timestamps, script block IDs, message sequencing, and execution process identifiers without publishing script text.
3. **Cross-source correlation:** Comparison of Windows PowerShell operational telemetry to Sysmon process creation records.
4. **PID-reuse handling:** Recognition that PID values are not globally unique or stable over time; process start time and Sysmon GUIDs distinguish separate instances.
5. **Evidence handling:** Export of a deliberately limited dataset with an integrity hash and file metadata.

## 8. Limitations and Follow-Up

- **No maliciousness determination:** No script payload, command behavior, network connections, or suspicious downstream actions were evaluated.
- **No direct 4104-to-Sysmon GUID field:** Attribution to the later PowerShell instance is supported by multiple contextual indicators, not a shared Process GUID.
- **No matching Event ID 5:** Absence from the retained log does not establish process survival or lifetime.
- **Log counts are time-dependent:** Later queries may yield additional events as logging continues.
- **Limited export:** The five-record CSV captures events 1451–1455 only; records 1448–1450 and Sysmon entries were separately reviewed but not included in that CSV.
- **No raw log distribution:** Original PowerShell and Sysmon logs remain on the lab system. Public documentation uses sanitized descriptions.

If further triage is authorized, useful follow-up would include reviewing the full 4104 content **locally**, checking relevant PowerShell 400/403 and Sysmon 1/5 activity, verifying the diagnostic script's provenance, and recording exact collection times and time zones.

## 9. Conclusion

**Investigation 009 successfully established functioning Script Block Logging, five exported PowerShell 4104 events, contextual Sysmon process correlation, and an important PID-reuse observation.** The evidence supports a defensible analyst review and demonstrates process-correlation methodology. It does **not** establish an attack or prove that the script activity was malicious.

---

*Portfolio note: This report documents authorized activity observed in an isolated cybersecurity lab and distinguishes verified evidence from interpretation. Secrets and full script contents are intentionally excluded.*
