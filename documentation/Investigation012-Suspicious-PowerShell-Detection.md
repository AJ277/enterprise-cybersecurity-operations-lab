# Investigation 012 — Suspicious PowerShell Detection

**Project:** Enterprise Cybersecurity Operations Lab  
**Investigation:** 012  
**Host:** DC01 (`DC01.corp.example.test`)  
**Platform:** Windows Server 2025 / Active Directory lab  
**Data source:** Sysmon Operational log, Event ID 1 (Process Create)  
**Investigation date:** December 5, 2026  
**Assessment:** Detection indicators observed; **requires analyst review**. No malicious activity confirmed.

## 1. Executive Summary

A PowerShell-based detection script examined retained Sysmon process-creation telemetry for indicators commonly associated with suspicious PowerShell execution. The script returned **13 matching process events** within a rolling 30-day query window: **12 execution-policy-bypass indicators** and **one encoded-command indicator**. All matched processes were reported as `powershell.exe`.

The encoded-command event occurred on November 21, 2026 at 12:15:52 PM, matching the timestamp of the authorized lab activity documented in Investigation 008. Eleven execution-policy-bypass matches occurred on December 3, 2026, during the broader PowerShell script-testing period examined in Investigation 007. The available evidence supports those temporal associations but does not independently establish the purpose of every command.

The results demonstrate that the detector can retrieve and flag relevant Sysmon Event ID 1 telemetry. **A matching indicator does not, by itself, prove compromise, malware execution, or adversarial activity.**

## 2. Objective and Scope

- Identify selected suspicious PowerShell execution patterns from actual Sysmon process creation events.
- Summarize the observed detections without publishing raw command lines or account identifiers.
- Correlate noteworthy timestamps with previously documented, authorized lab investigations.
- Preserve a reproducible, hashed, sanitized CSV as an evidence-integrity reference.
- Distinguish observed telemetry from conclusions requiring further analyst validation.

The analysis covers the Sysmon events retained on DC01 at execution time and meeting the script's rolling **previous 30 days** filter. It is **not** a retrospective enumeration of all PowerShell activity or proof that all forms of suspicious PowerShell execution were detected.

## 3. Detection Environment

**Script on DC01:** `C:\ITLab\detections\Detect-SuspiciousPowerShell.ps1`  
**Primary event source:** `Microsoft-Windows-Sysmon/Operational`, Event ID `1`  
**Raw local output:** `C:\ITLab\Investigation012-PowerShellFindings.csv`  
**Sanitized evidence:** `C:\ITLab\Investigation012\Suspicious-PowerShell-Evidence.csv`

The inspected script:

1. Reads Sysmon Event ID 1 events from the previous 30 days.
2. Extracts named fields from each event's XML.
3. Restricts matches to executable image paths ending in `powershell.exe` or `pwsh.exe`.
4. Tests the **process command line** for four indicator patterns.
5. Exports matching records as CSV and marks each as `Requires analyst review`.

This detector reads existing logs; it does not run the commands contained in the logs. The original output includes potentially sensitive command lines and is retained locally rather than copied into the public portfolio.

### Detection patterns implemented

| Indicator | Script detection approach | Interpretation caveat |
|---|---|---|
| Encoded command | `-EncodedCommand` or `-enc` command-line argument | Encoding is not independently malicious. |
| Execution policy bypass | `-ExecutionPolicy Bypass` or `-ep Bypass` argument | Often used in authorized administrative testing. |
| Hidden window | `-WindowStyle Hidden` or `-w Hidden` argument | Requires process and usage context. |
| Dynamic execution | `Invoke-Expression` or `IEX` appearing in the process command line | May miss invocations appearing only in script contents. |

The detector is a **candidate indicator filter**, not a comprehensive PowerShell behavioral engine. Its regular expressions recognize selected switch forms, not all possible aliases, spacing, argument variants, script content, or evasion methods. Event visibility depends on the Sysmon configuration and log retention.

## 4. Verified Detection Results

The script reported:

```text
Detection completed.
Findings: 13
Report saved to: C:\ITLab\Investigation012-PowerShellFindings.csv
```

Grouping the source CSV's `Indicators` field produced:

| Matched indicator | Matching process events | Share of findings |
|---|---:|---:|
| Execution policy bypass | 12 | 92.3% |
| Encoded PowerShell command | 1 | 7.7% |
| **Total** | **13** | **100%** |

These are **13 recorded matching process events**, not 13 established attacks. The observed groupings were mutually exclusive in this export; the script can otherwise assign multiple indicators to a single event.

### Date-level distribution

| Date | Indicator | Count |
|---|---|---:|
| November 21, 2026 | Encoded PowerShell command | 1 |
| November 21, 2026 | Execution policy bypass | 1 |
| December 3, 2026 | Execution policy bypass | 11 |
| **Total** | | **13** |

### Event timestamps

| Timestamp (DC01 local display) | Indicator | Image |
|---|---|---|
| Nov 21, 2026, 12:15:52 PM | Encoded command | `powershell.exe` |
| Nov 21, 2026, 12:21:14 PM | Execution policy bypass | `powershell.exe` |
| Dec 3, 2026, 11:40:28 AM | Execution policy bypass | `powershell.exe` |
| Dec 3, 2026, 11:47:05 AM | Execution policy bypass | `powershell.exe` |
| Dec 3, 2026, 11:53:02 AM | Execution policy bypass | `powershell.exe` |
| Dec 3, 2026, 11:56:10 AM | Execution policy bypass | `powershell.exe` |
| Dec 3, 2026, 11:58:09 AM | Execution policy bypass | `powershell.exe` |
| Dec 3, 2026, 12:04:43 PM | Execution policy bypass | `powershell.exe` |
| Dec 3, 2026, 12:06:19 PM | Execution policy bypass | `powershell.exe` |
| Dec 3, 2026, 12:22:07 PM | Execution policy bypass | `powershell.exe` |
| Dec 3, 2026, 12:23:43 PM | Execution policy bypass | `powershell.exe` |
| Dec 3, 2026, 12:25:26 PM | Execution policy bypass | `powershell.exe` |
| Dec 3, 2026, 12:27:33 PM | Execution policy bypass | `powershell.exe` |

No matches for the hidden-window or dynamic-execution patterns were reported in the summarized results. This does **not** establish that such behavior never occurred; it establishes only that this script did not flag those indicators in its queried event set.

## 5. Correlation With Previous Investigations

### Investigation 008 — Encoded PowerShell Detection

The November 21, 2026 event at **12:15:52 PM** aligns with the earlier Investigation 008 Sysmon Event ID 1 finding. That investigation identified a `powershell.exe` process (PID 4444) and validated its parent PowerShell process relationship using the parent Process GUID. The earlier event was treated as authorized lab activity requiring analyst context, not proof of malware.

The timestamp match supports correlation. The current sanitized Investigation 012 output omits Process GUIDs, so it does not independently repeat Investigation 008's GUID-based validation.

### Investigation 007 — PowerShell Process Correlation

The **11 December 3** execution-policy-bypass matches occurred during the authorized lab PowerShell script-testing period described in Investigation 007. That investigation documented a parent PowerShell session and child processes used for detection, correlation, and risk-scoring scripts. This timing is **consistent with** authorized administrative testing; individual command purposes have not been independently validated in the present sanitized dataset.

## 6. Evidence Preservation and Integrity

A sanitized version of the CSV was produced by selecting only:

- `TimeCreated`
- `EventID`
- `ProcessImage` (executable filename only)
- `ParentImage` (executable filename only, where recorded)
- `Indicators`
- `Classification`

**Excluded from the public-facing export:** full process command lines, account usernames, full image paths, and Process GUIDs. The original raw detection CSV is kept on DC01 for local analyst review.

| Evidence attribute | Verified value |
|---|---|
| Sanitized filename | `Suspicious-PowerShell-Evidence.csv` |
| Local path | `C:\ITLab\Investigation012\Suspicious-PowerShell-Evidence.csv` |
| Exported records | **13** |
| File size | **1,584 bytes** |
| Last modification | **December 5, 2026, 10:36:15 AM** (DC01 local display) |
| Hash algorithm | SHA-256 |
| SHA-256 | `7DDF2C6ED4121F97EF3DFCB6FE6D41070608C73EC32BF97571BF4E3DAF96565E` |

The record count, size, modification time, and SHA-256 were supplied from PowerShell checks against the actual exported file. The hash identifies this **specific local CSV version**; re-exporting, editing, changing line endings, or reordering rows may produce a different hash. A hash does not, by itself, verify the truth of the underlying events or establish an end-to-end chain of custody.

## 7. Detection Assessment

**Observed:** 13 matched PowerShell process-creation records, comprising 12 execution-policy-bypass matches and one encoded-command match.

**Supported conclusion:** Sysmon Event ID 1 telemetry and the PowerShell detection script provide demonstrable visibility into these command-line indicators in the lab.

**Not established:** malicious intent, exploitation, execution of malware, persistence, privilege escalation, data exfiltration, or compromise. No such claims should be inferred from the indicator count alone.

**Disposition:** **Requires analyst review**. Previously documented authorized lab activity provides plausible benign context for the matching timestamps. Additional raw event review would be needed to classify each event individually.

## 8. Limitations and Improvements

1. **Command-line scope:** The current script inspects process command lines, not every script block or child process behavior. PowerShell Event ID 4104 can complement this view (see Investigation 009).
2. **Regex coverage:** Exact and abbreviated switch formats beyond those explicitly handled may be missed; review for case, punctuation, and argument variations.
3. **Risk of false positives:** `-ExecutionPolicy Bypass` is not necessarily hostile; legitimate administration must be distinguished from threats.
4. **Attribution:** The sanitized evidence deliberately excludes users and Process GUIDs. Those details remain available only in locally retained raw data, subject to event retention.
5. **Completeness:** The 30-day query window and Sysmon collection settings bound the results. No negative claims about unseen activity are supported.
6. **Public repository handling:** Publish the Markdown report and suitable sanitized artifacts only after checking for local environment identifiers; never commit raw commands containing secrets.

Future improvements could include event-level analyst dispositions, explicit allowlisting of known test commands, more robust argument parsing, optional correlation to script block logging, and unit tests with benign and intentionally suspicious synthetic inputs. Such improvements are **recommendations**, not work claimed completed by this investigation.

## 9. Conclusion

Investigation 012 validated a working Sysmon-based suspicious PowerShell indicator detector in an isolated Active Directory lab. The script identified **13 matching process events** across November 21 and December 3, 2026, and produced a **13-record sanitized evidence file** with a verified **SHA-256** integrity reference. The findings correlate temporally with earlier authorized PowerShell investigations and remain **analyst-review indicators rather than confirmed threats**.

---

**Related portfolio reports:** Investigation 007 — PowerShell Execution Monitoring and Process Correlation; Investigation 008 — Encoded PowerShell Detection; Investigation 009 — PowerShell Script Block Logging.
