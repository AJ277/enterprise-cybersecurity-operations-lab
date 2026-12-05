# Investigation 013 — Risk-Based PowerShell Detection

**Project:** Enterprise Cybersecurity Operations Lab  
**Investigation:** 013  
**Environment:** Isolated Active Directory / Windows Server lab (`DC01.corp.example.test`)  
**Evidence verification date:** December 5, 2026  
**Classification:** Authorized lab assessment; analyst review required for individual findings

## 1. Executive Summary

Investigation 013 evaluated a weighted PowerShell detection-risk scoring script against 13 previously identified Sysmon Event ID 1 process-creation findings from Investigation 012. The scoring script completed successfully and reported **13 scored findings**. Of these, **12 received a risk score of 20 (Low)** for an execution-policy-bypass indicator and **one received a risk score of 30 (Low)** for an encoded-command indicator. No Medium or High findings were observed in this input set.

These results demonstrate the behavior of a rule-based triage model in a controlled lab. A detection indicator or a Low label does **not** establish whether an event was benign or malicious. The findings require review in context.

## 2. Investigation Objectives

- Review the local PowerShell risk-scoring implementation.
- Verify that all 13 findings from Investigation 012 were processed.
- Confirm scoring values and severity distribution against the implemented rules.
- Preserve a sanitized CSV that excludes usernames, full command lines, and process GUIDs.
- Record evidence integrity metadata and limitations for reproducibility.

## 3. Environment and Inputs

| Component | Description |
|---|---|
| Analysis host | `DC01` in the isolated `corp.example.test` lab |
| Detection source | Sysmon Operational log, Event ID 1 (process creation), processed during Investigation 012 |
| Scoring script | `C:\ITLab\detections\Score-PowerShellRisk.ps1` |
| Default input | `C:\ITLab\Investigation012-PowerShellFindings.csv` |
| Raw scoring output | `C:\ITLab\Investigation013-RiskScores.csv` |
| Sanitized export | `C:\ITLab\Investigation013\PowerShell-Risk-Scoring-Evidence.csv` |
| Input finding count | 13 |

The scoring script imports the Investigation 012 CSV, evaluates each finding's `Indicators` text, assigns an additive score, and outputs severity and an `AnalystDisposition` of `Pending review`. It reads previous detections rather than executing their recorded command lines.

## 4. Reviewed Risk Model

### Indicator weights

| Indicator text in input | Score contribution |
|---|---:|
| `Encoded PowerShell command` | +30 |
| `Execution policy bypass` | +20 |
| `Hidden PowerShell window` | +30 |
| `Dynamic command execution` | +40 |

The model adds points for every matching indicator in an individual finding. Thus a finding with multiple recognized indicators can receive a higher total than a finding containing one indicator.

### Severity bands

| Score | Assigned severity |
|---:|---|
| 70 or more | High |
| 40–69 | Medium |
| 20–39 | Low |
| Below 20 | Informational |

**Implementation note:** The reviewed source originally repeated the same `Import-Csv` assignment twice. The second assignment would replace the first, not duplicate the records. Removal of the redundant line was recommended before testing; the observed run completed with 13 records. The script's severity rules are lab-defined triage heuristics, not a validated likelihood or impact model.

## 5. Execution and Observed Results

The operator executed the scoring script on DC01 and reported:

```text
Risk scoring completed.
Findings scored: 13
```

A separate grouping of the actual scoring CSV by `RiskScore` and `Severity` returned:

```text
Count Name
----- ----
   12 20, Low
    1 30, Low
```

### Observed scoring distribution

| Detection pattern | Findings | Score per finding | Severity |
|---|---:|---:|---|
| Execution policy bypass | 12 | 20 | Low |
| Encoded PowerShell command | 1 | 30 | Low |
| **Total** | **13** | | **All Low** |

- **Low:** 13 findings.
- **Medium:** 0 findings.
- **High:** 0 findings.
- **Informational:** 0 findings among the scored detection results.

These values are consistent with the indicator frequencies observed in Investigation 012: 12 execution-policy-bypass findings and one encoded-command finding. They do not independently verify the full original command lines or intent of each event.

## 6. Relationship to Earlier Investigations

- **Investigation 007 — PowerShell Execution Monitoring and Process Correlation:** Previously documented authorized PowerShell execution and parent-child process relationships in the lab. Eleven execution-policy-bypass findings dated December 3, 2026 fall within that work's activity window, but each has not been individually attributed by command-line review in this investigation.
- **Investigation 008 — Encoded PowerShell Detection:** Previously documented an encoded PowerShell execution at November 21, 2026, 12:15:52 PM. Investigation 012 found an encoded-command event at the same timestamp, consistent with that prior controlled test.
- **Investigation 012 — Suspicious PowerShell Detection:** Supplied the 13 findings used as the scoring input for Investigation 013.

Correlation by timestamp and detection type is useful context but should not be represented as a complete per-event adjudication.

## 7. Sanitized Evidence Preservation

The original scoring CSV contains potentially sensitive details, including command lines, usernames, and process GUIDs. A separate sanitized file was exported with only:

- `TimeCreated`
- `Indicators`
- `RiskScore`
- `Severity`
- `AnalystDisposition`

No raw command lines, usernames, or process GUIDs were included in the sanitized evidence schema. The full raw analysis file remains on the lab host and should not be posted publicly without additional review.

### Verified evidence metadata

| Attribute | Verified value |
|---|---|
| Evidence filename | `PowerShell-Risk-Scoring-Evidence.csv` |
| Lab evidence location | `C:\ITLab\Investigation013\PowerShell-Risk-Scoring-Evidence.csv` |
| CSV record count | **13** |
| File size | **1,104 bytes** |
| Last modified (host-reported local time) | **December 5, 2026, 10:46:33 AM** |
| Hash algorithm | **SHA-256** |
| SHA-256 | `D71AC5DFAA9345A4552B807F5D04F780F35C51FA0141FFDFAC6FCA7E2DA7FD37` |

The SHA-256 value was calculated on DC01 with `Get-FileHash` for the sanitized CSV. It provides a reference against which a later copy of the exact same file can be compared; it does not, by itself, prove the provenance or truth of the event data.

## 8. Analyst Assessment

**Observed:** The script processed 13 findings; the distribution was 12 events scored 20/Low and one event scored 30/Low. All scored findings retained the script's `Pending review` analyst disposition at export time.

**Not established:** The investigation has not demonstrated an active compromise, attacker attribution, a malicious payload, or a validated severity model. `-ExecutionPolicy Bypass` can occur during authorized administrative operations, and command encoding also has legitimate applications.

**Operational significance:** The workflow shows how detection engineering can separate raw indicators from consistent, reviewable triage priorities. Risk scores should guide investigation order, not substitute for event-level analysis.

## 9. Limitations and Improvement Opportunities

1. **Limited features:** The current score is based on indicator strings; it does not consider parent process, privileges, digital signatures, execution history, script content, or external threat intelligence.
2. **Potential false positives:** Administrative scripts may legitimately use execution-policy bypass or encoded arguments.
3. **Detection coverage:** The upstream matching rules only flag selected PowerShell command-line patterns. Other suspicious execution forms may be missed.
4. **Uncalibrated thresholds:** Weighting and severity bands are locally defined; they have not been measured against a labeled test corpus.
5. **No individual adjudication:** All 13 scores are marked pending analyst review; no per-record malicious/benign disposition was established.
6. **Data sensitivity:** Keep the original unsanitized result files on the lab system and review any evidence before public release.
7. **Reproducibility:** The CSV file's hash records the exported artifact. Future runs may produce different output if input events, parsing rules, or the script version change.

Recommended improvements include deterministic unit tests for combinations of indicators, scores and boundary conditions; an allowlist or contextual annotations for approved lab activities; and a separate analyst field for validated disposition.

## 10. Conclusion

Investigation 013 successfully demonstrated **risk-based classification of 13 PowerShell detection findings**, producing **12 Low findings scored 20** and **one Low finding scored 30**. The exported sanitized CSV was verified to contain 13 records and its size, modification time, and SHA-256 hash were recorded. The findings support a documented detection-and-triage workflow for the enterprise lab, without claiming that the underlying activity constitutes a confirmed attack.

---

**Evidence handling note:** Dates and counts are transcribed from operator-provided DC01 command output. The actual CSV and underlying event logs were not independently inspected for this written report. Preserve original evidence on the lab host for future verification.
