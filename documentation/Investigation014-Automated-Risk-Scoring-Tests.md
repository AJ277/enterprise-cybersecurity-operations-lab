# Investigation 014 — Automated PowerShell Risk Scoring Tests

**Project:** Enterprise Cybersecurity Operations Lab  
**Investigation:** 014  
**Category:** Detection engineering / automated validation  
**Environment:** Isolated Active Directory lab, DC01 (`corp.example.test`)  
**Test date:** December 5, 2026  
**Disposition:** Five synthetic scoring tests passed; no malicious activity asserted

## Executive Summary

Investigation 014 validated the rule-based PowerShell risk-scoring component used in Investigation 013. A PowerShell test harness created five **synthetic** input records and invoked the portfolio scoring script. All five cases returned the expected numerical risk score and severity designation: **5 passed, 0 failed (100% of the selected cases)**. This is evidence of correct behavior for the five tested scenarios, not proof of comprehensive coverage, production readiness, or malicious execution.

A sanitized output CSV containing five test records was exported on DC01. Its size, modification timestamp, and SHA-256 hash were recorded to support subsequent integrity verification.

## Scope and Objectives

- Validate that the risk-scoring script assigns expected weights to selected PowerShell indicators.
- Verify severity labels at Low, Medium, and High levels using individual and combined indicators.
- Run tests using synthetic CSV data rather than executing encoded, hidden, or dynamic PowerShell commands.
- Preserve sanitized evidence without usernames, complete command lines, or process identifiers.
- Separate test-harness outcomes from security telemetry and real-world attack conclusions.

**Out of scope:** Demonstrating Sysmon detection accuracy, assessing false-positive or false-negative rates, verifying all boundary conditions, and proving threat attribution.

## Environment and Source Files

| Component | Location / description |
| --- | --- |
| Domain controller | `DC01.corp.example.test` |
| Test harness | `C:\ITLab\Portfolio\enterprise-cybersecurity-operations-lab\tests\Test-PowerShellRisk.ps1` |
| Scoring engine | `C:\ITLab\Portfolio\enterprise-cybersecurity-operations-lab\detections\Score-PowerShellRisk.ps1` |
| Synthetic input | `%TEMP%\CybersecurityLabTests\Investigation014-TestInput.csv` |
| Test engine output | `%TEMP%\CybersecurityLabTests\Investigation014-TestOutput.csv` |
| Sanitized evidence | `C:\ITLab\Investigation014\PowerShell-Unit-Test-Evidence.csv` |

The scoring-script dependency was confirmed present using `Test-Path`, which returned `True`.

## Scoring Rules Under Test

The risk engine applies additive weights for recognized indicators:

| Indicator | Score contribution |
| --- | ---: |
| Execution policy bypass | +20 |
| Encoded PowerShell command | +30 |
| Hidden PowerShell window | +30 |
| Dynamic command execution | +40 |

Severity thresholds implemented in the scoring script:

| Total score | Severity |
| ---: | --- |
| 0–19 | Informational |
| 20–39 | Low |
| 40–69 | Medium |
| 70 or above | High |

These weights and thresholds are **lab-defined prioritization heuristics**. They do not independently establish malicious intent or threat severity.

## Test Method

1. The harness constructed five synthetic CSV records describing different indicator combinations.
2. Synthetic metadata was used in place of live command execution; the input marked the command line `SYNTHETIC TEST - NOT EXECUTED`.
3. The harness invoked `Score-PowerShellRisk.ps1` with synthetic input and an output file path.
4. It imported the scored CSV and compared each case's `RiskScore` and `Severity` to the expected values.
5. It printed a PASS or FAIL line for each case, a summary count, and a nonzero exit code if any case failed.
6. The scored output was separately exported to a sanitized evidence CSV.

## Verified Test Results

| Test | Synthetic indicator input | Expected score | Expected severity | Observed test outcome |
| --- | --- | ---: | --- | --- |
| 1 | Execution policy bypass | 20 | Low | PASS |
| 2 | Encoded PowerShell command | 30 | Low | PASS |
| 3 | Dynamic command execution | 40 | Medium | PASS |
| 4 | Encoded PowerShell command; execution policy bypass | 50 | Medium | PASS |
| 5 | Encoded PowerShell command; hidden PowerShell window; dynamic command execution | 100 | High | PASS |

The observed console output included:

```text
Risk scoring completed.
Findings scored: 5
PASS: Test 1
PASS: Test 2
PASS: Test 3
PASS: Test 4
PASS: Test 5

Tests passed: 5
Tests failed: 0
```

**Result:** Five out of five selected cases passed, with zero reported failures. The test harness compared both score and severity for each scenario.

## Sanitized Evidence and Integrity

The original test output remains in the DC01 temporary directory. A sanitized CSV was exported from that output with these fields:

- `Indicators`
- `RiskScore`
- `Severity`
- `AnalystDisposition`
- `TestDataType` (set to `Synthetic`)

The export excludes account names, command-line strings, and process GUIDs. The CSV is evidence of **scoring outputs**, while the observed test console output is evidence of **PASS/FAIL assertions**; the sanitized CSV alone does not record each assertion's PASS status.

| Evidence attribute | Verified value |
| --- | --- |
| Filename | `PowerShell-Unit-Test-Evidence.csv` |
| DC01 location | `C:\ITLab\Investigation014\PowerShell-Unit-Test-Evidence.csv` |
| Records exported | 5 |
| File size | 505 bytes |
| Last modified (DC01 local time) | December 5, 2026, 10:55:27 AM |
| Hash algorithm | SHA-256 |
| SHA-256 | `5FE62CE205E25CEFFF022EB2E5579ECBB3C62905A02BCCACBB6B2093533A4A47` |

### Evidence verification commands

```powershell
$EvidencePath = 'C:\ITLab\Investigation014\PowerShell-Unit-Test-Evidence.csv'
@(Import-Csv $EvidencePath).Count
Get-Item $EvidencePath | Select-Object Name, Length, LastWriteTime
Get-FileHash $EvidencePath -Algorithm SHA256 | Format-List Path, Hash
```

The SHA-256 fingerprint is a reference against which later copies of the same file can be checked. It does not, by itself, authenticate the original collection method or provide a complete chain of custody.

## Relationship to Previous Investigations

- **Investigation 012 — Suspicious PowerShell Detection:** Identified 13 Sysmon Event ID 1 process records containing monitored command-line indicators (12 execution policy bypass; 1 encoded command).
- **Investigation 013 — Risk-Based PowerShell Detection:** Scored those 13 observed findings using the lab's weighted model; 12 had score 20 (Low), and 1 had score 30 (Low).
- **Investigation 014 — Automated Risk Scoring Tests:** Independently checked five **synthetic scoring scenarios** spanning Low, Medium, and High outputs. These are not additional observed Sysmon events.

## Analyst Assessment

The test results provide positive evidence that the risk-scoring implementation produced the expected results for the five defined cases. The model can distinguish the tested indicator combinations by cumulative weights and assigned severity tiers.

The outcome should be classified as **successful automated validation of a limited scoring test suite**, rather than a detection of confirmed adversary activity. Neither synthetic input strings nor scoring classifications should be represented as real malware execution or confirmed attacks.

## Limitations

1. Only five positive scoring cases were evaluated; no exhaustive boundary-value or negative-input suite was demonstrated.
2. The suite does not directly verify Sysmon parsing, log completeness, regex detection coverage, or event correlation.
3. The five synthetic cases were generated by the test harness, not captured as live process creation events.
4. The scoring model uses additive command-line indicator weights; account privilege, execution context, process lineage, prevalence, and allow-listing are not incorporated into these test assertions.
5. The sanitized evidence CSV captures model output but not the test harness's console PASS/FAIL log. The console results were observed during execution.
6. A 100% pass rate applies only to these five cases and is not a general accuracy or detection-rate claim.
7. The local evidence path is retained on DC01; this Markdown report does not embed the raw CSV or claim that it has been published.

## Recommended Follow-Up

Future iterations could add negative tests, edge cases at severity boundaries, malformed or missing indicator fields, compound indicator cases, and explicit tests against known benign PowerShell command lines. The scoring rules should also be reviewed for overlapping or ambiguous indicator matching and potential false positives.

## Conclusion

**Investigation 014 completed its defined automated scoring validation:** five synthetic records were processed, all five score-and-severity assertions passed, and five sanitized output records were preserved with a recorded SHA-256 integrity reference. The exercise supports the lab's detection-engineering portfolio while maintaining a clear distinction between unit-test results and actual security incidents.
