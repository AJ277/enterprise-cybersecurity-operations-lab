# SOC Case Report — Investigation 017A



**Case ID:** SOC-017A

**Case title:** Encoded PowerShell Execution

**Analyst role:** SOC Tier 1

**Environment:** Enterprise Cybersecurity Operations Lab

**Affected host:** DC01.corp.example.test

**Account:** CORP\\Administrator

**Event timestamp:** November 21, 2026, 12:15:52 PM (host local time)

**Initial severity:** Low (illustrative risk score: 30)

**Final disposition:** Authorized lab activity

**Escalation required:** No, based on the documented controlled test



## 1. Alert Description



Sysmon Event ID 1 recorded execution of Windows PowerShell with the `-EncodedCommand` argument.



Encoded PowerShell commands can be used for legitimate administrative purposes, but may also appear in suspicious execution activity.



The event was identified by a PowerShell detection script examining Sysmon process creation telemetry.



## 2. Supporting Evidence



- **Event source:** Microsoft-Windows-Sysmon/Operational

- **Event ID:** 1 — Process Create

- **Indicator:** `-EncodedCommand`

- **User:** CORP\\Administrator

- **Executable:** powershell.exe

- **Sanitized Sysmon evidence:** `Encoded-PowerShell-Evidence.csv` (retained locally on DC01 under `C:\ITLab\Investigation008\`; see Investigation 008).

- **Related detection implementation:** `detections/Detect-SuspiciousPowerShell.ps1` (Investigation 012; not independently established as the script that generated the original event).

- **Risk-scoring evidence:** `PowerShell-Risk-Scoring-Evidence.csv` (retained locally on DC01 under `C:\ITLab\Investigation013\`; the matching event has an illustrative score of 30 and Low severity).



The original investigation confirmed that the command was generated intentionally as part of an authorized cybersecurity lab exercise.



## 3. Investigation Procedure



1. Reviewed the recorded Sysmon process creation event.

2. Confirmed the PowerShell executable and encoded-command argument.

3. Identified the account responsible for execution.

4. Reviewed the available detection engineering documentation describing authorized laboratory testing.

5. Confirmed that the available evidence did not independently establish the encoded payload contents.

6. Examined the automated detection output and risk classification.

7. Determined the final analyst disposition.



## 4. Findings



The observed PowerShell execution was consistent with a documented, authorized laboratory test.



The encoded-command argument triggered the detection logic as designed.



The reviewed event did not establish unauthorized execution, malicious payload activity, or account compromise.



## 5. Severity Assessment



**Initial risk score:** 30

**Automated severity:** Low



The scoring model assigns points to potentially suspicious PowerShell execution indicators.



These values are illustrative and do not represent validated production severity assignments.



The final incident disposition was determined through analyst review rather than risk scoring alone.



## 6. Analyst Disposition



**Authorized lab activity — Closed**



The activity was generated intentionally to validate Sysmon monitoring and PowerShell detection functionality.



No containment action or escalation was necessary for this documented test.



## 7. Recommendations



- Continue monitoring encoded PowerShell execution.

- Review account context and parent processes when new matches occur.

- Correlate Sysmon and PowerShell logs when sufficient evidence is available.

- Distinguish authorized administrative tests from unexpected behavior.

- Retain original investigation evidence within the private laboratory.



## 8. Evidence Handling



The public GitHub case report documents the investigation methodology and conclusions.



Raw Windows event logs, original security evidence, and unreviewed telemetry remain outside the public repository.



The recorded event timestamp, indicator, and analyst conclusion are retained for reproducibility and educational reference.



## 9. Closure Summary



SOC-017A was closed as authorized laboratory activity.



The investigation demonstrates alert validation, execution-context review, risk assessment, evidence documentation, and reasoned incident disposition.



The case illustrates how a SOC analyst can avoid treating a suspicious command-line indicator as proof of malicious activity.

