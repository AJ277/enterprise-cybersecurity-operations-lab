# Enterprise Cybersecurity Operations & Detection Engineering Lab

## Project Overview

This project demonstrates hands-on cybersecurity operations, Windows security monitoring, Active Directory auditing, endpoint threat detection, PowerShell automation, and security-event correlation in an isolated enterprise laboratory.

The environment uses Windows Server 2025, Active Directory Domain Services, Microsoft Defender Antivirus, Microsoft Sysmon, and PowerShell Script Block Logging.

The project includes reusable detection scripts, risk-based scoring, automated test scenarios, and documented security investigations.

## Lab Environment

| Component | Technology |
|---|---|
| Virtualization | VMware Workstation |
| Operating System | Windows Server 2025 |
| Identity Management | Active Directory Domain Services |
| DNS | Windows Server DNS |
| Endpoint Protection | Microsoft Defender Antivirus |
| Endpoint Telemetry | Microsoft Sysmon |
| Script Monitoring | PowerShell Script Block Logging |
| Security Analysis | Windows Event Viewer and PowerShell |
| Automation | PowerShell |
| Network | Isolated VMware host-only environment |

## SOC Security Monitoring Dashboard — Investigation 016

Developed an offline HTML dashboard using PowerShell to summarize synthetic security findings.

**Dashboard capabilities:**
- Displays total findings and severity distribution.
- Identifies findings requiring analyst review.
- Summarizes candidate MITRE ATT&CK technique identifiers.
- Displays individual security findings in an HTML table.
- Generates reports without external scripts or dependencies.

**Validated synthetic dataset:**
- 8 total findings
- 2 High-severity findings
- 3 Medium-severity findings
- 3 Low-severity findings
- 3 findings requiring analyst review

**Automated testing:** All six dashboard validation checks passed.

### Generate the Dashboard

From the repository root, run:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File ".\dashboard\New-SOCDashboard.ps1"
```

The HTML report is saved to the Windows temporary directory.

### Run Dashboard Tests

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File ".\tests\Test-SOCDashboard.ps1"
```

**Note:** The dataset is entirely synthetic. Risk scores and ATT&CK mappings are illustrative and do not represent confirmed security incidents.

## SOC Alert Triage and Incident Response — Investigation 017

Developed SOC alert-triage and incident-response playbooks for investigating suspicious security activity within an isolated enterprise cybersecurity laboratory.

**Playbook scenarios:**
- Suspicious PowerShell execution using Sysmon Event ID 1 and PowerShell Event ID 4104.
- Privileged Active Directory group membership changes using Windows Security Events 4728 and 4732.
- Microsoft Defender threat detection and remediation using Events 1116 and 1117.

**SOC investigation capabilities:**
- Alert validation and initial triage.
- Security event correlation and context enrichment.
- Risk assessment and severity prioritization.
- Evidence collection and integrity documentation.
- Analyst disposition and escalation decisions.
- Case documentation and incident closure.

### Case Study — SOC-017A: Encoded PowerShell Execution

Documented an authorized encoded PowerShell execution previously detected during the lab exercises.

The case demonstrates how an analyst reviews command-line indicators, verifies activity against authorized testing, and distinguishes suspicious behavior from a confirmed security incident.

**Case outcome:** Authorized laboratory activity; no escalation required.

### Documentation

- [SOC Alert Triage and Incident Response Playbooks](documentation/Investigation017-SOC-Alert-Triage-Playbook.md)
- [SOC-017A Encoded PowerShell Case Report](documentation/Investigation017A-EncodedPowerShell-CaseReport.md)

All case studies are educational. No unauthorized security compromise is claimed.

## Automated SOC Alert Triage and Case Management — Investigation 018

Developed a PowerShell-based SOC case-management automation tool that converts synthetic security findings into structured investigation records.

### Key Capabilities

- Imports synthetic security findings from CSV.
- Generates deterministic SOC case identifiers.
- Assigns investigation priorities based on severity.
- Preserves analyst-review requirements from the source data.
- Generates individual Markdown investigation records.
- Exports a consolidated SOC case queue.
- Supports repeatable execution and automated validation.

### Validated Results

| Metric | Result |
|---|---|
| Synthetic findings processed | 8 |
| High-severity findings | 2 |
| Medium-severity findings | 3 |
| Low-severity findings | 3 |
| Cases requiring analyst review | 3 |
| Automated validation checks | 9 |

### Generate SOC Cases

From the repository root:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File ".\triage\New-SOCCases.ps1"
```

### Run Automated Tests

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File ".\tests\Test-SOCCases.ps1"
```

### Project Files

- [SOC Case Generator](triage/New-SOCCases.ps1)
- [Automated SOC Case Tests](tests/Test-SOCCases.ps1)
- [Investigation 018 Documentation](documentation/Investigation018-Automated-SOC-Case-Management.md)

**Security note:** All findings are synthetic. Generated records are training artifacts and do not represent confirmed incidents. No raw domain-controller evidence or private forensic records are published.

## SOC Incident Response Metrics and Reporting — Investigation 019

Developed a PowerShell-based SOC reporting tool that calculates operational metrics from synthetic incident case records and lifecycle timestamps.

### Reporting Capabilities

- Calculates total, open, and closed case counts.
- Summarizes severity and priority distributions.
- Measures analyst-review workload.
- Calculates Mean Time to Acknowledge (MTTA).
- Calculates Mean Time to Resolve (MTTR).
- Excludes unresolved cases from MTTR calculations.
- Validates timestamps and rejects inconsistent lifecycle data.
- Generates Markdown management reports and CSV summaries.

### Validated Results

| Metric | Result |
|---|---|
| Synthetic cases analyzed | 8 |
| Open cases | 5 |
| Closed cases | 3 |
| Cases requiring analyst review | 3 |
| Mean Time to Acknowledge (MTTA) | 10 minutes (6 cases) |
| Mean Time to Resolve (MTTR) | 40 minutes (3 cases) |
| Automated validation checks | 10 passed |

### Generate the SOC Metrics Report

First, generate the SOC case queue:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File ".\triage\New-SOCCases.ps1"
```

Then generate the metrics report:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File ".\reporting\New-SOCMetricsReport.ps1"
```

### Run Automated Tests

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File ".\tests\Test-SOCMetrics.ps1"
```

### Project Files

- [SOC Metrics Reporting Script](reporting/New-SOCMetricsReport.ps1)
- [SOC Metrics Automated Tests](tests/Test-SOCMetrics.ps1)
- [Synthetic Case Lifecycle Dataset](sample-results/Synthetic-SOC-Case-Lifecycle.csv)
- [Investigation 019 Documentation](documentation/Investigation019-SOC-Metrics-and-Reporting.md)

**Security note:** All lifecycle records and performance metrics are synthetic training data. Reported MTTA and MTTR values do not represent actual production SOC response performance.

## Integrated SOC Operations Dashboard — Investigation 020

Developed an integrated, offline SOC operations dashboard combining security monitoring, automated case management, and incident-response performance reporting.

### Dashboard Capabilities

- Displays consolidated SOC case-management and operational metrics.
- Provides interactive case search and local filtering controls.
- Displays case severity, priority, status, and analyst-review requirements.
- Provides expandable investigation records with supporting synthetic metadata.
- Integrates MTTA and MTTR with their sample sizes.
- Validates data consistency across case-management and reporting outputs.
- Operates entirely offline without external scripts or network dependencies.
- HTML-encodes untrusted source data to reduce injection risks.

### Validated Results

| Metric | Result |
|---|---|
| Synthetic cases | 8 |
| Open / closed cases | 5 / 3 |
| High-severity findings | 2 |
| Analyst-review cases | 3 |
| MTTA | 10 minutes (6 cases) |
| MTTR | 40 minutes (3 cases) |
| Automated integration checks | 15 passed |

### Generate the Integrated Dashboard

From the repository root, run these commands in order:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File ".\triage\New-SOCCases.ps1"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File ".\reporting\New-SOCMetricsReport.ps1"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File ".\dashboard\New-IntegratedSOCDashboard.ps1"
```

Open the generated HTML dashboard:

```powershell
Start-Process (Join-Path $env:TEMP 'Investigation020-Integrated-SOC-Dashboard.html')
```

### Run Automated Tests

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File ".\tests\Test-IntegratedSOCDashboard.ps1"
```

### Project Files

- [Integrated SOC Dashboard Generator](dashboard/New-IntegratedSOCDashboard.ps1)
- [Integration Tests](tests/Test-IntegratedSOCDashboard.ps1)
- [Investigation 020 Documentation](documentation/Investigation020-Integrated-SOC-Operations-Dashboard.md)

**Security note:** This project uses synthetic training data. The dashboard is not connected to a live SOC, and the lifecycle metrics do not represent actual incident-response performance.

## Security Monitoring Capabilities

### Active Directory Security Monitoring

Configured advanced Windows audit policies to monitor account creation, account changes, security group membership modifications, and privileged group activity.

Key Windows Security events include:

- 4720 — User account created
- 4728 — Member added to a security-enabled global group
- 4738 — User account changed

### Microsoft Defender Threat Detection

Validated endpoint protection using the harmless EICAR antivirus test file.

Confirmed Defender malware detection and quarantine through Events 1116 and 1117.

Investigated security intelligence update failures and performed an offline update using a Microsoft-signed package.

### Sysmon Process Monitoring

Deployed Sysmon and verified Event ID 1 process-creation telemetry.

Investigated executable paths, command-line arguments, parent-child process relationships, process identifiers, and execution accounts.

### PowerShell Script Block Logging

Configured PowerShell Script Block Logging and verified Event ID 4104.

Combined script-block evidence with Sysmon process-creation telemetry during controlled security investigations.

## Detection Engineering

The `detections` folder contains the following PowerShell scripts:

**Detect-SuspiciousPowerShell.ps1**

Analyzes Sysmon process events for PowerShell execution indicators, including encoded commands, execution-policy bypasses, hidden windows, and dynamic command execution.

**Correlate-SecurityEvents.ps1**

Correlates Sysmon Event ID 1 and PowerShell Event ID 4104 using process identifiers, host identity, and event timing. The initial version focuses on a controlled Defender service-check scenario.

**Score-PowerShellRisk.ps1**

Assigns illustrative risk scores to detected PowerShell indicators and categorizes events by severity.

The scoring model is designed for laboratory demonstration and has not been validated against production threat datasets.

## MITRE ATT&CK Candidate Mappings

The PowerShell detection and scoring CSV reports include candidate ATT&CK technique IDs and an analyst-validation status. PowerShell activity is mapped to **T1059.001**; encoded-command behavior additionally suggests **T1027.010**, subject to examination of decoded content and context. These are investigation leads, not confirmed adversary techniques.

See [ATT&CK mapping rationale and limitations](documentation/MITRE-ATTACK-Mappings.md). Automated tests also validate the candidate IDs without changing the original risk scores.

## Automated Testing

The `tests` folder contains `Test-PowerShellRisk.ps1`, which generates synthetic security findings and validates the risk-scoring logic.

**Verified results:**

- Five automated test scenarios passed
- Zero failed tests
- Multiple-indicator synthetic test scored 80 — High
- No malicious commands required for scoring validation

## Security Investigations

The lab includes 14 numbered investigations and exercises covering:

- Active Directory account auditing
- Security group and privileged-access monitoring
- Defender update failure investigation
- Antivirus detection and remediation validation
- Sysmon process creation monitoring
- PowerShell command-line detection
- Script Block Logging
- Security-event correlation
- Automated PowerShell detection and reporting
- Risk-based detection scoring
- Synthetic test validation

Detailed findings are documented in `documentation/SOC-Detection-Engineering-Report.md`.

## Repository Structure

```text
enterprise-cybersecurity-operations-lab/
├── detections/
│   ├── Correlate-SecurityEvents.ps1
│   ├── Detect-SuspiciousPowerShell.ps1
│   └── Score-PowerShellRisk.ps1
├── tests/
│   └── Test-PowerShellRisk.ps1
├── documentation/
│   └── SOC-Detection-Engineering-Report.md
├── sample-results/
└── README.md
```

## Security and Privacy

This repository is intended for educational and defensive cybersecurity purposes.

Raw Windows event logs, credential material, real security evidence, and unreviewed system information are excluded from public distribution.

The published examples use synthetic or sanitized data.

## SOC Incident Triage and Response Playbook

[Investigation 015 — SOC PowerShell Triage and Response Playbook](documentation/Investigation015-SOC-Triage-Playbook.md) documents an analyst workflow from an initial Sysmon alert through evidence analysis, candidate ATT&CK mapping, escalation, evidence preservation, and case closure. Its worked example is an **authorized lab test, not a confirmed attack**.

## Investigation 016 — Offline SOC Dashboard

The repository includes a PowerShell-generated HTML dashboard built from **eight synthetic training records**. It displays alert counts, severity distribution, candidate MITRE ATT&CK mappings, and a recent-findings table without exposing real domain-controller logs.

- [Dashboard generator](dashboard/New-SOCDashboard.ps1)
- [Synthetic sample dataset](sample-results/Synthetic-SOC-Findings.csv)
- [Dashboard walkthrough](documentation/Investigation016-SOC-Dashboard.md)
- [Automated dashboard regression test](tests/Test-SOCDashboard.ps1)

Generate locally from the repository root:

~~~powershell
powershell.exe -NoProfile -File ".\dashboard\New-SOCDashboard.ps1"
Start-Process (Join-Path $env:TEMP 'Investigation016-SOC-Dashboard.html')
~~~

## Project Limitations

This is an isolated lab environment rather than a production security operations center.

The detection rules demonstrate observable technical indicators but do not independently establish malicious intent.

Risk scoring is illustrative, and broader test coverage would be needed before production deployment.

Several scripts contain lab-specific Windows paths and are intended to be adapted before use in another environment.

## Future Development

Potential enhancements include centralized SIEM ingestion, detection tuning, expanded automated testing, MITRE ATT&CK mappings, and structured incident response playbooks.

## Skills Demonstrated

Active Directory Security · Windows Server Hardening · Sysmon · Microsoft Defender · PowerShell · Windows Event Logs · Threat Detection · Security Event Correlation · Incident Investigation · Detection Engineering · Security Automation · Evidence Integrity