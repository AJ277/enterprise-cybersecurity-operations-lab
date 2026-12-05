# Enterprise Cybersecurity Operations & Detection Engineering Lab

**Windows security monitoring · Detection engineering · SOC triage · PowerShell automation · Offline SOC dashboards**

[![PowerShell](https://img.shields.io/badge/PowerShell-5.1%20%2F%207-276DC3?logo=powershell&logoColor=white)](https://learn.microsoft.com/powershell/) ![Training environment](https://img.shields.io/badge/Environment-Isolated%20lab-32445c) ![Data classification](https://img.shields.io/badge/Data-Synthetic%20%2F%20sanitized-8b5c37)

> **Portfolio project—not a live SOC.** The published findings, case statuses, and lifecycle performance metrics are **synthetic training data**. Controlled Windows lab exercises are labeled as authorized activity. Detection scores and ATT&CK mappings are illustrative and **do not establish a confirmed attack**.

## At a glance

This hands-on cybersecurity portfolio demonstrates practical experience in Windows security administration, Active Directory hardening, security event monitoring, threat detection, incident investigation, and PowerShell automation. Using an isolated Windows Server 2025 lab environment, I configured security controls, investigated Windows Security and Sysmon events, developed PowerShell detection scripts, and validated security monitoring through controlled testing.

The project also demonstrates SOC operations through automated risk scoring, alert triage, case management, and an integrated offline dashboard. Actual lab observations are documented separately from synthetic SOC datasets, ensuring that detection findings, test results, and simulated performance metrics are accurately represented.

| Demonstrated result | Validated example |
|---|---:|
| Synthetic SOC cases | **8** |
| Open / closed | **5 / 3** |
| High severity / requires review | **2 / 3** |
| Simulated mean time to acknowledge (MTTA) | **10 min** (6 acknowledged cases) |
| Simulated mean time to resolve (MTTR) | **40 min** (3 resolved cases) |
| Investigation 020 integration checks | **15 passed** |

[**View dashboard source**](dashboard/New-IntegratedSOCDashboard.ps1) · [**Review SOC case playbooks**](documentation/Investigation017-SOC-Alert-Triage-Playbook.md) · [**Review tests**](tests/Test-IntegratedSOCDashboard.ps1) · [**Download the project presentation**](portfolio/Enterprise_Cybersecurity_Operations_Lab_Portfolio.pptx)

## Hands-On Security Investigations

The following investigations highlight practical security administration, threat detection, and incident analysis performed in an isolated Windows Server 2025 lab environment.

| Investigation | Technical skills demonstrated | Documentation |
|---|---|---|
| **001 - Active Directory Security Baseline and Hardening** | Active Directory security configuration, password policies, account lockout controls, and baseline validation. | [View Investigation 001](documentation/Investigation001-AD-Security-Baseline-and-Hardening.md) |
| **008 - Encoded PowerShell Detection** | Analysis of suspicious PowerShell execution, endpoint telemetry, and security event correlation during authorized testing. | [View Investigation 008](documentation/Investigation008-Encoded-PowerShell-Detection.md) |
| **017A - Encoded PowerShell Case Report** | SOC investigation documentation, evidence interpretation, and assessment of suspicious PowerShell activity. | [View Investigation 017A](documentation/Investigation017A-EncodedPowerShell-CaseReport.md) |

These investigations provide examples of hands-on technical work relevant to SOC Analyst, Cybersecurity Analyst, and Information System Security Officer (ISSO) responsibilities.

## Integrated SOC dashboard — Investigation 020

The integrated dashboard is generated locally as a standalone HTML file. It consolidates the **case queue from Investigation 018**, **simulated lifecycle metrics from Investigation 019**, and the **synthetic findings originally used for Investigation 016**.

![Integrated offline SOC dashboard showing case summary and simulated lifecycle metrics](portfolio/screenshots/integrated-soc-overview.png)

<details>
<summary><strong>View the case queue, investigation details, and search examples</strong></summary>

### Case queue
![Eight synthetic SOC cases with severity, priority, status and review indicators](portfolio/screenshots/soc-case-queue.png)

### Expandable case details
![Expandable synthetic case investigation records](portfolio/screenshots/soc-case-details.png)

### Case search
![Search for SOC-018-005 returns one synthetic record](portfolio/screenshots/soc-case-search.png)

</details>

**Capabilities:** local search, status/severity/review filters, expandable case context, ATT&CK candidate references, summary cards, severity distribution, and MTTA/MTTR with sample sizes. The HTML generator encodes imported text and needs no external scripts or web server.

## Architecture and data flow

```mermaid
flowchart TD
  A[Isolated Windows lab] --> B[Security telemetry]
  B --> C[Detection and correlation scripts]
  C --> D[Illustrative risk scoring and analyst review]
  E[Synthetic findings CSV] --> F[018: Case generator]
  F --> G[Case queue CSV and case reports]
  H[Synthetic lifecycle CSV] --> I[019: Metrics reporter]
  G --> I
  E --> J[020: Integrated HTML dashboard]
  G --> J
  I --> J
  J --> K[Offline browser review]
```

**Important distinction:** The published eight-case dashboard uses synthetic CSV data; it is **not** a live pipeline consuming the Windows lab's event logs. The detection investigations are separate controlled exercises.

### Lab environment

| Layer | Tools / technologies |
|---|---|
| Virtualization | VMware Workstation, isolated host-only network |
| Identity and OS | Windows Server 2025, Active Directory Domain Services, Windows DNS |
| Windows audit telemetry | Security Event Logs: e.g., 4720, 4728, 4738 |
| Endpoint security | Microsoft Defender Antivirus; harmless EICAR validation |
| Process and script telemetry | Sysmon Event ID 1; PowerShell Script Block Logging Event ID 4104 |
| Investigation and automation | PowerShell, Event Viewer, CSV-based reporting, SHA-256 integrity references |
| Presentation | Offline HTML, CSS, JavaScript; editable PowerPoint |

## Featured investigations

| Investigation | What it demonstrates | Evidence / source |
|---|---|---|
| 008–014 | Encoded PowerShell detection, script logging, event correlation, risk scoring and test harness | [Detection engineering report](documentation/SOC-Detection-Engineering-Report.md) |
| 015 | SOC PowerShell triage and response procedure | [Triage playbook](documentation/Investigation015-SOC-Triage-Playbook.md) |
| 016 | Offline monitoring dashboard using synthetic findings | [Dashboard generator](dashboard/New-SOCDashboard.ps1) · [Tests](tests/Test-SOCDashboard.ps1) |
| 017 / 017A | Alert triage playbooks and authorized PowerShell case analysis | [Playbooks](documentation/Investigation017-SOC-Alert-Triage-Playbook.md) · [Case report](documentation/Investigation017A-EncodedPowerShell-CaseReport.md) |
| 018 | Deterministic case IDs, severity priorities, review flags, case queue and Markdown reports | [Generator](triage/New-SOCCases.ps1) · [Tests](tests/Test-SOCCases.ps1) |
| 019 | Open/closed counts, workload, synthetic MTTA and MTTR, timestamp validation | [Metrics generator](reporting/New-SOCMetricsReport.ps1) · [Tests](tests/Test-SOCMetrics.ps1) |
| 020 | Unified offline SOC interface with case search, filters and input validation | [Dashboard generator](dashboard/New-IntegratedSOCDashboard.ps1) · [15 integration checks](tests/Test-IntegratedSOCDashboard.ps1) |

Earlier exercises also cover Active Directory account changes, privileged-group monitoring, Defender detections, and endpoint investigation. For the complete early-phase writeup, see the [SOC Detection Engineering Report](documentation/SOC-Detection-Engineering-Report.md).

## Complete Investigation Index

The following 21 reports document hands-on Windows security monitoring, defensive detection engineering, authorized lab validation, and synthetic SOC operations.
### Active Directory and Windows Security

- [001 — AD Security Baseline and Hardening](documentation/Investigation001-AD-Security-Baseline-and-Hardening.md)
- [002 — AD Account Lifecycle Monitoring](documentation/Investigation002-AD-Account-Lifecycle-Monitoring.md)
- [003 — Privileged Group Membership Monitoring](documentation/Investigation003-AD-Privileged-Group-Membership-Monitoring.md)
- [004 — Microsoft Defender Detection and Remediation](documentation/Investigation004-Microsoft-Defender-Detection-and-Remediation.md)
- [005 — Windows Security Monitoring and Event Correlation](documentation/Investigation005-Windows-Security-Monitoring-and-Event-Correlation.md)
### Endpoint Monitoring and Authentication

- [006 — Sysmon Process Creation Monitoring](documentation/Investigation006-Sysmon-Process-Creation-Monitoring.md)
- [007 — PowerShell Execution Monitoring and Process Correlation](documentation/Investigation007-PowerShell-Execution-Monitoring-and-Process-Correlation.md)
- [008 — Encoded PowerShell Detection](documentation/Investigation008-Encoded-PowerShell-Detection.md)
- [009 — PowerShell Script Block Logging](documentation/Investigation009-PowerShell-Script-Block-Logging.md)
- [010 — Windows Failed Logon Monitoring](documentation/Investigation010-Windows-Failed-Logon-Monitoring.md)
- [011 — Windows Account Lockout Monitoring](documentation/Investigation011-Windows-Account-Lockout-Monitoring.md)

### Detection Engineering and Automated Testing

- [012 — Suspicious PowerShell Detection](documentation/Investigation012-Suspicious-PowerShell-Detection.md)
- [013 — Risk-Based PowerShell Detection](documentation/Investigation013-Risk-Based-PowerShell-Detection.md)
- [014 — Automated Risk Scoring Tests](documentation/Investigation014-Automated-Risk-Scoring-Tests.md)

### SOC Operations and Case Management

- [015 — SOC Triage Playbook](documentation/Investigation015-SOC-Triage-Playbook.md)
- [016 — SOC Dashboard](documentation/Investigation016-SOC-Dashboard.md)
- [017 — SOC Alert Triage Playbook](documentation/Investigation017-SOC-Alert-Triage-Playbook.md)
- [017A — Encoded PowerShell Case Report](documentation/Investigation017A-EncodedPowerShell-CaseReport.md)
- [018 — Automated SOC Case Management](documentation/Investigation018-Automated-SOC-Case-Management.md)
- [019 — SOC Metrics and Reporting](documentation/Investigation019-SOC-Metrics-and-Reporting.md)
- [020 — Integrated SOC Operations Dashboard](documentation/Investigation020-Integrated-SOC-Operations-Dashboard.md)

## Lab Architecture

The diagram below illustrates the isolated Windows Server 2025 environment, security telemetry sources, PowerShell detection pipeline, automated case management, and offline SOC reporting workflow.

![Enterprise SOC Lab Architecture](portfolio/diagrams/enterprise-soc-architecture.png)

## Quick start — reproduce the synthetic SOC dashboard

**Prerequisites:** Windows with Windows PowerShell 5.1 or PowerShell 7; cloned repository; local browser. This workflow reads **synthetic local CSV files** and does not need access to the lab domain controller.

From the repository root:

```powershell
# 1. Generate the eight-case synthetic queue and case notes
powershell.exe -NoProfile -ExecutionPolicy Bypass -File ".\triage\New-SOCCases.ps1"

# 2. Join the case queue to the synthetic lifecycle data; produce MTTA/MTTR reports
powershell.exe -NoProfile -ExecutionPolicy Bypass -File ".\reporting\New-SOCMetricsReport.ps1"

# 3. Produce the integrated offline dashboard
powershell.exe -NoProfile -ExecutionPolicy Bypass -File ".\dashboard\New-IntegratedSOCDashboard.ps1"

# 4. Open the generated report
Start-Process (Join-Path $env:TEMP 'Investigation020-Integrated-SOC-Dashboard.html')
```

Generated output is written under the local Windows `%TEMP%` directory; the repository intentionally does not ship private event logs or environment-specific evidence.

### Run validation checks

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File ".\tests\Test-PowerShellRisk.ps1"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File ".\tests\Test-SOCDashboard.ps1"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File ".\tests\Test-SOCCases.ps1"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File ".\tests\Test-SOCMetrics.ps1"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File ".\tests\Test-IntegratedSOCDashboard.ps1"
```

The individual suites were previously validated with **5, 6, 9, 10, and 15 passing checks**, respectively. This does not establish real-world detection accuracy or production suitability. The test scripts should be re-run after modifications.

## Repository map

| Directory | Contents |
|---|---|
| [`detections/`](detections/) | Sysmon/PowerShell detection, event correlation, illustrative risk scoring |
| [`triage/`](triage/) | Case generation from synthetic findings |
| [`reporting/`](reporting/) | Lifecycle metrics and management reports |
| [`dashboard/`](dashboard/) | Offline monitoring and integrated SOC HTML generators |
| [`tests/`](tests/) | Script regression and integration validation |
| [`sample-results/`](sample-results/) | Explicitly synthetic finding and lifecycle CSV datasets |
| [`documentation/`](documentation/) | Investigation reports, playbooks, methodology, and limitations |
| [`portfolio/screenshots/`](portfolio/screenshots/) | Dashboard screenshots for this portfolio overview |
| [`portfolio/`](portfolio/) | Downloadable project presentation |

## Key technical decisions and lessons

- **Detection is not attribution.** Encoded PowerShell, policy bypass arguments, and privileged changes require authorization and context checks before case escalation.
- **Case data must join cleanly.** The dashboard maps case IDs to lifecycle records and finding IDs to synthetic source findings, rejecting inconsistent inputs rather than inventing values.
- **Performance metrics need denominators.** Missing acknowledgements are excluded from MTTA; unresolved cases are excluded from MTTR.
- **Validation belongs in the workflow.** Synthetic fixtures verify expected counts, reproducibility, HTML escaping, and malformed-data rejection.
- **Public evidence should be safe.** Real log exports, credentials, and host-specific evidence are not included. ATT&CK IDs are **candidate mappings**, not confirmed attacker behavior.

## Limitations and next improvements

This is a controlled learning environment, **not a deployed production SOC or SIEM**. The sample case lifecycle is synthetic; MTTA/MTTR are demonstrations, not SLA achievements. Scoring rules have not been benchmarked for false-positive rates, recall, or resilience against real attack data. Some early detection scripts remain scenario-specific. Planned improvements include clearer case-to-source traceability, stronger tests of filtering interactions, cross-version PowerShell CI, and labeled detection-quality evaluations.

## Contact and project links

- **GitHub project:** https://github.com/AJ277/enterprise-cybersecurity-operations-lab
- **Presentation:** [Enterprise Cybersecurity Operations Lab — Portfolio Slides](portfolio/Enterprise_Cybersecurity_Operations_Lab_Portfolio.pptx)

*Defensive cybersecurity education. No claims of real compromise, production monitoring, or independently verified adversary attribution.*
