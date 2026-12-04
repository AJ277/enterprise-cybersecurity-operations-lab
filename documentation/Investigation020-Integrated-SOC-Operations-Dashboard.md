# Investigation 020 — Integrated SOC Operations Dashboard

**Project:** Enterprise Cybersecurity Operations Lab  
**Environment:** Offline Windows 11, PowerShell 5.1 / PowerShell 7, locally generated HTML  
**Classification:** Synthetic training data only

## Executive summary

Investigation 020 creates one consolidated, offline SOC operations interface by joining outputs from Investigations 018 and 019 with the synthetic findings used by Investigation 016. It presents incident workload and simulated lifecycle performance without a web server, network dependency, or live event-log collection.

## Source data and join design

| Input | Default path | Key |
|---|---|---|
| Case queue (018) | `%TEMP%\Investigation018-SOC-Cases\SOC-Case-Queue.csv` | `CaseID`, `FindingID` |
| Metrics summary (019) | `%TEMP%\Investigation019-SOC-Metrics\SOC-Metrics-Summary.csv` | One overall metrics row |
| Case metrics (019) | `%TEMP%\Investigation019-SOC-Metrics\SOC-Metrics-Cases.csv` | `CaseID` |
| Synthetic source findings (016) | `sample-results\Synthetic-SOC-Findings.csv` | `CaseId`, mapped to queue `FindingID` |

`CaseID` links the case queue to lifecycle metrics. `FindingID` links to the original synthetic finding. The generator rejects missing or duplicate identifiers and summary/detail count mismatches. It does not silently invent timestamps or metric values.

## Displayed capabilities

- Overview cards: total cases, open/closed, High severity, and analyst-review workload.
- Lifecycle metrics: mean time to acknowledge (MTTA), mean time to resolve (MTTR), and sample sizes.
- Severity distribution by case.
- Searchable and filterable case queue (status, severity, review flag, and case/host/indicator text).
- Expandable per-case investigation context, candidate ATT&CK techniques, synthetic risk score, timestamps, and disposition.
- Entirely local HTML, CSS, and JavaScript with no external scripts or network requests.

## Validated example results

With the project’s provided synthetic datasets:

| Measure | Synthetic result |
|---|---:|
| Cases | 8 |
| Open / closed | 5 / 3 |
| High severity | 2 |
| Analyst review required | 3 |
| MTTA | 10 minutes (6 acknowledged records) |
| MTTR | 40 minutes (3 resolved records) |

MTTA averages `(AcknowledgedAt - CreatedAt)` for records with acknowledgement timestamps. MTTR averages `(ResolvedAt - CreatedAt)` for resolved records. These are illustrative and must not be described as real SOC SLA performance.

## Run procedure

From the repository root:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File ".\triage\New-SOCCases.ps1"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File ".\reporting\New-SOCMetricsReport.ps1"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File ".\dashboard\New-IntegratedSOCDashboard.ps1"
Start-Process (Join-Path $env:TEMP 'Investigation020-Integrated-SOC-Dashboard.html')
```

Run tests:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File ".\tests\Test-IntegratedSOCDashboard.ps1"
```

Optional script parameters: `-CaseQueue`, `-MetricsSummary`, `-MetricsCases`, `-FindingsFile`, `-OutputFile`. The script fails rather than continuing when an expected input is missing or inconsistent.

## Verification and safety

The test suite uses the existing synthetic inputs and invokes Investigation 018 and 019 scripts in an isolated temporary directory. It validates output generation, record joins, metrics display and denominators, analyst-review counts, filters, deterministic output, rejection of inconsistent summaries, and escaping of untrusted HTML characters.

All displayed activity is synthetic. Cases and MITRE ATT&CK references are educational examples, not evidence of attacker compromise. No raw events, private account data, or live SOC feeds are imported. Generated reports are saved under `%TEMP%`, not staged in Git.
