# Investigation 019 - SOC Incident Response Metrics and Reporting

**Classification:** Synthetic cybersecurity training only. No production SOC performance data.

## Objective
Produce reproducible metrics from the CSV case queue generated in Investigation 018, joined to a **separate synthetic lifecycle file** with acknowledgement and closure timestamps.

## Inputs
- Default case queue: `%TEMP%\Investigation018-SOC-Cases\SOC-Case-Queue.csv`
- Default lifecycle: `sample-results/Synthetic-SOC-Case-Lifecycle.csv`
- Case IDs must match uniquely between the two inputs. Missing or additional IDs cause an error.

## Key definitions
- **Case count**: rows in the case queue.
- **Severity/priority**: preserve values from the queue; no inference of compromise.
- **Review workload**: count queue rows with `RequiresReview=True`.
- **Open/closed**: `Status` in the synthetic lifecycle CSV.
- **MTTA**: arithmetic mean of `AcknowledgedAt - CreatedAt` in minutes for cases with timestamps; missing acknowledgements excluded, including from denominator.
- **MTTR**: arithmetic mean of `ResolvedAt - CreatedAt` for closed cases; open cases excluded.
- **Disposition distribution**: counts of lifecycle CSV `Disposition`, not the placeholder disposition in the Investigation 018 queue.

Explicit ISO 8601 timezone offsets (including `Z`) are required to avoid local timezone ambiguity. Negative durations and invalid status/timestamp combinations are rejected. If no eligible cases exist, output `N/A` in Markdown and blank CSV metric.

## Run (from repository root)

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File ".\triage\New-SOCCases.ps1"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File ".\tests\Test-SOCMetrics.ps1"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File ".\reporting\New-SOCMetricsReport.ps1"
```

Reports are generated outside the repository in `%TEMP%\Investigation019-SOC-Metrics`:
- `SOC-Metrics-Report.md` — human-readable Markdown summary
- `SOC-Metrics-Summary.csv` — aggregate metrics
- `SOC-Metrics-Cases.csv` — per-case derived metrics

## Security and integrity
All lifecycle timestamps are **fabricated examples**, even if some resemble older lab event dates. They are not measured SOC response or remediation times. Generated reports should not be represented as live incident response performance. Do not upload real event logs, account identifiers or production alert data.
