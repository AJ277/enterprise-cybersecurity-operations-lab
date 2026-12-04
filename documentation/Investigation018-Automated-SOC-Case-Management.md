# Investigation 018 - Automated SOC Alert Triage and Case Management

## Objective

Generate a deterministic, reviewable SOC case queue and individual analyst case records from the **synthetic** findings used by Investigation 016. This project does not ingest live incident evidence or claim to identify confirmed compromises.

## Components

- `triage/New-SOCCases.ps1` - Converts CSV findings to a case queue and one Markdown report per finding.
- `tests/Test-SOCCases.ps1` - Exercises eight checks using temporary synthetic input.
- `sample-results/Synthetic-SOC-Findings.csv` - Existing dataset; not replaced by this package.

## Run from the repository root

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File ".\triage\New-SOCCases.ps1"
```

Cases are written to `%TEMP%\Investigation018-SOC-Cases` by default. Each run writes the same case identifiers for the same ordered input and overwrites generated records in that destination. **Do not edit generated case files in place;** copy them to a separate protected location before adding analyst conclusions.

## Validate

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File ".\tests\Test-SOCCases.ps1"
```

Expected test result: `SOC case-generation checks passed: 8`.

## Input compatibility

The generator checks for a severity column named `Severity`, `RiskLevel`, `Risk_Level`, `RiskSeverity`, `Risk_Severity`, `Priority`, or `AlertSeverity`. It recognizes common aliases for case title, host, username, event, ATT&CK technique, and review indicator. Unavailable optional fields appear as `Not supplied`.

Case identifiers are stable **only while CSV row ordering remains unchanged**. This is a laboratory prototype, not a production incident-ticketing system. Severity-to-priority mapping (Critical/P1 through Informational/P5) is illustrative. Analyst dispositions remain `Not determined` until verified independently.

## Security and privacy

- Only synthetic sample inputs are intended for public GitHub use.
- Generated cases are stored outside the Git repository by default.
- No containment actions or changes to Active Directory or endpoint security configuration are performed.
- Never publish raw `.evtx` logs, credentials, sensitive account identifiers, or unreviewed telemetry.
