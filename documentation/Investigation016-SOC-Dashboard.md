# Investigation 016 — Offline SOC Monitoring Dashboard

This lab exercise generates a **static, standalone HTML dashboard** from a local CSV using Windows PowerShell 5.1. No SIEM service, external network calls, JavaScript libraries, or browser extensions are required.

**Safety:** The included sample-results/Synthetic-SOC-Findings.csv contains eight fully fictional records. **No exported DC01 event logs, real usernames, credentials, or private detection results are published.**

## Dashboard features

- Total synthetic findings, High-severity count, cases requiring analyst review, and number of distinct candidate ATT&CK technique IDs
- Severity distribution and ATT&CK occurrence bars (a finding may contain multiple ATT&CK IDs)
- Recent finding table with case ID, timestamp, simulated hostname, indicators, score, severity, candidate ATT&CK IDs, and analyst disposition
- Prominent synthetic-data disclaimer and HTML-escaped CSV values

Risk levels are instructional and ATT&CK tags are **candidate mappings, not proof of an adversary technique**. "Requires analyst review" is a simulated case status.

## Generate the dashboard

From the **repository root on Windows 11**, open PowerShell and run:

~~~powershell
powershell.exe -NoProfile -File ".\dashboard\New-SOCDashboard.ps1"
~~~

The script prints the generated .html path, which defaults to a file under your Windows temporary folder. Open that file in a browser:

~~~powershell
Start-Process (Join-Path $env:TEMP 'Investigation016-SOC-Dashboard.html')
~~~

To specify input and output paths:

~~~powershell
.\dashboard\New-SOCDashboard.ps1 -InputFile ".\sample-results\Synthetic-SOC-Findings.csv" -OutputFile "$env:TEMP\Investigation016-SOC-Dashboard.html"
~~~

## Automated testing

~~~powershell
powershell.exe -NoProfile -File ".\tests\Test-SOCDashboard.ps1"
~~~

The regression test verifies the input row count, generated HTML, synthetic banner, severity summary, ATT&CK labels, and inclusion of sample case IDs. GitHub Actions runs this test after the five existing risk-scoring tests.

## Input columns

CaseId, TimeCreated, Computer, User, Indicators, RiskScore, Severity, ATTACKTechniqueIDs, AnalystDisposition.

Severity must be one of High, Medium, Low, or Informational. Separate multiple ATT&CK IDs with semicolons. Source records are imported as text; numeric risk-score syntax is validated. The generator does **not** connect to Sysmon, Defender, or Active Directory.

## Limitations and safe handling

- Standalone, **offline** snapshot, not continuous monitoring or a production SIEM
- Synthetic records and scores do not establish real detections or response accuracy
- The newest findings are determined from ISO-formatted timestamp strings
- Real event data may contain sensitive accounts, command lines, or personal information; do not publish them to a public repository or a hosted dashboard
- Output HTML escapes data-derived text to avoid rendering input as active HTML
