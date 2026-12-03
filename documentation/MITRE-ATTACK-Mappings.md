# MITRE ATT&CK candidate mappings

This document describes **candidate technique mappings** for the PowerShell indicators used in this isolated educational lab. It does not attribute malicious intent or confirm adversary behavior.

| Detected indicator | Candidate MITRE ATT&CK technique | Analyst interpretation |
| --- | --- | --- |
| PowerShell execution with an execution-policy bypass argument | [T1059.001 — PowerShell](https://attack.mitre.org/techniques/T1059/001/) | PowerShell execution is observed. The bypass flag alone does **not** establish defense impairment or a malicious objective. |
| PowerShell execution with `-EncodedCommand` / `-enc` | [T1059.001 — PowerShell](https://attack.mitre.org/techniques/T1059/001/); possible [T1027.010 — Command Obfuscation](https://attack.mitre.org/techniques/T1027/010/) | Encoding is visible, but encoding is not inherently obfuscation or malicious. Examine decoded content and execution context before confirming T1027.010. |
| PowerShell execution with hidden-window argument | [T1059.001 — PowerShell](https://attack.mitre.org/techniques/T1059/001/) | A hidden window is a suspicious-context indicator, not proof of stealthy adversary activity. |
| PowerShell command line includes `IEX` / `Invoke-Expression` | [T1059.001 — PowerShell](https://attack.mitre.org/techniques/T1059/001/) | Dynamic execution may be administrative or malicious. Inspect code provenance and script block telemetry. |

## Evidence sources

- **Sysmon Event ID 1:** process image, command line, parent process, execution account, ProcessGuid
- **PowerShell Event ID 4104:** script block content for validation and context
- **Analyst disposition:** authorized lab test, requires review, or confirmed activity based on supporting evidence

## Implementation

- `detections/Detect-SuspiciousPowerShell.ps1` emits `ATTACKTechniqueIDs` and `ATTACKMappingStatus` in each CSV finding.
- `detections/Score-PowerShellRisk.ps1` emits the same fields for synthetic scoring test records and other findings.
- `tests/Test-PowerShellRisk.ps1` checks that the five synthetic scoring scenarios receive the expected candidate IDs **without changing their original risk scores**.

The technique IDs are **candidate mappings** and are not weighted risk scores. In particular, `T1027.010` must be validated against the decoded command and surrounding behavior before it is treated as confirmed command obfuscation.

MITRE references: [T1059.001](https://attack.mitre.org/techniques/T1059/001/), [T1027.010](https://attack.mitre.org/techniques/T1027/010/).
