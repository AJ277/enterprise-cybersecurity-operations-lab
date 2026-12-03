# Investigation 015 — SOC Incident Triage and Response Playbook

**Project:** Enterprise Cybersecurity Operations & Detection Engineering Lab  
**Use case:** Potentially suspicious Windows PowerShell execution  
**Environment:** Windows Server 2025 / DC01 / `corp.example.test` (isolated training lab)  
**Status:** Documented playbook, with a worked example using previously recorded authorized activity  
**Owner:** SOC analyst (training role)

> **Scope and safety:** This is a defensive, educational workflow. The worked example is **not a confirmed security incident**. No containment, account suspension, or host isolation was required or performed. Any production action must follow organizational authorization, incident response policy, and business continuity requirements, especially on domain controllers.

## 1. Alert trigger and initial record

The starting alert is a Sysmon **Event ID 1** process-creation record for `powershell.exe` containing `-EncodedCommand`, `-ExecutionPolicy Bypass`, `-WindowStyle Hidden`, or `Invoke-Expression` / `IEX`.

Create a case record with:
- Case ID; analyst; UTC/local event time and timezone; source log and Windows event Record ID
- Hostname, executing user, process image, command line, `ProcessId`, `ProcessGuid`, parent process and parent command line
- Detection rule version, indicators, and **illustrative** risk score
- Preliminary disposition: **Requires analyst review** (never automatically "malicious")

**Initial triage:** Confirm the alert was produced by expected logging sources; distinguish real telemetry from synthetic data and lab-generated tests. A risk score is a prioritization aid, not incident confirmation.

## 2. Validate process telemetry

1. Inspect **Microsoft-Windows-Sysmon/Operational**, Event ID **1**.
2. Verify the executable image, command-line arguments, parent image, execution account, integrity level, host, timestamp, and `ProcessGuid`.
3. Determine whether the process belongs to approved maintenance, a documented test, or unexpected activity.
4. Note anomalies such as unusual parent applications, accounts, execution locations, or timing. Escalate based on the **combination of evidence**, not a single flag.

**Optional read-only PowerShell query:**

```powershell
Get-WinEvent -FilterHashtable @{
    LogName = 'Microsoft-Windows-Sysmon/Operational'
    Id = 1
    StartTime = (Get-Date).AddDays(-7)
} | Where-Object { $_.Message -match '(?i)-(EncodedCommand|enc)\b' } |
    Select-Object TimeCreated, Id, RecordId, MachineName
```

This is a broad lead-generation query; it may match text outside the process command-line field. Use structured event fields for final validation.

## 3. Examine PowerShell script-block evidence

1. Review **Microsoft-Windows-PowerShell/Operational**, Event ID **4104**.
2. Identify script text, `ScriptBlockId`, record ID, user context, and timestamp.
3. Where available, compare the event's XML `System.Execution.ProcessID` with Sysmon Event ID 1 `ProcessId` on the same host, including creation time and `ProcessGuid` context to guard against PID reuse.
4. Record any gaps: **Event ID 4104 may be absent, split across multiple event messages, or not captured for a particular process**.
5. Treat script block text and command lines as sensitive evidence. Do not execute, paste into a shell, or upload unreviewed content.

**For encoded commands:** Safely review the Base64 argument as data, noting PowerShell typically uses UTF-16LE for `-EncodedCommand`. Decoding does **not** require executing decoded content. Do not automatically classify an encoded command as obfuscation or malware.

## 4. Candidate MITRE ATT&CK mapping

| Observed behavior | Candidate technique | Evidence required to support a stronger conclusion |
| --- | --- | --- |
| PowerShell execution | [T1059.001 — PowerShell](https://attack.mitre.org/techniques/T1059/001/) | Sysmon process creation and/or script block content |
| PowerShell `-EncodedCommand` | Possible [T1027.010 — Command Obfuscation](https://attack.mitre.org/techniques/T1027/010/) | Decode and assess intent/context; Base64 by itself is insufficient |
| Hidden window / bypass argument / `IEX` | T1059.001 plus contextual notes | Parent process, code provenance, behavior, and authorization |

Candidate IDs in detection CSV output **do not signify confirmed adversary techniques**. See [MITRE ATT&CK mapping notes](MITRE-ATTACK-Mappings.md).

## 5. Triage decision and escalation

**Close as authorized/benign** when the event matches approved activity, commands and parent process are consistent with the documented test, and no contradictory evidence is present. Preserve reasoning and reviewer's identity.

**Continue investigation** when authorizations are unclear, command content is unexpected, or source telemetry is incomplete. Seek logs from related hosts, identity systems, Defender, and approved change records.

**Escalate to incident response** when there is corroborating evidence of unauthorized execution, compromise, suspicious follow-on activity, persistence, credential access, or material business impact. Record case severity independently from the automated indicator score.

**Containment requires approval:** On a production domain controller, unplanned isolation or account disablement can disrupt authentication and critical services. Obtain the incident lead's authorization and evaluate continuity implications before acting. Preserve volatile evidence under approved procedures where feasible.

## 6. Evidence preservation and integrity

- Export **selected**, relevant event records when necessary; record who exported them, when, from which host, and what event-record range was included.
- Calculate a SHA-256 digest for each exported artifact. Retain original files unchanged and analyze a working copy.
- Store raw `.evtx` files, usernames, and command content in a controlled evidence location; **do not publish them to a public repository**.
- Record custody transfers, time synchronization concerns, source-log retention, and any gaps. A hash documents an integrity baseline; it does **not** independently establish authenticity or an unbroken chain of custody.
- Sanitized or fully synthetic examples may be published when validated not to reveal sensitive details.

**Read-only hashing example:**

```powershell
Get-FileHash -Algorithm SHA256 -LiteralPath 'C:\Path\To\Evidence.evtx'
```

## 7. Worked lab example — Encoded PowerShell event

| Case attribute | Observed value |
| --- | --- |
| Case | Investigation 008 — Encoded PowerShell detection |
| Host | DC01.corp.example.test |
| Date and time | 2026-11-21 12:15:52 PM (lab local time) |
| Account | CORP\Administrator |
| Telemetry | Sysmon Event ID 1 |
| Indicator | `-EncodedCommand` |
| Controlled payload | `Get-Date` (harmless demonstration) |
| Initial state | Requires analyst review |
| Final analyst disposition | Authorized lab activity |

**Investigation summary:** The encoded-command indicator was generated intentionally using a known benign PowerShell `Get-Date` test. Sysmon recorded the process and its command-line argument, the detector identified the event, and the finding was reviewed against the documented test. No unauthorized activity was established. **The original case did not demonstrate a specific correlated 4104 record for that encoded-command process**, so this playbook does not claim such correlation.

**Separate correlation example:** Investigation 010/011 correlated a different authorized `Get-Service WinDefend | Select-Object Name,Status` command through Sysmon Event ID 1 and PowerShell Event ID 4104 using process ID **3524**, the same host, and aligned timestamps. Do **not** conflate it with the encoded-command test.

## 8. Case closure checklist

- [ ] Alert ID and event source documented
- [ ] Original command line, user, process/parent relationship reviewed
- [ ] Script block evidence assessed or documented as unavailable
- [ ] Candidate ATT&CK mapping qualified
- [ ] Risk score separated from analyst disposition
- [ ] Escalation decision and rationale documented
- [ ] Evidence stored securely, SHA-256 recorded where exported
- [ ] Case reviewer, resolution, and any follow-up documented

## 9. Limitations and next exercises

This playbook is based on an isolated, single-domain-controller lab. Existing scripts provide proof-of-concept detection and correlation, not comprehensive SIEM coverage; the correlation script is scenario-specific. The repository's five automated tests validate synthetic scoring and candidate mapping expectations but do not measure field detection accuracy or response readiness.

Suggested next exercises: write a sanitized case summary, add an explicitly synthetic escalation scenario, and test evidence-retention and handoff procedures without disrupting DC01.

## References

- [NIST SP 800-61 Rev. 3 (April 2025), Incident Response Recommendations and Considerations for Cybersecurity Risk Management](https://csrc.nist.gov/pubs/sp/800/61/r3/final)
- [MITRE ATT&CK T1059.001 — PowerShell](https://attack.mitre.org/techniques/T1059/001/)
- [MITRE ATT&CK T1027.010 — Command Obfuscation](https://attack.mitre.org/techniques/T1027/010/)
