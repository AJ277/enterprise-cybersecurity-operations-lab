# Investigation 010 — Windows Failed Logon Monitoring

**Project:** Enterprise Cybersecurity Operations Lab  
**Environment:** Isolated Windows Server 2025 Active Directory domain controller (`DC01.corp.example.test`)  
**Investigation status:** Completed — observed events documented; no malicious activity confirmed  
**Primary telemetry:** Windows Security Event ID 4625 (*An account failed to log on*)  
**Evidence date:** November 17 and December 4, 2026  
**Evidence export:** December 5, 2026

## 1. Executive Summary

This investigation reviewed three retained Windows Security Event ID 4625 records on domain controller DC01. Two failures on December 4, 2026 occurred 38 seconds apart and showed network logon type 3, Kerberos authentication, the `Authz` logon process, and `Microsoft.ActiveDirectory.WebServices.exe` as the associated process. Both returned status `0xC000006E` and substatus `0xC0000072`, consistent with account restrictions and a disabled account. Neither event contained a recorded target account name or usable source IP address in the fields inspected.

The remaining event, on November 17, 2026, was a type 2 interactive logon failure involving the `Administrator` account and the loopback source address `127.0.0.1`; status `0xC000006D` and substatus `0xC000006A` were consistent with an unsuccessful logon due to an incorrect password. No evidence reviewed established a brute-force attempt, successful compromise, or malicious intent.

**Disposition:** Requires analyst review. The recorded failures support authentication monitoring and triage, but not attribution of an attack.

## 2. Scope and Objectives

- Verify whether Event ID 4625 is present in the retained DC01 Security log.
- Establish the number and timestamps of failed logons.
- Examine logon type, failure status/substatus, process, and authentication-package metadata.
- Assess whether the two December 4 failures share attributes and whether related account-disable events were observed that day.
- Preserve a sanitized CSV and its integrity metadata without publishing raw account SIDs, source IP addresses, or full security log records.

This was a review of previously recorded events in an isolated, authorized lab; no live password testing or authentication attack was performed as part of this evidence collection.

## 3. Evidence Acquisition Method

The analyst used read-only PowerShell `Get-WinEvent` queries against the local `Security` event log on DC01, parsing named event XML fields for Event ID 4625. Queries selected event metadata and security-relevant values; a later export intentionally omitted account names, SIDs, raw IP addresses, and full event messages. A separate read-only query searched for Security Event ID 4725 (*A user account was disabled*) during December 4, 2026.

The CSV was written to:

```text
C:\ITLab\Investigation010\Failed-Logon-Evidence.csv
```

The original Windows Security events were not modified by the queries or CSV export.

## 4. Observed Event Timeline

| Local event timestamp (as displayed on DC01) | Event ID | Record ID | Logon type | Status | Substatus |
|---|---:|---:|---|---|---|
| 2026-11-17 09:31:56 AM | 4625 | 3164 | 2 — Interactive | `0xC000006D` | `0xC000006A` |
| 2026-12-04 07:54:10 PM | 4625 | 6732 | 3 — Network | `0xC000006E` | `0xC0000072` |
| 2026-12-04 07:54:48 PM | 4625 | 6735 | 3 — Network | `0xC000006E` | `0xC0000072` |

**Retained Event ID 4625 count at collection:** 3. The two December 4 events were 38 seconds apart.

## 5. Authentication Details

### 5.1 December 4 — Network authentication failures

Both records, 6732 and 6735, contained the following fields:

| Field | Observed value |
|---|---|
| Logon type | `3` (network) |
| Status | `0xC000006E` (account restriction) |
| Substatus | `0xC0000072` (account disabled) |
| FailureReason | `%%2310` |
| Logon process | `Authz` |
| Authentication package | `Kerberos` |
| Process image | `Microsoft.ActiveDirectory.WebServices.exe` |
| Workstation | `DC01` |
| Target account name | Blank / not recorded in inspected field |
| Target domain | `-` |
| Source IP field | `-` (not available) |

The two records are consistent with authentication requests evaluated through Active Directory Web Services (ADWS), but this metadata does **not** identify the initiating user, device, or application's intent. The status code indicates that the authentication was denied under an account restriction, with the substatus indicating a disabled account. The observed 38-second spacing alone is insufficient to classify the behavior as brute-force activity.

### 5.2 November 17 — Interactive authentication failure

Record 3164 was a type 2 interactive logon failure associated with the `Administrator` account and DC01. The event displayed `127.0.0.1` in its source IP field, indicating the IPv4 loopback address. Status `0xC000006D` and substatus `0xC000006A` are consistent with a failed logon due to an incorrect password. This record does not establish who entered the credentials or whether the action was deliberate or accidental.

### 5.3 Related account-disable activity

A read-only query for Security Event ID 4725 on December 4, 2026 returned no records. This means no matching account-disable event was found **in the retained Security log for that date**. It does not establish that the account was never disabled: the change could have occurred earlier or outside the available evidence.

## 6. Analyst Assessment

**Observed:** Three failed logons on DC01, including two similarly attributed Kerberos/ADWS network failures involving a disabled-account status and one interactive incorrect-password failure.

**Not established:** The identity of the disabled account for the December 4 records; the originating IP for those records; whether a service, management tool, or human initiated the requests; a password-spraying or brute-force pattern; a successful related authentication; or compromise.

**Classification:** **Requires analyst review — no confirmed malicious activity.** In a production environment, follow-up could include verifying ADWS client activity, reviewing relevant account state and approved administrative jobs, and correlating additional domain-controller and endpoint telemetry where available. Those steps are recommendations, **not actions claimed to have been performed** in this investigation.

## 7. Sanitized Evidence and Integrity

| Property | Verified value |
|---|---|
| Evidence filename | `Failed-Logon-Evidence.csv` |
| Local location | `C:\ITLab\Investigation010\Failed-Logon-Evidence.csv` |
| Exported records | **3** (confirmed by `Import-Csv` count) |
| Size | **579 bytes** |
| Last modified (DC01 local display) | **December 5, 2026, 9:37:33 AM** |
| Hash algorithm | SHA-256 |
| SHA-256 | `D9FA72079056FFAF933D03A95BD630933E54D8091B3F28A6CBDEF1488D28514F` |

Exported CSV columns: `TimeCreated`, `EventID`, `RecordId`, `LogonType`, `Status`, `SubStatus`, `LogonProcess`, `AuthenticationPackage`, `ProcessImage`, `AccountRecorded`, and `SourceIPRecorded`.

The `AccountRecorded` and `SourceIPRecorded` fields are Boolean presence indicators rather than original account names or network addresses. The SHA-256 value is the integrity baseline for **the specific local CSV export**; it is not a hash of the Windows Security event log or this Markdown document. The CSV remains on DC01 unless independently copied. A hash by itself does not establish a full forensic chain of custody.

## 8. Reproducible Read-Only Queries

Count retained failed logon events:

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security';Id=4625} -ErrorAction SilentlyContinue | Measure-Object
```

Display timestamp and record metadata:

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security';Id=4625} |
    Select-Object TimeCreated, Id, RecordId, MachineName |
    Format-Table -AutoSize
```

Confirm evidence record count:

```powershell
@(Import-Csv 'C:\ITLab\Investigation010\Failed-Logon-Evidence.csv').Count
```

Verify exported evidence integrity:

```powershell
Get-FileHash 'C:\ITLab\Investigation010\Failed-Logon-Evidence.csv' -Algorithm SHA256
```

The commands shown above are read-only. The CSV was generated separately by selecting a sanitized set of event XML fields and using `Export-Csv`.

## 9. Limitations and Lessons Learned

1. **Retained log scope:** The three-record count reflects records visible in the queried Security log at that time, not every failed authentication across the environment or its entire history.
2. **Incomplete attribution:** Empty account and missing source-IP fields prevent identifying the principal or remote origin behind the December 4 events.
3. **Process attribution vs. actor attribution:** The ADWS executable field identifies a process associated with the logged failures, but not who initiated them.
4. **No related disable event found:** An absent Event ID 4725 during the selected day is not proof of an enabled account or proof that no account change happened earlier.
5. **Failure is not compromise:** The logon outcomes were unsuccessful; additional context would be required before asserting an attack technique or malicious behavior.
6. **Evidence minimization:** Sanitized exports preserve enough attributes for portfolio demonstration while reducing accidental publication of internal identifiers.

## 10. Conclusion

Investigation 010 demonstrates Windows failed-logon triage using Security Event ID 4625, XML field extraction, failure-code interpretation, temporal correlation, and SHA-256 evidence verification. Three failed authentication records were documented, including two closely spaced Kerberos/ADWS network attempts associated with a disabled-account failure code. The investigation found no evidence sufficient to establish malicious activity. The sanitized, hashed CSV provides a reproducible evidence reference for this portfolio entry.
