# Investigation 005 — Windows Security Monitoring and Event Correlation

**Project:** Enterprise Cybersecurity Operations & Detection Engineering Lab  
**Environment:** Isolated Windows Server 2025 Active Directory lab  
**Domain controller:** DC01  
**Domain:** `corp.example.test` (lab domain)  
**Evidence reviewed:** Windows Security event log, November 16–17, 2026  
**Evidence export:** December 4, 2026  
**Case classification:** Controlled lab investigation; no confirmed unauthorized activity

## 1. Executive Summary

This investigation analyzed Windows Security events associated with Active Directory account lifecycle operations and a subsequent group-membership change. The objective was to correlate events across account creation, user attribute modification, account enablement, account deletion, and security-group membership, using event timestamps, event record IDs, and account security identifiers (SIDs).

An initial query returned **58 events across seven selected event IDs**. A focused investigation then reconstructed **14 correlated events** involving two successive `sec.test01` account identities, identified in this report by their relative identifiers (RIDs) **1108** and **1109**. The final identity was added to the custom global security group `GG_IT_Users` later on November 17, 2026.

The current account was separately verified as disabled in Active Directory. The queried Security log did **not** contain an Event ID 4725 explaining its disablement; the time and mechanism of that change remain unresolved. No unauthorized activity is established by the collected evidence.

## 2. Scope and Objectives

- Review the existing Windows Security log on DC01 without changing Active Directory settings.
- Establish a baseline distribution of selected account and security-group events.
- Correlate account modifications using the **target SID/RID**, rather than a reused username alone.
- Examine the account-control changes reported in Event ID 4738.
- Connect account lifecycle records to the global security-group membership change recorded in Event ID 4728.
- Export a limited evidence dataset and calculate an integrity reference hash.

**Out of scope:** Production monitoring, proof of authorization, real-world attack attribution, and comprehensive event coverage across other endpoints or earlier/overwritten logs.

## 3. Environment and Data Sources

| Component | Description |
|---|---|
| Domain controller | DC01, Windows Server 2025 |
| Directory | Active Directory Domain Services |
| Event source | Windows Security log |
| Collection | Read-only `Get-WinEvent` and PowerShell XML event-data parsing |
| Export format | CSV, filtered to target RIDs `1108` and `1109` |
| Integrity method | SHA-256 with `Get-FileHash` |

### Relevant Windows Security Event IDs

| Event ID | Meaning |
|---|---|
| 4720 | User account created |
| 4722 | User account enabled |
| 4726 | User account deleted |
| 4728 | Member added to a security-enabled global group |
| 4738 | User account changed |

## 4. Initial Event Distribution

The initial Security log query returned the following **58 records** across seven selected event types:

| Event ID | Count |
|---|---:|
| 4720 | 6 |
| 4722 | 3 |
| 4726 | 2 |
| 4728 | 5 |
| 4732 | 14 |
| 4738 | 26 |
| 4756 | 2 |
| **Total** | **58** |

The initial count is **not** a count of incidents; a single administrative workflow can generate several related event records. Event ID 4738 accounted for 26 of the selected records. Further inspection identified eight records targeting `sec.test01`: four associated with RID 1108 and four with RID 1109.

## 5. Correlated Findings

### 5.1 Account lifecycle and identity differentiation

The account name `sec.test01` was reused across separate account creations. Two account identities were relevant to this focused correlation:

| Local time (Nov. 17, 2026) | Security record IDs | RID | Observed activity |
|---|---|---:|---|
| 10:04:39 AM | 3595, 3596, 3598–3601 | 1108 | Created; four account-change events; enabled |
| 10:09:01 AM | 3602 | 1108 | Deleted |
| 10:10:51 AM | 3603, 3604, 3606–3609 | 1109 | Recreated; four account-change events; enabled |
| 6:51:04 PM | 3756 | 1109 | Added to `GG_IT_Users` |

**Observed correlation:** RID 1108's creation, modifications, enablement, and deletion are internally consistent; RID 1109's creation, modifications, enablement, and later group addition refer to a separate identity sharing the same username.

An earlier RID 1107 account lifecycle was examined in **Investigation 002**, but that identity was intentionally excluded from this focused 14-record export. The scope of this export must not be interpreted as containing all historical `sec.test01` events.

### 5.2 Account-control changes (Event ID 4738)

| Event record ID | RID | Old UAC | New UAC | Event change token |
|---|---:|---|---|---|
| 3599 | 1108 | `0x15` | `0x11` | `%%2050` |
| 3600 | 1108 | `0x11` | `0x10` | `%%2048` |
| 3607 | 1109 | `0x15` | `0x11` | `%%2050` |
| 3608 | 1109 | `0x11` | `0x10` | `%%2048` |

The observed transition from `0x15` to `0x11` corresponds to removal of the **password-not-required** flag, and `0x11` to `0x10` corresponds to removal of the **account-disabled** flag (account enablement). The separate 4722 events, records **3601** and **3609**, corroborate enablement for RIDs 1108 and 1109 respectively.

Four additional 4738 records (3596, 3598, 3604, 3606) displayed `-` for the relevant user-account-control change fields. No specific attribute change is inferred from those empty values. The subjects associated with the eight 4738 records included `Administrator` and `ANONYMOUS LOGON`; these identities are event metadata, **not independent proof of authorization or malicious behavior**.

### 5.3 Security group correlation (Event ID 4728)

At **6:51:04 PM on November 17, 2026**, Security record **3756** identified RID **1109** as the member added to `GG_IT_Users`. The subject was `Administrator`.

Earlier investigations separately verified that the current `sec.test01` object has RID 1109 and includes `GG_IT_Users` among its memberships. That group is a **custom IT group**, not by name alone proof of elevated domain-wide privileges. Direct and authorization-group checks did not return built-in administrative memberships for `sec.test01`; delegated permissions were not exhaustively assessed.

### 5.4 Current account-state discrepancy

A separate Active Directory query in the investigation sequence returned `Enabled = False` for the existing `sec.test01` account (RID 1109). The retrieved Security events, however, showed enablement through 4738 and 4722 on November 17 and **no matching Event ID 4725** in the searched Security log.

**Disposition:** The current state is verified as disabled at the time of that query, but the disablement mechanism and timestamp **cannot be established from the available records**. Possible explanations should not be treated as findings without additional evidence.

## 6. Evidence Collection and Integrity

The filtered CSV was exported on DC01, retained under the lab evidence folder, and verified by importing and counting its records.

| Property | Verified value |
|---|---|
| Evidence file | `Correlated-Account-Events.csv` |
| Local evidence location | `C:\ITLab\Investigation005\` |
| Export timestamp | December 4, 2026, 9:04:12 PM |
| File size | **1,282 bytes** |
| Imported record count | **14** |
| Hash algorithm | SHA-256 |

**SHA-256 integrity reference:**

```text
CEE362FD5D1ED89357BB292FC7C9124E0D7DCA7613F3A1E1118BCB99C7FD8A09
```

This hash identifies the exact CSV bytes at the time of hashing. It does not establish a forensic chain of custody on its own. The report deliberately omits complete domain SIDs and does not publish the raw Security event log or unreviewed account metadata.

### Evidence verification commands

```powershell
(Import-Csv 'C:\ITLab\Investigation005\Correlated-Account-Events.csv').Count

Get-Item 'C:\ITLab\Investigation005\Correlated-Account-Events.csv' |
    Select-Object Name,Length,LastWriteTime

Get-FileHash 'C:\ITLab\Investigation005\Correlated-Account-Events.csv' -Algorithm SHA256 |
    Format-List Path,Hash
```

The original export used `Get-WinEvent` for Event IDs 4720, 4722, 4726, 4728, and 4738; parsed the XML `EventData` fields; selected target or member RID 1108/1109; sorted by timestamp and Event Record ID; and wrote the result using `Export-Csv -NoTypeInformation`.

## 7. Assessment and Analyst Disposition

**Assessment:** The reviewed sequence is consistent with controlled Active Directory account-management exercises and subsequent addition to an IT group. This characterization is contextual, not an independently proven authorization decision.

**Verified:**
- Two distinct account identities with the same username were correlated correctly by RID.
- Account creation, modification, enablement, deletion, and group addition were linked using actual Security records.
- The focused CSV contained exactly 14 records and was assigned a SHA-256 integrity reference.
- The current account was previously observed to be disabled, despite historical enablement events.

**Not established:**
- A confirmed attacker, compromise, or unauthorized privilege escalation.
- The cause or time of the later account disablement.
- Complete authorization history or all delegated permissions of `GG_IT_Users`.
- Accuracy and completeness of any data outside the queried DC01 log and selected event IDs.

**Suggested follow-up:** Retain relevant Security logs before rollover; investigate missing state-transition records using additional log sources where available; document account creation approvals; monitor changes to privileged and custom security groups; and test detection rules against both normal administrative operations and intentionally unauthorized-looking **synthetic** scenarios.

## 8. Conclusion

Investigation 005 demonstrates a reproducible SOC analysis method for correlating Windows Security events beyond simple username and timestamp matching. By using SIDs/RIDs, record IDs, account-control values, and group-membership telemetry, the investigation reconstructed an evidence-supported Active Directory lifecycle while explicitly preserving uncertainty about authorization and the missing disablement event.

**Portfolio note:** This is a controlled training-lab investigation. It is not a production incident, and the collected results do not establish malicious activity.
