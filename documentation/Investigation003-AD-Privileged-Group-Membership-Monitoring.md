# Investigation 003 — Active Directory Privileged Group Membership Monitoring

**Project:** Enterprise Cybersecurity Operations & Detection Engineering Lab  
**Environment:** Isolated Windows Server 2025 Active Directory lab  
**Domain controller:** DC01  
**Domain:** `corp.example.test`  
**Evidence reviewed:** Windows Security events dated November 16–17, 2026  
**Analysis and evidence export:** December 4, 2026  
**Status:** Investigation documented; authorization not independently established

## 1. Executive Summary

This investigation examines Active Directory security-group membership changes recorded in the Windows Security event log on domain controller DC01. The investigation identified four relevant membership-addition events affecting the built-in **Domain Admins**, **Enterprise Admins**, and **Schema Admins** groups and the custom **GG_IT_Users** group.

The three built-in privileged-group events, all recorded on November 16, 2026 at 9:30:08 PM, referenced member RID `500`. An independent Active Directory query verified that the domain's built-in `Administrator` account has RID `500`. Current group membership queries returned `Administrator` as the only direct member of each of these three privileged groups.

The fourth event, recorded November 17, 2026 at 6:51:04 PM, added member RID `1109` to `GG_IT_Users`. This matched the account SID of `sec.test01` examined in Investigation 002. At the time of that later AD verification, `sec.test01` existed and was disabled.

**Conclusion:** The security log and current directory state support the group-membership correlations described here. The November 16 activity is *consistent with* initial domain setup, but neither the event timestamps nor the `ANONYMOUS LOGON` subject independently prove an authorized domain-promotion operation. No confirmed malicious activity was established.

## 2. Objectives

- Identify Windows Security events indicating membership additions to security-enabled groups.
- Identify affected groups, member identifiers, and reported change subjects.
- Correlate event member RIDs with Active Directory identities.
- Compare historical events with current group membership for selected highly privileged groups.
- Preserve a reduced, local evidence export and record its SHA-256 digest.

## 3. Event Sources and Method

**Source:** DC01, Windows Security log; data extracted from event XML using PowerShell `Get-WinEvent` and `ToXml()`.

| Windows event ID | Meaning |
|---|---|
| 4728 | Member added to a security-enabled global group |
| 4732 | Member added to a security-enabled domain local group |
| 4756 | Member added to a security-enabled universal group |

The initial review also searched for removal events `4729`, `4733`, and `4757`; none appeared among the returned matching records. This is **not** proof that no removal ever occurred outside the retained logs or query scope.

The evidence export was restricted to the group names `Domain Admins`, `Enterprise Admins`, `Schema Admins`, and `GG_IT_Users`; it includes the final relative identifier (RID) rather than full domain SIDs.

## 4. Observed Group-Membership Events

| Time (DC01 local) | Event ID | Group | Member RID | ChangedBy field |
|---|---:|---|---:|---|
| 2026-11-16 21:30:08 | 4728 | Domain Admins | 500 | ANONYMOUS LOGON |
| 2026-11-16 21:30:08 | 4756 | Schema Admins | 500 | ANONYMOUS LOGON |
| 2026-11-16 21:30:08 | 4756 | Enterprise Admins | 500 | ANONYMOUS LOGON |
| 2026-11-17 18:51:04 | 4728 | GG_IT_Users | 1109 | Administrator |

Four records were exported and displayed successfully. The three November 16 event timestamps are identical at the precision shown.

### 4.1 Built-in Administrator and privileged groups

The Domain Admins event reported a full member SID ending `-500`. The domain's `Administrator` account was queried independently with `Get-ADUser` and returned the matching full SID ending `-500` with `Enabled=True`. Two additional Event ID 4756 records for Enterprise Admins and Schema Admins also reported member RID `500`.

Read-only `Get-ADGroupMember` checks returned one direct member—`Administrator`—for each of Domain Admins, Enterprise Admins, and Schema Admins. These are **point-in-time direct membership observations**, not a complete domain-wide privilege or delegation audit.

The events occurred around the lab's early domain setup activity, making domain initialization a reasonable hypothesis. However, the original promotion records or independent change authorization were not reviewed; the reported `ANONYMOUS LOGON` subject does not by itself identify the real initiating person or prove compromise.

### 4.2 Correlation with Investigation 002

Event ID 4728 for `GG_IT_Users` reported member SID ending `-1109`, matching the full SID previously verified for the current `sec.test01` account. Investigation 002 established that `sec.test01` was created under RID `1109` on November 17 at 10:10:51 AM after earlier identities with RIDs `1107` and `1108` were created and deleted. The `GG_IT_Users` addition followed later that day at 6:51:04 PM.

A separate directory query showed `sec.test01` as disabled, and its membership included `Domain Users` and `GG_IT_Users`. This cross-investigation match links an observed account lifecycle to a subsequent group membership action. It does **not** establish who approved that action or the permissions granted by the custom group.

## 5. Security Assessment

| Observation | Assessment | Important limitation |
|---|---|---|
| RID 500 added to Domain Admins, Enterprise Admins, and Schema Admins | Matches built-in Administrator; consistent with initial AD setup | Domain-promotion timing and authorization not independently verified |
| `ANONYMOUS LOGON` recorded as event subject | Event data preserved as observed | Does not alone establish attribution or malicious behavior |
| RID 1109 added to `GG_IT_Users` by Administrator | Correlates to `sec.test01` in Investigation 002 | Administrative authorization and custom-group delegated rights unverified |
| Current direct privileged-group members | Only Administrator returned for each of the three selected groups | Does not establish nested, delegated, local, or other privilege pathways |
| No matching removal events in initial returned event set | No removal observed within reviewed query results | Not an exhaustive historical assertion |

**Disposition:** Observed group changes, with a likely lab-administration explanation but **authorization unconfirmed**. No confirmed unauthorized privilege escalation is demonstrated by the reviewed evidence.

## 6. Evidence Preservation and Integrity

The following local evidence was generated on DC01 and **is not included in this public report**:

| Evidence item | Details |
|---|---|
| Local folder | `C:\ITLab\Investigation003` |
| Evidence export | `Privileged-Group-Events.csv` |
| Exported records | 4 |
| Data minimization | Member RID retained instead of full domain SID |
| Integrity algorithm | SHA-256 |
| SHA-256 | `B3AF919C2DE893C59DDFCCECF31C9686D446B93CCF5520C4900F4BD7A5510516` |

The SHA-256 digest is an integrity reference for the exported file as hashed. It does not independently establish event authenticity, chain of custody, or the date the underlying actions occurred.

## 7. Reproducible Read-Only Verification

Run these commands from an elevated Windows PowerShell session on an authorized domain controller:

```powershell
# Review recent security-enabled group membership changes
Get-WinEvent -FilterHashtable @{
    LogName = 'Security'
    Id      = 4728,4729,4732,4733,4756,4757
} -MaxEvents 30 | Select-Object TimeCreated,Id,MachineName

# Verify the built-in Administrator identity
Get-ADUser -Identity Administrator |
    Select-Object Name,SamAccountName,SID,Enabled

# Examine current direct membership of selected privileged groups
'Domain Admins','Enterprise Admins','Schema Admins' | ForEach-Object {
    $group = $_
    Get-ADGroupMember -Identity $group |
        Select-Object @{Name='Group';Expression={$group}},Name,SamAccountName,ObjectClass
}

# Verify the hash of the locally preserved, sanitized export
Get-FileHash 'C:\ITLab\Investigation003\Privileged-Group-Events.csv' -Algorithm SHA256
```

These commands do not alter Active Directory. Availability of events depends on log retention, audit configuration, and the specific lab state; results may change over time.

## 8. Limitations and Recommended Follow-Up

- Validate original domain-promotion and administrative change records before assigning a final authorized-change disposition to the November 16 events.
- Determine whether `GG_IT_Users` holds delegated Active Directory rights, local administrator access, or permissions to sensitive resources.
- Confirm whether administrative work was approved or part of documented lab exercises.
- Examine group removals and additional membership changes across a wider, explicitly defined retention window when relevant.
- Develop a reusable detection or alert for membership changes to tier-zero groups and test it using authorized, controlled lab events.
- Retain raw Security event logs and full SIDs in private lab storage rather than committing them to the public repository.

## 9. Conclusion

Investigation 003 demonstrates practical Windows event analysis, interpretation of security-group membership changes, SID/RID-based identity correlation, point-in-time Active Directory membership verification, cross-investigation linkage, evidence minimization, and SHA-256 integrity recording. It distinguishes **observed security-relevant actions** from a confirmed security incident and does not claim that the isolated lab is a production SOC.
