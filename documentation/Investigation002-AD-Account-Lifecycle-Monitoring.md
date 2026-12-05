# Investigation 002 — Active Directory Account Lifecycle Monitoring

## Executive Summary

This investigation examined **Windows Security account-management events** on an isolated Windows Server 2025 domain controller to reconstruct the lifecycle of an Active Directory test account. Five Event ID **4720** (user account created) and **4726** (user account deleted) records for `sec.test01` were extracted from the Security log and correlated using timestamps, account names, event subject, and the target account's security identifier (SID).

The evidence establishes **three distinct account creations and two deletions** on November 17, 2026. Each newly created account had a different relative identifier (RID). The currently existing account was independently checked in Active Directory and matched the final creation event. It was **disabled** at the time of verification. The log records identify `Administrator` as the subject of each operation, but authorization was not independently confirmed; **no unauthorized activity or security incident is established** by these observations.

## 1. Scope and Environment

| Component | Verified or documented detail |
|---|---|
| Environment | Isolated cybersecurity training lab, not production |
| Domain controller | `DC01` (Windows Server 2025) |
| Directory domain | `corp.example.test` (lab domain) |
| Log source | Windows Security event log |
| Primary event IDs | 4720 — account created; 4726 — account deleted |
| Account investigated | `sec.test01` (display name `Security Test01`) |
| Historical event date | November 17, 2026 |
| Evidence export date | December 4, 2026 |

**Scope limitation:** This investigation focused on an account lifecycle reconstructed from available Security log records and a current Active Directory lookup. It is not a full audit of all accounts, permissions, or authentication events.

## 2. Investigation Objectives

1. Identify account creation and deletion activity in the Windows Security log.
2. Correlate events by account name, timestamp, and target SID/RID.
3. Verify the current account's state in Active Directory.
4. Review authorization group memberships for indications of privileged access.
5. Preserve a reproducible, limited-field export and integrity reference.

## 3. Methodology

The following read-only tools and commands were used on `DC01`:

- `Get-WinEvent` queried Event IDs 4720 and 4726 in the Security log.
- Event XML was parsed to retrieve `TargetUserName`, `TargetSid`, and `SubjectUserName`.
- `Get-ADUser` retrieved the current account SID, enabled state, creation time, and `LastLogonDate`.
- `Get-ADPrincipalGroupMembership` and `Get-ADAccountAuthorizationGroup` examined reported group memberships.
- `Export-Csv`, `Import-Csv`, `Get-Item`, and `Get-FileHash` generated and verified a local evidence export.

### Read-only event extraction example

```powershell
Get-WinEvent -FilterHashtable @{
    LogName = 'Security'
    Id      = 4720,4726
} |
ForEach-Object {
    $event = $_
    $xml   = [xml]$event.ToXml()
    $data  = @{}
    foreach ($item in $xml.Event.EventData.Data) {
        $data[$item.Name] = $item.'#text'
    }
    if ($data['TargetUserName'] -eq 'sec.test01') {
        [PSCustomObject]@{
            TimeCreated   = $event.TimeCreated
            EventID       = $event.Id
            TargetAccount = $data['TargetUserName']
            TargetRID     = ($data['TargetSid'] -split '-')[-1]
            ChangedBy     = $data['SubjectUserName']
        }
    }
} |
Sort-Object TimeCreated |
Export-Csv 'C:\ITLab\Investigation002\Account-Lifecycle.csv' -NoTypeInformation
```

The export deliberately records the final RID instead of the full domain SID. Raw Security logs and the evidence CSV were retained locally rather than placed in the public repository.

## 4. Verified Account Lifecycle

**All timestamps below are local times as displayed on DC01.**

| Time (November 17, 2026) | Event ID | Recorded action | Target RID | Subject account |
|---|---:|---|---:|---|
| 10:03:49 AM | 4720 | User account created | 1107 | Administrator |
| 10:03:56 AM | 4726 | User account deleted | 1107 | Administrator |
| 10:04:39 AM | 4720 | User account created | 1108 | Administrator |
| 10:09:01 AM | 4726 | User account deleted | 1108 | Administrator |
| 10:10:51 AM | 4720 | User account created | 1109 | Administrator |

**Correlation result:** The matching RIDs for the first create/delete pair and second create/delete pair support two completed account lifecycles. The third creation used a new RID (`1109`), confirming that an account with the same username was created as a new directory identity. No subsequent deletion event for RID `1109` was present in the retrieved lifecycle records; current AD state was assessed separately.

### Other observed account creation records

Earlier exploratory queries also returned Event ID 4720 records for `krbtgt` and `WDAGUtilityAccount` on November 16, 2026. These were **not** included in the `sec.test01` lifecycle CSV or interpreted as compromise. The account names and the reported subjects alone are insufficient to establish their circumstances.

## 5. Current Account Verification

A `Get-ADUser` query on `sec.test01` returned:

| Property | Observed value |
|---|---|
| Name | Security Test01 |
| SamAccountName | `sec.test01` |
| SID suffix / RID | `1109` |
| Enabled | **False** |
| WhenCreated | November 17, 2026, 10:10:51 AM |
| LastLogonDate | Blank / no value returned |

The current account RID and creation timestamp match the final Event ID 4720. The disabled state was observed at investigation time, **not proven to have been the state at account creation**. A blank `LastLogonDate` must not be treated as definitive proof of no prior authentication, because that field is not an exhaustive logon history.

## 6. Authorization Group Review

**Direct group memberships observed:**

- `Domain Users`
- `GG_IT_Users`

**Authorization groups returned by `Get-ADAccountAuthorizationGroup`:**

- `Everyone`
- `Authenticated Users`
- `Domain Users`
- `GG_IT_Users`
- `Users`
- `Pre-Windows 2000 Compatible Access`

No built-in administrative groups such as `Domain Admins`, `Enterprise Admins`, or `Account Operators` were observed in the returned authorization group list. This **does not prove the absence of all privileges**, as custom group delegation, access-control lists, local permissions, and other authorization mechanisms were not fully evaluated. In particular, the permissions of `GG_IT_Users` and any relevant delegated rights warrant separate review.

## 7. Findings and Analyst Assessment

| Finding | Evidence | Assessment |
|---|---|---|
| Repeated account recreation | Three 4720 records, two 4726 records, and distinct RIDs 1107–1109 | Verified historical account lifecycle |
| Recorded administrative subject | `Administrator` named in all five events | Observed; authorization not independently validated |
| Latest identity remains in AD | Current account RID 1109 matches final 4720 record | Verified |
| Account currently disabled | `Get-ADUser` returned `Enabled: False` | Verified at time of query |
| No listed built-in admin groups | Authorization group query | No built-in administrative membership observed; not a complete privilege audit |
| LastLogonDate empty | AD property query | No conclusion about full logon history |

**Disposition:** *Administrative account lifecycle activity consistent with lab testing; authorization not independently verified.* No confirmed security incident or malicious attribution is claimed.

## 8. Evidence and Integrity

| Evidence attribute | Value |
|---|---|
| File | `Account-Lifecycle.csv` |
| Local storage | `C:\ITLab\Investigation002\Account-Lifecycle.csv` |
| Exported records | **5** |
| File size | **410 bytes** |
| LastWriteTime | December 4, 2026, **7:55:33 PM** |
| Algorithm | SHA-256 |
| SHA-256 digest | `2640C071173291DCE3DE4C5074871CAD653070F41A34F9CC5663B07E5E12A8A5` |

The SHA-256 digest is an integrity reference for this particular CSV export. It is **not** proof that the source events are complete, that the account actions were authorized, or that chain of custody was independently audited.

For local verification:

```powershell
(Import-Csv 'C:\ITLab\Investigation002\Account-Lifecycle.csv').Count
Get-FileHash 'C:\ITLab\Investigation002\Account-Lifecycle.csv' -Algorithm SHA256 |
    Format-List Path,Hash
```

The user observed a record count of **5** and the digest listed above. The raw CSV should remain on the lab system unless reviewed and explicitly cleared for release.

## 9. Limitations and Follow-Up Work

- Available Security log records, rather than a complete immutable historical log archive, were used.
- No independent change ticket, operator confirmation, or authorization record was reviewed.
- No exhaustive review of permissions delegated to `GG_IT_Users` was performed.
- `LastLogonDate` cannot establish that an account has never authenticated.
- Event IDs 4722, 4725, and 4738 were observed during exploratory queries but not correlated in this five-record creation/deletion export.
- The study demonstrates forensic reconstruction in a controlled lab, not production SOC alert coverage or automated detection quality.

**Possible next improvements:** confirm account-change authorization against the lab exercise notes; assess custom group delegation; expand read-only correlation to enable, disable, and modify events; and write a repeatable PowerShell validation test using synthetic fixtures without publishing private Security logs.

## 10. Conclusion

Investigation 002 demonstrates practical Windows Security event analysis, Active Directory account lifecycle reconstruction, SID-based correlation, current-state verification, basic authorization group review, and evidence integrity documentation. The five-record timeline supports **three account creations and two deletions**, while current Active Directory state confirms that the last identity remains present and disabled. The findings remain appropriately scoped to observed evidence and do not assert unauthorized activity.
