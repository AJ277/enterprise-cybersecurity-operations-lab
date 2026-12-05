# Investigation 001 — Active Directory Security Baseline and Hardening

**Project:** Enterprise Cybersecurity Operations & Detection Engineering Lab  
**Environment:** Isolated training lab; Windows Server 2025 Standard Evaluation  
**Domain controller:** DC01  
**Active Directory domain/forest:** `corp.example.test`  
**Assessment and remediation:** December 3–4, 2026 (lab local time)  
**Classification:** Authorized configuration-hardening exercise; **not** a production incident

## 1. Executive Summary

This investigation assessed Active Directory domain-controller health, default domain password controls, and Windows Advanced Audit Policy settings. The domain controller passed the observed connectivity, advertising, services, and SYSVOL diagnostic checks. Baseline review found a default minimum password length of 0, password history of 0, account lockout disabled, and five relevant audit subcategories set to **No Auditing**.

The default domain password policy was strengthened, and a dedicated **Cybersecurity - Domain Controller Auditing** Group Policy Object (GPO) was created and linked to the Domain Controllers organizational unit. PowerShell queries and `auditpol` output confirmed the updated settings on DC01. Original and updated policy exports were preserved locally with SHA-256 integrity reference hashes.

## 2. Scope and Method

Assessment targeted DC01 and the `corp.example.test` Active Directory domain. Commands were run interactively in elevated Windows PowerShell on DC01. Initial assessment operations were read-only; subsequent authorized changes updated the default domain password policy and a newly created audit GPO. This was a limited lab assessment, not a comprehensive Active Directory security audit, penetration test, or production validation.

### System details

| Attribute | Observed value |
|---|---|
| Domain controller | DC01 |
| Domain / forest | `corp.example.test` |
| NetBIOS name | `CORP` |
| Domain functional level | `Windows2025Domain` |
| Forest functional level | `Windows2025Forest` |
| PDC emulator | `DC01.corp.example.test` |
| OS | Windows Server 2025 Standard Evaluation |
| OS build | 26100 |

### Domain-controller diagnostics

`dcdiag /test:Advertising /test:Services /test:SysVolCheck` reported **PASS** for Connectivity, Advertising, SysVolCheck, and Services. These four successful checks do not establish that every domain-controller diagnostic or security control was tested.

### Existing applied GPOs

`gpresult /scope computer /r` identified the Default Domain Controllers Policy, Cybersecurity - PowerShell Logging, and Default Domain Policy. A subsequent dedicated GPO, **Cybersecurity - Domain Controller Auditing**, was created and linked to the Domain Controllers OU for this exercise.

## 3. Finding 001-A: Weak Default Domain Password Settings

No Fine-Grained Password Policy objects were returned by `Get-ADFineGrainedPasswordPolicy -Filter *`. The default domain password-policy values were recorded before changes and verified afterward:

| Policy setting | Before | After |
|---|---:|---:|
| Minimum password length | 0 | 14 |
| Password history count | 0 | 24 |
| Account lockout threshold | 0 (disabled) | 10 attempts |
| Lockout duration | 10 minutes (not actionable with threshold 0) | 15 minutes |
| Lockout observation window | 10 minutes (not actionable with threshold 0) | 15 minutes |
| Password complexity | Enabled | No change reported |
| Reversible encryption | Disabled | No change reported |
| Maximum password age | 42 days | Not changed in this exercise |
| Minimum password age | 0 days | Not changed in this exercise |

**Remediation commands executed:**

```powershell
Set-ADDefaultDomainPasswordPolicy -Identity 'corp.example.test' -MinPasswordLength 14
Set-ADDefaultDomainPasswordPolicy -Identity 'corp.example.test' -PasswordHistoryCount 24
Set-ADDefaultDomainPasswordPolicy -Identity 'corp.example.test' `
    -LockoutThreshold 10 `
    -LockoutDuration '00:15:00' `
    -LockoutObservationWindow '00:15:00'
```

**Verification:** `Get-ADDefaultDomainPasswordPolicy` returned minimum length 14, history 24, threshold 10, and both time intervals at 15 minutes. These settings change default domain behavior for applicable accounts; existing passwords were not individually evaluated. A lockout threshold also creates an availability tradeoff that should be considered in operational environments.

## 4. Finding 001-B: Authentication Audit Visibility Gaps

Initial `auditpol` queries showed five security-audit subcategories disabled. A dedicated GPO was configured through **Computer Configuration → Policies → Windows Settings → Security Settings → Advanced Audit Policy Configuration → Audit Policies**. The user's follow-up `auditpol` output showed the following effective settings on DC01:

| Audit subcategory | Baseline | Verified after |
|---|---|---|
| Credential Validation | No Auditing | Success and Failure |
| Kerberos Authentication Service | No Auditing | Success and Failure |
| Kerberos Service Ticket Operations | No Auditing | Success and Failure |
| Logon | No Auditing | Success and Failure |
| Computer Account Management | No Auditing | Success and Failure |
| Logoff | Not initially measured | Success and Failure |
| User Account Management | Success | Success |
| Security Group Management | Success | Success |

The custom audit GPO was configured with Success and Failure for Credential Validation, Kerberos Authentication Service, Kerberos Service Ticket Operations, Logon, Logoff, and Computer Account Management. The existing default domain controller GPO retained User Account Management and Security Group Management settings. The final audit result demonstrates these settings were effective at verification time, but **does not independently prove ongoing GPO enforcement after future refreshes or restarts**.

### Event IDs enabled for future monitoring (examples, not observed events)

- **4624 / 4625:** successful and failed logon events, where applicable
- **4776:** NTLM credential-validation activity
- **4768 / 4771:** Kerberos ticket-granting ticket requests and preauthentication failures
- **4769:** Kerberos service-ticket requests
- **4741 / 4742:** computer-account creation and modification
- **4720 / 4738:** user-account creation and modification
- **4728:** membership added to a security-enabled global group

These event IDs are monitoring use cases; their occurrence during this exercise was **not** established by the provided evidence.

### Security Control Validation Summary

The following table consolidates the configuration changes and validation evidence documented in this investigation. Results reflect the observed state of the isolated DC01 laboratory at verification time.

| Security control | Validation method | Documented result |
|---|---|---|
| Domain controller health | `dcdiag /test:Advertising /test:Services /test:SysVolCheck` | Connectivity, Advertising, SysVolCheck, and Services passed. |
| Domain password policy | `Get-ADDefaultDomainPasswordPolicy` | Minimum password length 14, history 24, lockout threshold 10, and 15-minute lockout duration and observation window confirmed. |
| Authentication auditing | `auditpol /get` | Credential Validation, Kerberos Authentication Service, Kerberos Service Ticket Operations, and Logon verified with Success and Failure auditing. |
| Computer account auditing | `auditpol /get` | Computer Account Management verified with Success and Failure auditing. |
| GPO configuration | GPO creation and organizational unit linkage | Dedicated Domain Controller Auditing GPO created and linked to the Domain Controllers OU; persistence after subsequent refreshes was not tested. |
| Evidence integrity | SHA-256 hashes of policy exports | Before-and-after password and audit policy exports recorded with integrity reference hashes. |

These checks demonstrate targeted configuration hardening and validation. They do not establish comprehensive Active Directory security compliance, continuous GPO enforcement, or production monitoring effectiveness.

## 5. Evidence Preservation and Integrity

Raw exports are retained locally on DC01 under `C:\ITLab\Investigation001\` and should not be committed to the public repository. The Default Domain Policy was backed up prior to modification using `Backup-GPO`, and a before/after policy export was produced using `Export-Clixml`. The original and updated advanced audit policy was exported using `auditpol /backup`.

| Evidence file | SHA-256 |
|---|---|
| `PasswordPolicy-Before.xml` | `C49EAAC92FB573086A3C21E53CD7DAEF4093A7CAE1C18AF2F764C687B1D3305D` |
| `PasswordPolicy-After.xml` | `56362C592FEBF52416211FE991FA8A90CCF07224B8057608E8EF7323F6C9DEA4` |
| `AuditPolicy-Before.csv` | `6696F66C15CFB88E69037C554A971F3D574BFCC0E67FDFC217088E373A2501F9` |
| `AuditPolicy-After.csv` | `5DA5B70D4F8412A149CA757FE2173CB4AF6E04FD8CEC7E835059455D74B7462B` |

**Evidence metadata:** `PasswordPolicy-Before.xml` was reported at 2,620 bytes (December 3, 2026, 9:54 PM); `AuditPolicy-Before.csv` at 5,683 bytes (December 3, 2026, 10:09 PM); `AuditPolicy-After.csv` at 5,731 bytes (December 4, 2026, 6:03 PM). The Default Domain Policy GPO backup was reported successful at 9:56 PM on December 3, 2026; the backup directory included `Backup.xml`, `gpreport.xml`, `registry.pol`, and `GptTmpl.inf`.

The hashes act as integrity references for the specific exports. They do not by themselves prove event chronology, the authenticity of the originating system, or a complete chain of custody. A full GPO backup and lab recovery image should be protected independently of the report.

## 6. Reproducible Verification Commands

```powershell
Get-ADDomain | Select-Object DNSRoot,NetBIOSName,DomainMode,PDCEmulator
Get-ADForest | Select-Object Name,ForestMode
Get-ComputerInfo | Select-Object WindowsProductName,WindowsVersion,OsBuildNumber
dcdiag /test:Advertising /test:Services /test:SysVolCheck
Get-ADFineGrainedPasswordPolicy -Filter *
Get-ADDefaultDomainPasswordPolicy | Format-List *
gpresult /scope computer /r
auditpol /get /category:'Account Logon','Logon/Logoff','Account Management'
Get-FileHash 'C:\ITLab\Investigation001\PasswordPolicy-*.xml' -Algorithm SHA256
Get-FileHash 'C:\ITLab\Investigation001\AuditPolicy-*.csv' -Algorithm SHA256
```

## 7. Remaining Risks and Follow-up

1. **GPO persistence:** Recheck `auditpol` and `gpresult` after a subsequent policy refresh and restart; consider the advanced audit override setting before expanding audit coverage.
2. **Event generation:** Generate and correlate harmless, authorized logon and account-management test events to demonstrate the newly enabled event streams, rather than claiming those events were observed without evidence.
3. **Password policy design:** Evaluate minimum password age, account-lockout denial-of-service implications, exceptions, and whether password expiration policy matches the organization's chosen standard.
4. **Audit operations:** Confirm Security event-log retention, collection, monitoring, access controls, and alerting; enabling auditing alone is not a SIEM deployment.
5. **Backup recoverability:** Confirm restoration procedures in a disposable lab recovery environment; no restore test is documented here.

## 8. Outcome

Investigation 001 established a repeatable AD health and security configuration baseline, completed targeted password and audit-policy hardening, verified the resulting settings directly on DC01, and preserved before-and-after exports with SHA-256 values. The findings and remediation were limited to an **isolated, authorized laboratory environment**. No real-world unauthorized access or malicious activity was determined.
