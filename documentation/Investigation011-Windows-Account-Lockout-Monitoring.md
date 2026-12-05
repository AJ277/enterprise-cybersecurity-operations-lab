# Investigation 011 — Windows Account Lockout Monitoring

**Project:** Enterprise Cybersecurity Operations Lab  
**Environment:** Isolated Windows Server 2025 Active Directory laboratory  
**Domain controller:** `DC01.corp.example.test`  
**Domain:** `corp.example.test`  
**Investigation date:** December 5, 2026  
**Investigation type:** Authorized account-lockout policy and security-event validation  
**Disposition:** Account lockout control and Windows Event ID 4740 generation verified; test-account cleanup pending at time of writing

## 1. Executive Summary

An authorized, controlled test demonstrated that the lab domain's account lockout policy was enforced for a dedicated nonprivileged account. After ten counted failed-password attempts, Active Directory reported `LockedOut = True` and `badPwdCount = 10`. The domain controller recorded Windows Security **Event ID 4740** at **10:12:03 AM on December 5, 2026** (record ID **8945**), identifying the targeted account as `lockout.test01`.

The test was intentionally performed for defensive validation; it is **not evidence of an external brute-force attack or a production incident**. A sanitized, single-record CSV was exported, counted, sized, and hashed for repeatable evidence verification.

## 2. Scope and Objective

**Objectives:**

1. Confirm the effective domain lockout settings and relevant audit policy.
2. Determine whether the existing Security log contained account-lockout events.
3. Validate the controls using a dedicated, nonprivileged lab account.
4. Correlate incorrect-password activity with Kerberos pre-authentication and account lockout evidence.
5. Preserve a minimized CSV export and integrity hash.

**In scope:** `DC01`, domain password policy, Windows Security events 4771 and 4740, and the temporary account `lockout.test01`.

**Out of scope:** Password spraying, production systems, other accounts, external attribution, and any changes to domain-wide security policy.

## 3. Initial Security Baseline

The first query of the DC01 Security log returned **zero retained Event ID 4740 records**. An absence of retained events did not establish that auditing was disabled or that account lockout enforcement was ineffective.

The effective domain policy was checked using `Get-ADDefaultDomainPasswordPolicy`:

| Control | Verified value |
| --- | --- |
| `LockoutThreshold` | 10 failed attempts |
| `LockoutDuration` | 15 minutes |
| `LockoutObservationWindow` | 15 minutes |

The effective auditing configuration was examined with `auditpol /get /subcategory:"User Account Management" /r`:

| Audit field | Observed value |
| --- | --- |
| Machine | `DC01` |
| Policy target | System |
| Subcategory | User Account Management |
| Inclusion setting | Success |
| Exclusion setting | Blank in output |

These settings indicated that the relevant lockout policy and Success auditing were configured, but an actual recorded lockout was still needed for end-to-end validation.

## 4. Authorized Test Account Preparation

The existing `sec.test01` account was observed to be disabled and was deliberately left unchanged. No pre-existing `lockout.test01` account was found at the start of preparation.

A dedicated account, `lockout.test01`, was created for this investigation. Initial account creation and enabling encountered password-policy errors. The account object existed but was initially disabled; a password reset was later performed successfully and the account was enabled. A group-membership check returned **Domain Users** only, with no privileged membership in the observed output.

The final pre-test account baseline was:

| Attribute | Observed value |
| --- | --- |
| Account | `lockout.test01` |
| Enabled | True |
| LockedOut | False |
| `badPwdCount` | 0 |
| `badPasswordTime` | 0 |
| Reported group membership | Domain Users |

The temporary test account's password was not included in the evidence or this report. The temporary account was configured with `PasswordNeverExpires = True` during setup; this must be removed or the account deleted as part of cleanup.

## 5. Authentication Test and Troubleshooting

Initial attempts to perform an LDAP authentication test were inconclusive because `Get-Credential` returned a null credential object. A PowerShell message reporting authentication failure in that condition did **not** prove that a directory authentication request occurred.

The test was corrected by collecting a SecureString with `Read-Host -AsSecureString` and constructing a `PSCredential` object for `CORP\lockout.test01`. A subsequent LDAP test printed a misleading success message, but the domain controller reported an increase in `badPwdCount` from 0 to 1. The operator verified a Kerberos pre-authentication failure in the Security log.

Two distinct Event ID 4771 records were checked:

| Date and time (DC01 local) | Event ID | Record ID | Account | Failure code |
| --- | --- | --- | --- | --- |
| 2026-12-05 10:05:52 AM | 4771 | 8906 | `lockout.test01` | `0x18` |
| 2026-12-05 10:08:52 AM | 4771 | 8927 | `lockout.test01` | `0x18` |

For record 8906, the observed pre-authentication type was **2** (encrypted timestamp). Failure code `0x18` is consistent with incorrect pre-authentication information, such as an incorrect password. A subsequent counter check returned `badPwdCount = 2` and `LockedOut = False`.

These are verified outcomes of an **authorized lab test**, not indicators of a real attacker.

## 6. Account Lockout Test and Event Correlation

Using the dedicated nonprivileged account and intentionally incorrect credentials, a bounded sequence of LDAP authentication attempts was performed. The test checked the `LockedOut` status between attempts and stopped when the account was locked.

The final observed account state was:

| Field | Result |
| --- | --- |
| `SamAccountName` | `lockout.test01` |
| `badPwdCount` | **10** |
| `LockedOut` | **True** |

The domain controller's Security log then showed:

| Field | Verified value |
| --- | --- |
| Timestamp (DC01 local) | December 5, 2026, 10:12:03 AM |
| Windows Security Event ID | **4740** |
| Record ID | **8945** |
| Machine | `DC01.corp.example.test` |
| Target account | `lockout.test01` |
| Recorded account-domain field | `DC01` |
| Caller computer | Blank / not recorded |

This establishes the observed relationship among the configured threshold, the account's counted failed-password attempts, and the generated Event ID 4740. The unpopulated caller-computer field limits attribution of the authentication source.

## 7. Evidence Preservation and Integrity

A minimized CSV was exported from the existing Event ID 4740 record, without account SIDs, passwords, source addresses, or command lines.

| Evidence attribute | Verified value |
| --- | --- |
| Filename | `Account-Lockout-Evidence.csv` |
| Source path on DC01 | `C:\ITLab\Investigation011\Account-Lockout-Evidence.csv` |
| Exported records | **1** |
| File size | **234 bytes** |
| Last modified (DC01 local) | December 5, 2026, 10:14:40 AM |
| Hash algorithm | SHA-256 |
| SHA-256 | `F66C8F887E5A669B25049A469775832567ACF3FBC19AAA58180D20E3E8268FA3` |

The SHA-256 value is an integrity reference for the exact exported CSV as it existed when hashed. This report is not a substitute for the source event log; investigators should preserve original records separately if needed for forensic review.

### Evidence collection commands

```powershell
# Count sanitized exported records
@(Import-Csv 'C:\ITLab\Investigation011\Account-Lockout-Evidence.csv').Count

# Record file size and modification timestamp
Get-Item 'C:\ITLab\Investigation011\Account-Lockout-Evidence.csv' |
    Select-Object Name,Length,LastWriteTime

# Calculate integrity hash
Get-FileHash 'C:\ITLab\Investigation011\Account-Lockout-Evidence.csv' -Algorithm SHA256
```

## 8. Analyst Assessment

**Finding:** Account lockout enforcement and Event ID 4740 generation were demonstrated in the isolated lab using authorized test activity.

**Security relevance:** A SOC can monitor Event ID 4740 for account lockouts and examine nearby authentication events (such as 4771) to determine whether activity appears consistent with stale credentials, administrative mistakes, or potentially malicious repeated authentication attempts. Further context and corroboration are necessary before attributing intent.

**Classification:** **Authorized security-control validation — not a confirmed attack.**

## 9. Limitations

- The test used one dedicated lab account and one domain controller; it does not establish enterprise-wide coverage.
- The caller-computer field in the examined Event ID 4740 was blank, limiting origin attribution.
- The evidence CSV was intentionally sanitized and is not a complete copy of the underlying Windows event.
- The observed `badPwdCount` value and policy setting demonstrate this test's outcome but do not guarantee identical behavior across authentication types and deployment conditions.
- The reported count of zero prior Event ID 4740 records describes the **retained** Security log when initially queried, not all historical activity.
- **Cleanup was not yet verified at report creation.** Do not state that the temporary account was disabled, deleted, or restored until a subsequent command confirms that action.

## 10. Cleanup and Follow-Up

Before considering the lab exercise fully closed:

1. Disable the temporary `lockout.test01` account to prevent unintended use.
2. Verify that the account is disabled; optionally remove it later after any required preservation of lab records.
3. Update this report with the observed cleanup result if performed.
4. Preserve the sanitized CSV privately and publish only the documentation needed for the portfolio.

## 11. Conclusion

Investigation 011 progressed from zero existing retained account-lockout records to a verified, controlled lockout. The domain policy specified ten failures in a fifteen-minute observation window; DC01 recorded `badPwdCount = 10` and `LockedOut = True` for the dedicated test account, and generated Security Event ID **4740**, record **8945**. A single sanitized CSV was preserved with a verified SHA-256 integrity reference. The results demonstrate the lab's lockout enforcement and auditing under the tested conditions, without implying malicious activity.
