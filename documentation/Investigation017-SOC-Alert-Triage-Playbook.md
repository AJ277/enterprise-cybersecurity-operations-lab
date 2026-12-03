\# Investigation 017 — SOC Alert Triage and Incident Response Playbooks



\*\*Project:\*\* Enterprise Cybersecurity Operations Lab  

\*\*Environment:\*\* Windows Server 2025, Active Directory, Microsoft Defender, Sysmon, PowerShell  

\*\*Classification:\*\* Educational and defensive cybersecurity laboratory  

\*\*Investigation status:\*\* Playbook development



\## 1. Executive Summary



This investigation establishes repeatable Security Operations Center (SOC) procedures for identifying, investigating, prioritizing, and responding to potential cybersecurity incidents.



The procedures build upon existing laboratory monitoring capabilities, including Windows Security auditing, Microsoft Defender Antivirus, Sysmon process creation logging, and PowerShell Script Block Logging.



The primary objective is to distinguish authorized administrative activities from suspicious behavior requiring investigation or escalation.



\## 2. SOC Alert Triage Workflow



Every security alert follows a documented process:



1\. \*\*Alert identification:\*\* Record the alert source, timestamp, hostname, event identifier, and detection indicator.

2\. \*\*Initial validation:\*\* Confirm that the event exists and determine whether it represents genuine observable activity.

3\. \*\*Context enrichment:\*\* Review user identity, process ancestry, command line, affected systems, and related security events.

4\. \*\*Risk assessment:\*\* Assess potential impact, asset criticality, threat indicators, and likelihood of unauthorized activity.

5\. \*\*Disposition:\*\* Classify the finding as authorized activity, benign false positive, suspicious activity, confirmed incident, or insufficient evidence.

6\. \*\*Escalation:\*\* Notify the appropriate incident-response personnel when policy thresholds are met.

7\. \*\*Documentation:\*\* Preserve relevant evidence, findings, timestamps, actions, and final conclusions.



A detection indicator must not automatically be treated as proof of malicious activity.



\## 3. Alert Severity Classification



| Severity | Description | Recommended action |

|---|---|---|

| Critical | Credible evidence of active compromise affecting critical systems | Immediate incident-response escalation |

| High | Strong indicators of unauthorized or harmful activity | Prioritized investigation and escalation |

| Medium | Suspicious behavior requiring additional contextual analysis | Analyst investigation |

| Low | Weak indicators or activity with limited apparent impact | Routine review and documentation |

| Informational | Expected security telemetry or administrative activity | Record or monitor |



Automated detection scores are used for initial prioritization. Final incident classification requires analyst evaluation.



\## 4. Playbook A — Suspicious PowerShell Execution



\*\*Detection sources:\*\*



\- Sysmon Event ID 1 — Process Creation

\- PowerShell Event ID 4104 — Script Block Logging



\*\*Potential indicators:\*\*



\- Encoded PowerShell commands

\- Execution-policy bypass arguments

\- Hidden PowerShell windows

\- Dynamic command execution

\- Unusual parent-child process relationships



\*\*Investigation procedure:\*\*



1\. Identify the originating host and user account.

2\. Record the Sysmon process GUID, process ID, executable path, and command line.

3\. Examine parent process information.

4\. Identify associated Event ID 4104 script blocks.

5\. Correlate related events using host identity, process identifiers, and timestamps.

6\. Determine whether the activity was part of an authorized administrative task.

7\. Investigate unexpected command behavior and record supporting evidence.

8\. Assign an analyst disposition.



\*\*Escalation criteria:\*\* Escalate when evidence indicates unauthorized execution, suspicious privilege use, malicious payload activity, or potential compromise of a critical system.



\*\*Laboratory reference:\*\* Investigation 008 successfully detected an authorized encoded PowerShell command. Investigation 012 identified three indicators that were reviewed as authorized lab activity.



\## 5. Playbook B — Privileged Active Directory Group Modification



\*\*Detection sources:\*\*



\- Windows Security Event ID 4728 — Member added to a security-enabled global group

\- Windows Security Event ID 4732 — Member added to a security-enabled local group



\*\*Investigation procedure:\*\*



1\. Identify the affected security group.

2\. Record the account added to the group.

3\. Identify the account responsible for the change.

4\. Determine the timestamp and originating domain controller.

5\. Check whether the change corresponds to an approved request.

6\. Review the affected account's permissions and potential security impact.

7\. Determine whether additional account changes occurred nearby in time.

8\. Document authorization, evidence, and disposition.



\*\*Escalation criteria:\*\* Escalate unexpected membership changes involving Domain Admins, Enterprise Admins, or other sensitive administrative groups.



\*\*Containment guidance:\*\* Do not remove accounts or modify privileges without appropriate authorization and consideration of operational impact.



\*\*Laboratory reference:\*\* Investigation 003 preserved evidence of a Domain Admins group membership event.



\## 6. Playbook C — Microsoft Defender Threat Detection



\*\*Detection sources:\*\*



\- Defender Event ID 1116 — Malware or potentially unwanted software detected

\- Defender Event ID 1117 — Defender protection action taken



\*\*Investigation procedure:\*\*



1\. Record the threat name, affected host, detection timestamp, and file path.

2\. Identify the detection source and affected process.

3\. Determine whether Defender quarantined or otherwise remediated the item.

4\. Review associated detection and remediation events.

5\. Verify whether the suspicious file remains accessible.

6\. Investigate related process and user activity when warranted.

7\. Determine whether the event represents an authorized test, false positive, or potential incident.

8\. Document remediation status and any necessary follow-up actions.



\*\*Escalation criteria:\*\* Escalate when remediation fails, suspicious activity continues, or evidence indicates a real infection on a critical asset.



\*\*Laboratory reference:\*\* Investigation 005 used the EICAR test file to validate Defender detection and protection activity. EICAR is a harmless antivirus test artifact and must not be represented as a real malware infection.



\## 7. Evidence Collection and Integrity



Investigators should document:



\- Case identifier and analyst

\- Event source and event ID

\- System hostname and relevant account

\- Timestamp and time zone

\- Relevant process and event identifiers

\- Supporting command lines or event descriptions

\- Actions performed during investigation

\- Evidence filenames and SHA-256 hashes

\- Final analyst disposition

\- Escalation or closure decision



Exported evidence must be protected against unauthorized modification or disclosure.



SHA-256 hashes provide integrity reference values, but hashing alone does not establish the complete chain of custody.



Raw security logs and system-specific forensic evidence must not be published in the public GitHub repository.



\## 8. Analyst Disposition Categories



| Disposition | Meaning |

|---|---|

| Authorized activity | Legitimate, confirmed administrative or laboratory action |

| Benign false positive | Alert condition triggered without a meaningful security concern |

| Suspicious — under investigation | Additional evidence or analysis required |

| Confirmed security incident | Available evidence establishes a security incident |

| Insufficient evidence | Cannot reliably establish the nature of the activity |



Each disposition should be supported by evidence and documented reasoning.



\## 9. Controlled Laboratory Scenarios



The initial validation scenarios are:



\*\*Scenario A:\*\* Review an authorized encoded PowerShell command detected in Sysmon.



\*\*Scenario B:\*\* Examine a previously recorded privileged-group membership event.



\*\*Scenario C:\*\* Analyze the EICAR Defender detection and remediation events.



All scenarios are retrospective analyses or controlled training activities. No new unauthorized changes or malicious execution are required.



\## 10. SOC Investigation Report Template



\*\*Case ID:\*\*  

\*\*Date and time:\*\*  

\*\*Analyst:\*\*  

\*\*Affected system:\*\*  

\*\*Alert source:\*\*  

\*\*Event ID(s):\*\*  

\*\*Initial severity:\*\*  

\*\*Description of activity:\*\*  

\*\*Accounts involved:\*\*  

\*\*Supporting evidence:\*\*  

\*\*Investigation steps:\*\*  

\*\*Findings:\*\*  

\*\*Analyst disposition:\*\*  

\*\*Escalation required:\*\*  

\*\*Recommended actions:\*\*  

\*\*Evidence SHA-256:\*\*  

\*\*Closure summary:\*\*  



\## 11. Limitations



This playbook was developed for a simulated enterprise cybersecurity environment.



The procedures are educational and have not been validated against a production SOC's staffing, notification requirements, or response authority.



The source investigations include authorized laboratory activity and synthetic findings. They do not establish actual unauthorized compromise.



\## 12. Conclusion



Investigation 017 extends the Enterprise Cybersecurity Operations Lab from event collection and automated detection into structured SOC alert triage and incident-response decision-making.



The playbooks demonstrate investigation planning, evidence analysis, risk prioritization, analyst disposition, and escalation criteria applicable to entry-level SOC and cybersecurity analyst workflows.

