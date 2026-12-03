# Enterprise Cybersecurity Operations Lab
## SOC Detection Engineering Report

**Lab environment:** Windows Server 2025, Active Directory, Microsoft Sysmon, Windows PowerShell  
**Domain:** corp.example.test  
**Domain controller:** DC01  
**Project status:** Detection engineering and automated testing completed through Investigation 014

### 1. Executive Summary

This project demonstrates security monitoring, event correlation, detection development, and automated testing within an isolated Windows Server enterprise cybersecurity lab.

The lab uses Sysmon Event ID 1 and PowerShell Event ID 4104 to investigate process execution, identify potentially suspicious PowerShell behavior, and correlate activity across multiple event sources.

Reusable PowerShell scripts were developed to detect encoded commands and other command-line indicators, generate CSV investigation reports, and assign illustrative risk scores.

Five automated test scenarios passed successfully.

### 2. Security Monitoring Architecture

**Primary components:**
- Windows Server 2025 domain controller (DC01)
- Active Directory domain: corp.example.test
- Microsoft Sysmon process creation monitoring
- PowerShell Script Block Logging
- Windows Event Viewer
- PowerShell detection and reporting scripts

**Primary event sources:**
- Sysmon Event ID 1: Process Creation
- PowerShell Event ID 4104: Script Block Logging
- Windows Security Event IDs 4720 and 4728: Account and group modifications
- Microsoft Defender Event IDs 1116 and 1117: Threat detection and remediation

### 3. Detection Engineering

**Investigation 008 — Encoded PowerShell Detection**

Developed a PowerShell script to identify encoded PowerShell execution through Sysmon process creation events. The script successfully detected one authorized test event and exported the finding to CSV.

**Investigation 009 — Script Block Logging**

Enabled and verified PowerShell Script Block Logging. Event ID 4104 captured the execution of a controlled administrative command.

**Investigation 010 — Event Correlation**

Manually correlated Sysmon process creation and PowerShell script block events using Process ID 3524, matching timestamps, and computer identity.

**Investigation 011 — Automated Event Correlation**

Developed a reusable PowerShell script to correlate Sysmon and PowerShell events and export matching records. One correlation was successfully identified.

**Investigation 012 — Multi-Indicator PowerShell Detection**

Developed a detection script that identified three events:
- Two execution policy bypass indicators
- One encoded PowerShell command indicator

All three events were reviewed and classified as authorized lab activity.

**Investigation 013 — Risk-Based Detection Scoring**

Implemented illustrative severity scores for encoded commands, execution policy bypasses, hidden PowerShell windows, and dynamic command execution.

Validated a synthetic event combining three indicators, producing a score of 80 and a High severity classification.

**Investigation 014 — Automated Detection Testing**

Developed a PowerShell test harness with five synthetic scenarios.

**Results:** 5 tests passed, 0 failed.

### 4. Findings and Security Assessment

The monitoring and detection scripts successfully identified the controlled test activities.

The investigations demonstrated that potentially suspicious execution indicators require context and analyst review before being classified as security incidents.

No unauthorized activity was established in the reviewed test scenarios.

### 5. Evidence Integrity

Investigation reports and selected Windows event logs were exported for analysis.

SHA-256 hashes were calculated to establish integrity reference values.

**Investigation 014 test report SHA-256:**

`d79571c0db47f86584bc074f42c8f5c419e63d4e4461e4c67f92bc395c7dc424`

### 6. Limitations

The environment is an isolated training lab rather than a production enterprise network.

Risk scores are illustrative and have not been validated against a representative dataset of real-world attacks and benign activity.

Event correlation relies on available telemetry, process identifiers, host identity, and timing. Additional validation would be required for broader production use.

Automated tests validate the defined scoring cases but do not measure detection precision or recall.

### 7. Future Improvements

- Expand detection coverage and automated regression testing.
- Add log collection and centralized SIEM analysis.
- Develop rules for privileged account abuse and suspicious authentication.
- Incorporate MITRE ATT&CK mappings where supported by the detection behavior.
- Document investigation procedures and response playbooks.
- Introduce a dedicated Windows client endpoint for safer simulations.

### 8. Conclusion

The Enterprise Cybersecurity Operations Lab demonstrates foundational SOC analyst and detection engineering skills, including Windows security monitoring, Sysmon telemetry collection, PowerShell Script Block Logging, multi-source event correlation, PowerShell automation, evidence preservation, and risk-based detection testing.

The project provides reproducible technical evidence suitable for a cybersecurity portfolio.