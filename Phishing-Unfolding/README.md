
# TryHackMe SOC Simulator – Phishing Unfolding

## Lab Overview

| Field | Details |
|---|---|
| Platform | TryHackMe |
| Scenario | Phishing Unfolding |
| Category | SOC / Blue Team |
| Difficulty | [Difficulty] |
| Focus | Alert Triage, SIEM Investigation, Phishing Analysis, Incident Response |
| Status | Completed |

## Scenario Description

The Phishing Unfolding scenario simulates a real-world Security Operations Center (SOC) environment where analysts investigate security alerts generated during an ongoing phishing campaign.

The objective is to investigate alerts, analyze relevant security events, identify malicious indicators, correlate related activities, classify alerts, and determine whether escalation and remediation are required.

## Investigation Objectives

- Perform initial alert triage.
- Investigate security events using the SIEM.
- Analyze network and host-based indicators.
- Identify affected users, systems, and assets.
- Correlate events to reconstruct the attack timeline.
- Validate suspicious indicators using TryDetectThis.
- Classify alerts as True Positive (TP) or False Positive (FP).
- Determine escalation requirements.
- Document findings and recommend remediation.

# Overall Scenario Findings – Phishing Unfolding

## Investigation Summary

| Metric | Result |
|---|---|
| Total Alerts Investigated | At least 16 alert IDs referenced in the available investigation notes |
| True Positives | 14 confirmed TP classifications documented (Alerts 1020, 1022–1024, and 1025–1034) |
| False Positives | Not established from the available investigation records |
| Alerts Escalated | 14 confirmed escalation decisions documented |
| Alerts Closed | 0 confirmed closures in the documented reports; investigations remain pending |

*Note: These figures reflect the alert records available in the investigation notes, not necessarily the complete SOC Simulator scenario. Alerts 1005 and 1016 were also referenced, but their final classifications and resolution states are not established here.*

## Attack Chain Overview

The **Phishing Unfolding** scenario involved investigating suspicious activity across a simulated corporate environment. The investigation connected suspicious email activity with subsequent endpoint and process events, eventually revealing a likely attempt to collect sensitive information and transfer it outside the environment.

The documented activity on host `win-3450`, associated with user `michael.ascot`, revealed the following progression:

1. **Initial suspicious file activity – Alert 1020:** Sysmon Event ID 11 recorded PowerShell-related file creation in the user's Downloads directory. The file was associated with PowerView, a tool commonly used for Active Directory reconnaissance. Its origin and exact filename require verification.

2. **Network reconnaissance and share access – Alert 1022:** PowerShell launched `net.exe` to map the network share `\\FILESRV-01\SSF-FinancialRecords` to drive Z:. This raised concerns about unauthorized access to sensitive financial records.

3. **File collection and staging – Alert 1023:** PowerShell launched `Robocopy.exe` with the `/E` option to recursively copy content from the mapped drive into `C:\Users\michael.ascot\downloads\exfiltration\`. This indicated possible collection and local staging of sensitive information.

4. **Network drive disconnection – Alert 1024:** PowerShell launched `net.exe` to disconnect drive Z:. In the context of the preceding share access and copying activity, this was treated as part of the suspicious sequence.

5. **Suspected DNS-based data exfiltration – Alerts 1025–1034:** Multiple instances of `nslookup.exe` were launched by the same PowerShell parent process, PID `3728`. The commands queried different encoded-looking subdomains of `haz4rdw4re.io`.

6. **Encoded-looking DNS query data:** Several labels, including `UEsDB...`, `U3VtbWFyeS...`, `AFBLAw...`, and `VEhNez...`, resembled Base64-encoded content. Their appearance, combined with repeated DNS queries and the earlier staging activity, supported the hypothesis of DNS tunneling or data exfiltration.

The overall suspected attack progression was:

**Suspicious file activity → PowerShell execution → Network reconnaissance and share access → File collection → Local staging → DNS-based data transfer attempt**

The correlation between these events suggests a coordinated attack chain rather than isolated suspicious process executions. However, successful external receipt of the suspected data has not been independently confirmed from the available process-creation evidence.

## Key Indicators of Compromise

| IOC Type | Indicator | Associated Alert |
|---|---|---|
| Domain | `haz4rdw4re.io` | 1025–1034 |
| File / Tool | PowerView-related PowerShell file | 1020 |
| Process | `powershell.exe` (PID `3728`) | 1022–1034 |
| Process | `nslookup.exe` | 1025–1034 |
| Process | `Robocopy.exe` | 1023 |
| Process | `net.exe` | 1022, 1024 |
| Network Share | `\\FILESRV-01\SSF-FinancialRecords` | 1022–1024 |
| Network Drive | `Z:` | 1022–1024 |
| Directory | `C:\Users\michael.ascot\downloads\exfiltration\` | 1023, 1025–1032 (associated activity) |
| DNS Query Label | `UEsDBBQAAAAIANigLlfVU3cDIgAAAI...` | 1025 |
| DNS Query Label | `8AAAAbAAAAQ2xpZW50UG9ydGZvbGlv...` | 1026 |
| DNS Query Label | `U3VtbWFyeS54bHN4c87JTM0rCcgvKk...` | 1027 |
| DNS Query Label | `nLz8nMDy7NzU0sqtSryCmu4OVyprsk...` | 1028 |
| DNS Query Label | `AFBLAwQUAAAACAC9oC5XHhlO5R8AAA...` | 1029 |
| DNS Query Label | `AdAAAAHQAAAEludmVzdG9yUHJlc2Vu...` | 1030 |
| DNS Query Label | `dGF0aW9uMjAyMy5wcHR...` | 1031 |
| DNS Query Label | `8KKEotTs0rSSzJzM8zMjAy1isoKKkA...` | 1032 |
| DNS Query Label | `VEhNezE0OTczMjFmNGY2ZjA1OWE1Mm...` | 1033 |
| DNS Query Label | `RmYjEyNGZiMTY1NjZlfQ==...` | 1034 |
| IP Address | Not provided | Not established |
| URL | Not provided | Not established |
| File Hash | Not provided | Not established |

*The DNS labels are recorded as supplied or in abbreviated form. Their complete contents and encoded payloads have not been independently validated. Domain reputation and external threat-intelligence verdicts were not provided.*

## Key Takeaways

- Improved understanding of SOC alert triage procedures and severity assessment.
- Practiced SIEM investigation using Sysmon process-creation and file-creation events.
- Learned to correlate suspicious process relationships across multiple alerts.
- Practiced identifying suspicious PowerShell activity and potentially unauthorized use of legitimate Windows utilities.
- Understood how network-share access and recursive file-copy operations can indicate possible data collection and staging.
- Learned to recognize encoded-looking DNS query patterns and investigate suspected DNS-based exfiltration.
- Practiced identifying and documenting indicators of compromise, including domains, processes, file paths, and command-line arguments.
- Understood the importance of distinguishing confirmed telemetry from investigative hypotheses.
- Evaluated incident escalation, endpoint containment, evidence preservation, and remediation requirements.
- Practiced documenting investigations using structured SOC case reports and MITRE ATT&CK mappings.

## Conclusion

The **Phishing Unfolding** scenario provided practical experience investigating suspicious security alerts within a simulated corporate SOC environment.

Through alert triage, Sysmon analysis, SIEM investigation, IOC identification, and event correlation, the investigation uncovered a suspicious sequence involving PowerShell activity, possible Active Directory reconnaissance, access to a sensitive financial records share, local file staging, and repeated DNS queries to `haz4rdw4re.io`.

The correlation of Alerts 1020 and 1022–1034 demonstrated how seemingly separate endpoint events can reveal a broader attack chain. The repeated DNS queries containing encoded-looking labels raised significant concerns about attempted data exfiltration.

The investigation also highlighted the importance of evidence-based classification: process creation and suspicious DNS query arguments provide strong indicators of malicious activity, but additional DNS, network, and file-access evidence is necessary to confirm successful data transfer and determine the full extent of exposure.

Overall, this lab strengthened practical SOC investigation skills, particularly in alert triage, process analysis, SIEM event correlation, IOC analysis, incident escalation, and structured security documentation.