# Alert 1006 – Suspicious Parent Child Relationship

### 1. Alert Overview

| Field | Details |
|---|---|
| ID | 1006 |
| Alert Rule | Suspicious Parent Child Relationship |
| Severity | Low |
| Type | Process |
| Date | Dec 3rd 2026 at 06:33 |
| Description | A suspicious process with an uncommon parent-child relationship was detected in your environment. |
| datasource | sysmon |
| timestamp | 12/03/2026 06:31:41.923 |
| event.code | 1 |
| host.name | win-3450 |
| process.name | rdpclip.exe |
| process.pid | 3587 |
| process.parent.pid | 3855 |
| process.parent.name | svchost.exe |
| process.command_line | rdpclip |
| process.working_directory | C:\Windows\system32\ |
| event.action | Process Create (rule: ProcessCreate) |

### 2. Alert Description

The alert was generated after Sysmon Event ID 1 detected a process creation event involving an uncommon parent-child relationship.

The event shows that `rdpclip.exe` was launched by `svchost.exe` on host `win-3450`.

`rdpclip.exe` is a legitimate Windows Remote Desktop Clipboard process responsible for clipboard synchronization between an RDP session and the local system.

Although the parent-child relationship triggered the detection rule, the process name, command line, and working directory are consistent with legitimate Windows Remote Desktop functionality.

Further investigation is required to verify the process path, executable signature, parent process details, and surrounding activity.

### 3. Initial Triage

**Initial Observations:**

- Sysmon Event ID 1 recorded a process creation event.
- The affected host was `win-3450`.
- The process was `rdpclip.exe`, with PID `3587`.
- The parent process was `svchost.exe`, with PID `3855`.
- The command line was simply `rdpclip`, without suspicious arguments.
- The working directory was `C:\Windows\system32\`.
- No unusual executable path or malicious command-line argument was present in the supplied event.
- The activity is consistent with legitimate Windows Remote Desktop clipboard functionality.

**Entities Identified:**

| Entity Type | Value | Description |
|---|---|---|
| Hostname | `win-3450` | Host where the process was created |
| Process | `rdpclip.exe` | Windows Remote Desktop Clipboard process |
| Process PID | `3587` | Process identifier |
| Parent Process | `svchost.exe` | Windows Service Host process |
| Parent PID | `3855` | Parent process identifier |
| Command Line | `rdpclip` | Process execution command |
| Working Directory | `C:\Windows\system32\` | Windows System32 directory |

### 4. SIEM Investigation

**Investigation Objective:**

The objective was to investigate the unusual parent-child relationship and determine whether `rdpclip.exe` was launched as part of legitimate Windows Remote Desktop activity or through suspicious process execution.

The investigation focused on:

- Identifying the process creation event and its associated parent process.
- Verifying the process name, PID, command line, and working directory.
- Checking for additional suspicious process activity on the affected host.
- Determining whether the process execution was consistent with normal Windows functionality.

**Queries Executed:**

*Suggested SIEM queries based on the supplied Sysmon event. These should be run before being recorded as executed.*

**4.1 Search for the Process Creation Event**

```spl
index=* event.code=1 host.name="win-3450" process.name="rdpclip.exe"
```

**Query Explanation:**

Searches for Sysmon process creation events involving `rdpclip.exe` on the affected host.

**4.2 Search for the Parent Process**

```spl
index=* host.name="win-3450" process.parent.name="svchost.exe"
```

**Query Explanation:**

Identifies processes launched by `svchost.exe` on the affected host to determine whether the parent process created other unusual child processes.

**4.3 Search for the Process PID**

```spl
index=* host.name="win-3450" process.pid=3587
```

**Query Explanation:**

Searches for events associated with PID `3587` to identify additional activity related to the `rdpclip.exe` process.

**4.4 Search for Related Remote Desktop Activity**

```spl
index=* host.name="win-3450" ("rdpclip.exe" OR "Remote Desktop")
```

**Query Explanation:**

Searches for related Remote Desktop activity and helps correlate the process creation event with other available endpoint telemetry.

**Findings:**

- A process creation event involving `rdpclip.exe` was identified.
- The process was launched by `svchost.exe`.
- The executable's reported working directory was the legitimate Windows System32 directory.
- The command line contained no suspicious arguments.
- No additional evidence of malicious process execution was provided.
- The supplied event is consistent with legitimate Windows/RDP functionality.

**Relevant Log Events:**

| Timestamp | Event Type | Source | Destination | Description |
|---|---|---|---|---|
| 12/03/2026 06:31:41.923 | Sysmon Event ID 1 – Process Create | `svchost.exe` (PID 3855) | `rdpclip.exe` (PID 3587) | Process creation detected on `win-3450` |
| 12/03/2026 06:33 | Security Alert | Process Monitoring | SOC | Alert 1006 generated for suspicious parent-child relationship |

### 5. IOC Analysis

**Indicators Identified:**

| Indicator Type | Indicator | Analysis / Reputation |
|---|---|---|
| IP Address | Not provided | No IP address available in the supplied event |
| Domain | Not provided | No external domain identified |
| URL | Not provided | No URL identified |
| File Name | `rdpclip.exe` | Legitimate Windows Remote Desktop Clipboard process |
| Parent Process | `svchost.exe` | Legitimate Windows Service Host process |
| File Path | `C:\Windows\system32\` | Standard Windows system directory |
| File Hash | Not available | Requires hash collection for verification |

**TryDetectThis Analysis:**

- Indicator: `rdpclip.exe`
- Threat Score: Not available
- Verdict: Not independently verified
- Additional Details: The process name and reported working directory are consistent with the legitimate Windows Remote Desktop Clipboard component.

- Indicator: `svchost.exe`
- Threat Score: Not available
- Verdict: Not independently verified
- Additional Details: `svchost.exe` is a legitimate Windows process that hosts system services. Its specific service association should be verified if further investigation is required.

**IOC Analysis Summary:**

The process `rdpclip.exe` is a legitimate Windows component responsible for clipboard synchronization during Remote Desktop sessions.

The reported working directory, `C:\Windows\system32\`, is consistent with the expected Windows system location. The command line also contains no unusual arguments.

The parent process, `svchost.exe`, is a legitimate Windows Service Host process. However, the supplied event does not identify which service instance or service configuration was associated with PID `3855`.

No malicious file, external IP address, suspicious URL, or unusual execution argument was identified in the supplied event.

Based on the available evidence, the process activity is most consistent with legitimate Windows/RDP behavior. File signature, hash, and parent service verification would provide additional confidence.

### 6. Attack Timeline

| Time | Event | Description |
|---|---|---|
| 12/03/2026 06:31:41.923 | Process Creation | `svchost.exe` (PID 3855) launched `rdpclip.exe` (PID 3587). |
| 12/03/2026 06:31:41.923 | Sysmon Event | Sysmon Event ID 1 recorded the process creation on `win-3450`. |
| 12/03/2026 06:33 | Alert Generated | Alert 1006 triggered due to the uncommon parent-child relationship. |
| Pending | Additional Verification | Process signature, hash, and parent service association can be verified if required. |

**Timeline Observation:**

The process creation event occurred shortly before the alert was generated. The available telemetry shows a Windows Remote Desktop Clipboard process launched by `svchost.exe`.

No additional suspicious activity was provided to indicate malicious execution or endpoint compromise.

### 7. Investigation Findings

**Summary of Findings:**

The investigation identified a process creation event on host `win-3450`, where `svchost.exe` with PID `3855` launched `rdpclip.exe` with PID `3587`.

The process `rdpclip.exe` is a legitimate Windows Remote Desktop Clipboard component responsible for synchronizing clipboard data between a Remote Desktop session and the local system.

The following observations support legitimate activity:

1. The process name is associated with a standard Windows component.
2. The reported working directory is `C:\Windows\system32\`.
3. The command line contains only `rdpclip`, without suspicious arguments.
4. The parent process is the legitimate Windows Service Host process.
5. No unusual executable path, suspicious command-line arguments, or malicious follow-up activity was identified in the supplied event.

The alert appears to have been triggered because the detection rule identified the `svchost.exe` → `rdpclip.exe` relationship as uncommon.

Based on the available evidence, the activity is most consistent with normal Windows Remote Desktop functionality rather than malicious process execution.

**Affected Entities:**

- User: Not identified
- Host: `win-3450`
- Department: Not established
- IP Address: Not provided
- Process: `rdpclip.exe`
- Process PID: `3587`
- Parent Process: `svchost.exe`
- Parent PID: `3855`
- Working Directory: `C:\Windows\system32\`

**Attacker's Objectives:**

No confirmed attacker activity or malicious objective was identified.

The process behavior does not establish an attack. If the process were found to be masquerading or launched through a compromised service, possible objectives could include:

- Abusing legitimate Windows processes to evade detection.
- Accessing clipboard data during a Remote Desktop session.
- Using a compromised endpoint as a foothold for further activity.

These are hypothetical possibilities, not confirmed findings in this investigation.

### 7.1 Investigation Conclusion

The investigation determined that Alert 1006 was triggered by the creation of `rdpclip.exe` on host `win-3450`, with `svchost.exe` as its parent process.

The process name, command line, and reported working directory are consistent with the legitimate Windows Remote Desktop Clipboard component.

No suspicious command-line arguments, unusual executable paths, or additional indicators of malicious activity were identified in the supplied event.

The parent-child relationship alone is insufficient to establish malicious activity.

**Final Investigation Verdict:** False Positive (FP).

**Escalation Decision:** Not Required based on the available evidence.

### 8. Alert Classification

**Classification:** FALSE POSITIVE (FP)

**Reason for Classification:**

The alert is classified as a False Positive because the observed process execution is consistent with legitimate Windows Remote Desktop functionality.

- **Legitimate Windows process:** `rdpclip.exe` is a standard Windows component responsible for Remote Desktop clipboard synchronization.
- **Expected system directory:** The reported working directory is `C:\Windows\system32\`, consistent with the normal Windows system location.
- **Normal command line:** The command line contains only `rdpclip`, with no suspicious arguments or encoded commands.
- **Legitimate parent process:** `svchost.exe` is a standard Windows Service Host process.
- **No additional malicious indicators:** The supplied event contains no evidence of suspicious child processes, malicious payload execution, or unauthorized activity.

The detection rule flagged the parent-child relationship as uncommon, but the available evidence does not indicate malicious process execution.

### 9. Escalation Decision

**Escalation Required:** NO

**Reason:**

Escalation is not required based on the available evidence.

- The process is associated with legitimate Windows Remote Desktop functionality.
- The reported working directory is consistent with the standard Windows System32 directory.
- No suspicious command-line arguments were identified.
- No evidence of unauthorized access, malware execution, or endpoint compromise was provided.
- The alert appears to have been triggered by an uncommon process relationship rather than confirmed malicious behavior.

The alert can be resolved as a False Positive based on the available evidence, with additional process verification recommended if required by the investigation procedure.

### 10. Recommended Remediation Actions

- No immediate containment or remediation is required based on the supplied evidence.
- Verify the digital signature of `rdpclip.exe` to confirm that it is signed by Microsoft.
- Calculate the SHA-256 hash and compare it with a trusted Windows binary reference.
- Verify that the executable is actually located in `C:\Windows\System32\`.
- Investigate the service hosted by `svchost.exe` with PID `3855` if the parent-child relationship requires further validation.
- Review surrounding Sysmon events for unusual child processes or suspicious follow-up activity.
- Monitor Remote Desktop activity for unexpected clipboard access or unusual session behavior.
- Consider tuning the detection rule to reduce false positives involving legitimate Windows Remote Desktop processes.

### 11. MITRE ATT&CK Mapping

| Tactic | Technique ID | Technique Name | Relevance |
|---|---|---|---|
| None confirmed | N/A | No confirmed ATT&CK technique | The observed process creation is consistent with legitimate Windows/RDP activity, and no malicious behavior was established. |

### 12. Final Case Report

**Time of Activity:**

08/12/2026 17:54:18.766

Primary Sysmon event: 12/03/2026 06:31:41.923

Alert generated: 12/03/2026 06:33

**List of Affected Entities:**

- Host: `win-3450`
- Process: `rdpclip.exe`
- Process PID: `3587`
- Parent Process: `svchost.exe`
- Parent PID: `3855`
- Command Line: `rdpclip`
- Process Working Directory: `C:\Windows\system32\`
- Event Code: `1`
- Event Action: Process Create

**Reason for Classification:**

The alert was triggered by an uncommon parent-child relationship involving `svchost.exe` and `rdpclip.exe`.

However, `rdpclip.exe` is a legitimate Windows Remote Desktop Clipboard process. Its reported working directory and command line are consistent with normal Windows functionality.

No suspicious execution arguments, unusual file paths, or additional indicators of malicious activity were identified in the supplied event.

Therefore, the activity is classified as a False Positive based on the available evidence.

**Reason for Escalation:**

Escalation is not required because no confirmed malicious activity, unauthorized access, or endpoint compromise was identified.

The observed process execution is consistent with legitimate Windows/RDP functionality, and the alert appears to have been triggered by a detection-rule anomaly.

**Recommended Remediation Actions:**

- Verify the Microsoft digital signature of `rdpclip.exe`.
- Validate the executable path and SHA-256 hash.
- Verify the service association of parent process `svchost.exe`.
- Review surrounding process events for suspicious activity.
- Monitor Remote Desktop sessions if unusual clipboard behavior is reported.
- Tune the detection rule to account for legitimate Windows process relationships.

**List of Attack Indicators:**

- IP Addresses: None identified
- Domains: None identified
- URLs: None identified
- File Names: `rdpclip.exe`
- File Paths: `C:\Windows\system32\`
- Parent Process: `svchost.exe`
- File Hashes: Not available
- Suspicious Command-Line Arguments: None identified

### 13. Alert Resolution

| Field | Result |
|---|---|
| Final Classification | FP |
| Escalation | No |
| Case Report Submitted | Yes |
| Alert Closed | Yes – After investigation and documentation |

**Investigation Conclusion:**

The investigation confirmed that Alert 1006 involved the creation of `rdpclip.exe` on host `win-3450`, launched by `svchost.exe`.

`rdpclip.exe` is a legitimate Windows Remote Desktop Clipboard process, and the reported working directory and command line are consistent with normal Windows functionality.

Although the detection rule identified the parent-child relationship as uncommon, no additional evidence of malicious execution, unauthorized access, or endpoint compromise was found in the supplied event.

The alert is classified as a **False Positive (FP)**, and escalation is not required.

**Final Verdict:** False Positive – Legitimate Windows Remote Desktop Clipboard process activity.

**Final Status:** Resolved – No immediate remediation required.

---

<!-- End of reusable alert template -->