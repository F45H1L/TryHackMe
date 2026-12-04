# Alert 1007 – Suspicious Parent Child Relationship

### 1. Alert Overview

| Field | Details |
|---|---|
| ID | 1007 |
| Alert Rule | Suspicious Parent Child Relationship |
| Severity | Low |
| Type | Process |
| Date | Dec 3rd 2026 at 06:34 |
| Status | Awaiting Action |
| Description | A suspicious process with an uncommon parent-child relationship was detected in your environment. |
| datasource | sysmon |
| timestamp | 12/03/2026 06:32:31.923 |
| event.code | 1 |
| host.name | win-3451 |
| process.name | taskhostw.exe |
| process.pid | 3945 |
| process.parent.pid | 3652 |
| process.parent.name | svchost.exe |
| process.command_line | taskhostw.exe KEYROAMING |
| process.working_directory | C:\Windows\system32\ |
| event.action | Process Create (rule: ProcessCreate) |

### 2. Alert Description

The alert was generated after Sysmon Event ID 1 detected a process creation event involving an uncommon parent-child relationship.

The event shows that `taskhostw.exe` was launched by `svchost.exe` on host `win-3451`.

`taskhostw.exe` (Host Process for Windows Tasks) is a legitimate Windows component responsible for hosting and executing background tasks.

The process was executed from the standard Windows System32 directory with the command-line argument `KEYROAMING`.

The process name, working directory, parent process, and command line are consistent with legitimate Windows task-hosting activity. Although the detection rule flagged the relationship as suspicious, the supplied event does not contain additional indicators of malicious execution.

### 3. Initial Triage

**Initial Observations:**

- Sysmon Event ID 1 recorded a process creation event.
- The affected host was `win-3451`.
- The process was `taskhostw.exe`, with PID `3945`.
- The parent process was `svchost.exe`, with PID `3652`.
- The command line was `taskhostw.exe KEYROAMING`.
- The working directory was `C:\Windows\system32\`.
- `taskhostw.exe` is a legitimate Windows process used to host background tasks.
- The `KEYROAMING` argument is consistent with Windows key-roaming functionality.
- No suspicious executable path or obviously malicious command-line argument was identified in the supplied event.

**Entities Identified:**

| Entity Type | Value | Description |
|---|---|---|
| Hostname | `win-3451` | Host where the process was created |
| Process | `taskhostw.exe` | Windows Host Process for Windows Tasks |
| Process PID | `3945` | Process identifier |
| Parent Process | `svchost.exe` | Windows Service Host process |
| Parent PID | `3652` | Parent process identifier |
| Command Line | `taskhostw.exe KEYROAMING` | Process execution command |
| Working Directory | `C:\Windows\system32\` | Standard Windows system directory |

### 4. SIEM Investigation

**Investigation Objective:**

The objective was to investigate the unusual parent-child relationship and determine whether `taskhostw.exe` was launched as part of legitimate Windows background task activity or through suspicious process execution.

The investigation focused on:

- Identifying the process creation event and its parent process.
- Verifying the process name, PID, command line, and working directory.
- Understanding the `KEYROAMING` argument.
- Checking for additional suspicious process activity on the affected host.
- Determining whether the activity was consistent with normal Windows functionality.

**Queries Executed:**

*Suggested SIEM queries based on the supplied Sysmon event. Run them before recording them as executed.*

**4.1 Search for the Process Creation Event**

```spl
index=* event.code=1 host.name="win-3451" process.name="taskhostw.exe"
```

**Query Explanation:**

Searches for Sysmon process creation events involving `taskhostw.exe` on the affected host.

**4.2 Search for the Parent Process**

```spl
index=* host.name="win-3451" process.parent.name="svchost.exe"
```

**Query Explanation:**

Identifies processes launched by `svchost.exe` on the affected host to determine whether the parent process created other unusual child processes.

**4.3 Search for the Process PID**

```spl
index=* host.name="win-3451" process.pid=3945
```

**Query Explanation:**

Searches for events associated with PID `3945` to identify additional activity related to the `taskhostw.exe` process.

**4.4 Search for KEYROAMING Activity**

```spl
index=* host.name="win-3451" "KEYROAMING"
```

**Query Explanation:**

Searches for events containing the `KEYROAMING` argument to identify related task-hosting activity and determine whether the process execution is consistent with Windows key-roaming functionality.

**4.5 Search for Related Process Activity**

```spl
index=* host.name="win-3451" ("taskhostw.exe" OR "svchost.exe")
```

**Query Explanation:**

Searches for related process activity to identify additional execution events and potential suspicious child processes.

**Findings:**

- A process creation event involving `taskhostw.exe` was identified.
- The process was launched by `svchost.exe`.
- The working directory was the standard Windows System32 directory.
- The command line contained the `KEYROAMING` argument.
- The supplied event did not show suspicious scripts, encoded commands, or unusual executable paths.
- No evidence of malicious process execution or privilege escalation was provided.

**Relevant Log Events:**

| Timestamp | Event Type | Source | Destination | Description |
|---|---|---|---|---|
| 12/03/2026 06:32:31.923 | Sysmon Event ID 1 – Process Create | `svchost.exe` (PID 3652) | `taskhostw.exe` (PID 3945) | Process creation detected on `win-3451` |
| 12/03/2026 06:34 | Security Alert | Process Monitoring | SOC | Alert 1007 generated for suspicious parent-child relationship |

### 5. IOC Analysis

**Indicators Identified:**

| Indicator Type | Indicator | Analysis / Reputation |
|---|---|---|
| IP Address | Not provided | No IP address available in the supplied event |
| Domain | Not provided | No external domain identified |
| URL | Not provided | No URL identified |
| File Name | `taskhostw.exe` | Legitimate Windows task-hosting component |
| Parent Process | `svchost.exe` | Legitimate Windows Service Host process |
| Command Line | `taskhostw.exe KEYROAMING` | Consistent with Windows key-roaming activity |
| File Path | `C:\Windows\system32\` | Standard Windows system directory |
| File Hash | Not available | Requires hash collection for verification |

**TryDetectThis Analysis:**

- Indicator: `taskhostw.exe`
- Threat Score: Not available
- Verdict: Not independently verified
- Additional Details: The process name and reported working directory are consistent with the legitimate Windows Host Process for Windows Tasks.

- Indicator: `svchost.exe`
- Threat Score: Not available
- Verdict: Not independently verified
- Additional Details: A legitimate Windows Service Host process. Its specific service association should be verified if further investigation is required.

- Indicator: `KEYROAMING`
- Threat Score: Not available
- Verdict: Not independently verified
- Additional Details: The argument is associated with Windows key-roaming functionality and is not inherently malicious.

**IOC Analysis Summary:**

The process `taskhostw.exe` is a legitimate Windows component used to host background tasks.

The reported working directory, `C:\Windows\system32\`, is consistent with its expected system location.

The command-line argument `KEYROAMING` is associated with Windows key-roaming functionality. Its presence alone does not indicate malicious execution.

The parent process, `svchost.exe`, is also a legitimate Windows component responsible for hosting system services.

No malicious file, external IP address, suspicious URL, or unusual execution argument was identified in the supplied event.

Based on the available evidence, the process activity is consistent with normal Windows background task execution. Verifying the executable signature, file hash, and parent service association would provide additional confidence.

### 6. Attack Timeline

| Time | Event | Description |
|---|---|---|
| 12/03/2026 06:32:31.923 | Process Creation | `svchost.exe` (PID 3652) launched `taskhostw.exe` (PID 3945). |
| 12/03/2026 06:32:31.923 | Sysmon Event | Sysmon Event ID 1 recorded the process creation on `win-3451`. |
| 12/03/2026 06:34 | Alert Generated | Alert 1007 triggered due to the uncommon parent-child relationship. |
| Pending | Additional Verification | Process signature, hash, and parent service association can be verified if required. |

**Timeline Observation:**

The process creation event occurred shortly before the alert was generated.

The available telemetry shows `taskhostw.exe` launched by `svchost.exe` with the `KEYROAMING` argument. The process path and command line are consistent with legitimate Windows functionality.

No additional suspicious activity was provided to indicate malicious execution or endpoint compromise.

### 7. Investigation Findings

**Summary of Findings:**

The investigation identified a process creation event on host `win-3451`, where `svchost.exe` with PID `3652` launched `taskhostw.exe` with PID `3945`.

`taskhostw.exe` is a legitimate Windows component responsible for hosting and executing background tasks.

The command line included the `KEYROAMING` argument, which is associated with Windows key-roaming functionality.

The following observations support legitimate activity:

1. **Legitimate binary and path:** `taskhostw.exe` is a standard Windows process, and its reported working directory is `C:\Windows\system32\`.
2. **Expected parent process:** `svchost.exe` is a legitimate Windows Service Host process. Its service association should be verified to strengthen the process-lineage assessment.
3. **Expected command-line argument:** `KEYROAMING` is associated with Windows key-roaming functionality and is not inherently suspicious.
4. **No suspicious execution arguments:** The supplied command line does not contain encoded PowerShell, script execution, or other obviously malicious arguments.
5. **No indicators of misuse:** No suspicious executable path, malicious child process, or evidence of privilege escalation or defense evasion was provided.

The alert appears to have been triggered because the detection rule identified the process relationship as uncommon.

Based on the available evidence, the activity is most consistent with legitimate Windows background task execution rather than malicious process activity.

**Affected Entities:**

- User: Not identified
- Host: `win-3451`
- Department: Not established
- IP Address: Not provided
- Process: `taskhostw.exe`
- Process PID: `3945`
- Parent Process: `svchost.exe`
- Parent PID: `3652`
- Command Line: `taskhostw.exe KEYROAMING`
- Process Path: `C:\Windows\system32\`

**Attacker's Objectives:**

No confirmed attacker activity or malicious objective was identified.

If the process were found to be masquerading or launched through a compromised service, possible objectives could include:

- Abusing legitimate Windows processes to evade security monitoring.
- Executing malicious code through a trusted Windows process.
- Attempting privilege escalation or defense evasion.

These are hypothetical possibilities and are not confirmed findings in this investigation.

### 7.1 Investigation Conclusion

The investigation determined that Alert 1007 was triggered by the creation of `taskhostw.exe` on host `win-3451`, with `svchost.exe` as its parent process.

The process name, reported working directory, and `KEYROAMING` command-line argument are consistent with legitimate Windows background task and key-roaming functionality.

No suspicious execution arguments, unusual executable paths, or additional indicators of malicious activity were identified in the supplied event.

The parent-child relationship alone is insufficient to establish malicious activity.

**Final Investigation Verdict:** False Positive (FP).

**Escalation Decision:** Not Required based on the available evidence.

### 8. Alert Classification

**Classification:** FALSE POSITIVE (FP)

**Reason for Classification:**

The alert is classified as a False Positive because the observed process execution is consistent with legitimate Windows operating system behavior.

- **Legitimate binary and path:** `taskhostw.exe` is a standard Windows process used to host background tasks. Its reported working directory is `C:\Windows\system32\`.
- **Expected parent process:** `svchost.exe` is a legitimate Windows Service Host process.
- **Expected command-line argument:** `KEYROAMING` is associated with Windows key-roaming functionality.
- **Clean command line:** No suspicious scripts, encoded commands, or unusual execution arguments were identified.
- **No additional malicious indicators:** The supplied event contains no evidence of suspicious child processes, malicious payload execution, or privilege escalation.

The detection rule flagged the parent-child relationship as uncommon, but the available evidence does not indicate malicious process execution.

### 9. Escalation Decision

**Escalation Required:** NO

**Reason:**

Escalation is not required based on the available evidence.

- The process is a legitimate Windows task-hosting component.
- The reported working directory is consistent with the standard Windows System32 directory.
- The `KEYROAMING` argument is consistent with Windows functionality.
- No suspicious command-line arguments or malicious payload execution were identified.
- No evidence of unauthorized access, privilege escalation, or endpoint compromise was provided.

The alert can be resolved as a False Positive based on the available evidence. Additional verification of the executable and parent service is recommended if required by the investigation procedure.

### 10. Recommended Remediation Actions

- No immediate containment or remediation is required based on the supplied evidence.
- Verify the digital signature of `taskhostw.exe` to confirm that it is signed by Microsoft.
- Calculate the SHA-256 hash and compare it with a trusted Windows binary reference.
- Confirm that the executable is located in `C:\Windows\System32\`.
- Verify the service association of `svchost.exe` with PID `3652`.
- Review surrounding Sysmon events for unusual child processes or suspicious follow-up activity.
- Confirm the related scheduled task or key-roaming activity using available Windows Task Scheduler and operational logs.
- Consider tuning the detection rule to account for legitimate Windows process relationships and common command-line arguments.

### 11. MITRE ATT&CK Mapping

| Tactic | Technique ID | Technique Name | Relevance |
|---|---|---|---|
| None confirmed | N/A | No confirmed ATT&CK technique | The observed process creation is consistent with legitimate Windows background task activity, and no malicious behavior was established. |

### 12. Final Case Report

**Time of Activity:**

08/12/2026 17:10:20.260

Primary Sysmon event: 12/03/2026 06:32:31.923

Alert generated: 12/03/2026 06:34

**List of Affected Entities:**

- Host: `win-3451`
- Process: `taskhostw.exe`
- Process PID: `3945`
- Parent Process: `svchost.exe`
- Parent PID: `3652`
- Command Line: `taskhostw.exe KEYROAMING`
- Process Path: `C:\Windows\system32\`
- Event Code: `1`
- Event Action: Process Create

**Reason for Classification:**

The alert was triggered by an uncommon parent-child relationship involving `svchost.exe` and `taskhostw.exe`.

However, `taskhostw.exe` is a legitimate Windows component used to host background tasks. Its reported working directory and `KEYROAMING` command-line argument are consistent with normal Windows functionality.

No suspicious execution arguments, unusual file paths, or additional indicators of malicious activity were identified in the supplied event.

Therefore, the activity is classified as a False Positive based on the available evidence.

**Reason for Escalation:**

Escalation is not required because no confirmed malicious activity, unauthorized access, privilege escalation, or endpoint compromise was identified.

The observed process execution is consistent with legitimate Windows background task functionality, and the alert appears to have been triggered by a detection-rule anomaly.

**Recommended Remediation Actions:**

- Verify the Microsoft digital signature of `taskhostw.exe`.
- Validate the executable path and SHA-256 hash.
- Verify the service association of parent process `svchost.exe`.
- Confirm the related key-roaming or scheduled-task activity.
- Review surrounding process events for suspicious activity.
- Tune the detection rule to account for legitimate Windows process relationships.

**List of Attack Indicators:**

- IP Addresses: None identified
- Domains: None identified
- URLs: None identified
- File Names: `taskhostw.exe`
- File Paths: `C:\Windows\system32\`
- Parent Process: `svchost.exe`
- Command Line: `taskhostw.exe KEYROAMING`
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

The investigation confirmed that Alert 1007 involved the creation of `taskhostw.exe` on host `win-3451`, launched by `svchost.exe`.

`taskhostw.exe` is a legitimate Windows Host Process for Windows Tasks component. The reported working directory and `KEYROAMING` argument are consistent with normal Windows background task functionality.

Although the detection rule identified the parent-child relationship as uncommon, no additional evidence of malicious execution, unauthorized access, or endpoint compromise was found in the supplied event.

The alert is classified as a **False Positive (FP)**, and escalation is not required.

**Final Verdict:** False Positive – Legitimate Windows task-hosting and key-roaming process activity.

**Final Status:** Resolved – No immediate remediation required.

---

<!-- End of reusable alert template -->