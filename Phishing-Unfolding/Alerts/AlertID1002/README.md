# Alert ID 1002

# Alert Investigations

## Alert 1002 – Suspicious Parent Child Relationship

### 1. Alert Overview

| Field | Details |
|---|---|
| ID | 1002 |
| Alert Rule | Suspicious Parent Child Relationship |
| Severity | Low |
| Type | Process |
| Date | Dec 3rd 2026 at 06:23 |
| Description | A suspicious process with an uncommon parent-child relationship was detected in your environment. |
| datasource | sysmon |
| timestamp | 12/03/2026 06:21:17.336 |
| event.code | 1 |
| host.name | win-3451 |
| process.name | taskhostw.exe |
| process.pid | 3585 |
| process.parent.pid | 3653 |
| process.parent.name | svchost.exe |
| process.command_line | taskhostw.exe KEYROAMING |
| process.working_directory | C:\Windows\system32\\ |
| event.action | Process Create (rule: ProcessCreate) |

### 2. Alert Description

A suspicious process with an uncommon parent-child relationship was detected on the Windows host `win-3451`.

The Sysmon Event ID 1 (Process Create) recorded the execution of `taskhostw.exe`, with `svchost.exe` identified as its parent process.

The process was launched with the command-line argument `KEYROAMING` from the Windows System32 directory.

The detection rule flagged this process relationship as potentially suspicious. Further investigation is required to determine whether the process execution represents legitimate Windows scheduled task activity or malicious process execution.

### 3. Initial Triage

**Initial Observations:**

- **Process Identification:** The detected process is `taskhostw.exe`, a legitimate Windows Task Host process responsible for hosting and executing tasks implemented through Windows DLLs.
- **Parent Process:** The parent process is `svchost.exe`, a generic Windows service host responsible for running system services.
- **Legitimate Process Path:** The process is executing from `C:\Windows\system32\`, which is the expected system directory for taskhostw.exe.
- **Recognized Command-Line Argument:** The argument `KEYROAMING` is associated with Windows key-roaming functionality and is consistent with legitimate Windows task execution.
- **Expected Process Relationship:** Windows services, including Task Scheduler-related functionality, can launch taskhostw.exe to execute scheduled tasks.
- **No Suspicious Arguments:** The command line does not contain encoded PowerShell commands, suspicious scripts, or unusual execution parameters.

**Initial Hypothesis:** Potential False Positive caused by legitimate Windows scheduled task execution being flagged by the detection rule.

**Entities Identified:**

| Entity Type | Value | Description |
|---|---|---|
| Host | win-3451 | Affected Windows host |
| Process | taskhostw.exe | Windows Task Host process |
| Parent Process | svchost.exe | Windows Service Host |
| Process PID | 3585 | Detected process identifier |
| Parent PID | 3653 | Parent process identifier |
| Process Path | C:\Windows\system32\taskhostw.exe | Expected Windows system directory |
| Command Line | taskhostw.exe KEYROAMING | Windows key-roaming-related argument |
| Working Directory | C:\Windows\system32\ | Process working directory |

### 4. SIEM Investigation

**Investigation Objective:**

- Identify the process creation event that triggered the alert.
- Verify the parent-child process relationship.
- Validate whether taskhostw.exe was executed from its legitimate Windows directory.
- Examine the command-line argument for suspicious or unauthorized execution.
- Determine whether the process activity is associated with legitimate Windows scheduled tasks.
- Look for indicators of process masquerading, privilege escalation, or malicious execution.

**Queries Executed:**

```text
event.code: 1 AND process.name: "taskhostw.exe"
```

```text
host.name: "win-3451" AND process.pid: 3585
```

```text
host.name: "win-3451" AND process.parent.name: "svchost.exe"
```

**Query Explanation:**

The first query identifies Sysmon process creation events involving taskhostw.exe.

The second query retrieves process-related activity associated with PID 3585 on the affected host.

The third query searches for processes created with svchost.exe as their parent process on the affected host.

**Findings:**

- A process creation event was recorded for `taskhostw.exe`.
- The process was executed on the Windows host `win-3451`.
- The parent process was identified as `svchost.exe`.
- The process was executed from the expected Windows System32 directory.
- The command line contained the recognized `KEYROAMING` argument.
- The observed process execution is consistent with legitimate Windows task-host functionality.
- No suspicious command-line arguments or malicious payload indicators were identified in the provided event.

### 5. IOC Analysis

**Indicators Identified:**

| Indicator Type | Indicator | Analysis |
|---|---|---|
| Host | win-3451 | Affected Windows host |
| Process | taskhostw.exe | Legitimate Windows Task Host component |
| Parent Process | svchost.exe | Legitimate Windows Service Host |
| Process Path | C:\Windows\system32\taskhostw.exe | Expected executable location |
| Process PID | 3585 | Process identifier |
| Parent PID | 3653 | Parent process identifier |
| Command Line | taskhostw.exe KEYROAMING | Recognized Windows-related argument |
| Working Directory | C:\Windows\system32\ | Expected working directory |

**IOC Analysis Summary:**

The detected process `taskhostw.exe` is a legitimate Windows component used to host tasks implemented through DLLs.

The parent process `svchost.exe` is also a legitimate Windows component responsible for hosting system services.

The `KEYROAMING` argument is associated with Windows key-roaming functionality, including cryptographic key management tasks.

The executable path and command-line argument are consistent with legitimate Windows operating system activity. No suspicious indicators were identified in the available process creation event.

### 6. Attack Timeline

| Time | Event | Description |
|---|---|---|
| Dec 3, 2026 @ 06:21:17.336 | Process Creation | taskhostw.exe was created on host win-3451 with svchost.exe as its parent process. The process was launched with the KEYROAMING argument. |
| Dec 3, 2026 @ 06:23 | Alert Generated | The Suspicious Parent Child Relationship detection rule generated a Low-severity alert. |

### 7. Investigation Findings

**Summary of Findings:**

The investigation identified that `taskhostw.exe` was executed on the Windows host `win-3451`, with `svchost.exe` as its parent process.

Further analysis of the process information revealed that:

- taskhostw.exe is a legitimate Windows Task Host component.
- The executable was launched from its expected location (`C:\Windows\system32\`).
- The parent process svchost.exe is responsible for hosting Windows services.
- The `KEYROAMING` command-line argument is associated with legitimate Windows key-roaming functionality.
- The process execution is consistent with Windows scheduled task activity.
- No suspicious command-line arguments, encoded commands, or malicious payload indicators were identified in the available event.

The detected parent-child relationship and command-line argument are consistent with normal Windows operating system activity. Therefore, the alert appears to have been triggered by legitimate system behavior rather than malicious process execution.

**Attacker's Objectives:**

- No attacker activity identified.
- No evidence of privilege escalation.
- No evidence of process injection or masquerading.
- No malicious payload execution identified.
- No evidence of unauthorized cryptographic key access.

### 8. Alert Classification

**Classification:** FALSE POSITIVE

**Reason for Classifying as False Positive:**

This event reflects normal and expected Windows operating system behavior rather than malicious activity.

1. **Legitimate Binary and Path** – `taskhostw.exe` is a native Windows Task Host process used to execute tasks hosted in DLLs. It was executed from its expected system location (`C:\Windows\system32\`). There is no evidence of masquerading or execution from a suspicious directory.

2. **Expected Parent Process** – `svchost.exe` hosting Windows services and launching `taskhostw.exe` is consistent with normal Windows task execution. Task Scheduler-related services can spawn taskhostw.exe to execute scheduled tasks. This relationship alone does not indicate process injection or malicious activity.

3. **Recognized Command-Line Argument** – The `KEYROAMING` argument is associated with Windows key-roaming functionality and cryptographic key management. It is consistent with legitimate Windows task execution rather than an obviously attacker-controlled or obfuscated parameter.

4. **No Secondary Indicators** – No evidence of encoded commands, suspicious scripts, unusual execution paths, or malicious child processes was identified in the available event.

5. **No Indicators of Process Abuse** – There is no evidence of process masquerading, LOLBin abuse, privilege escalation, or unauthorized execution through taskhostw.exe.

Based on the available investigation evidence, the process execution is consistent with legitimate Windows operating system activity, and the detection rule incorrectly flagged the parent-child process relationship as suspicious.

### 9. Escalation Decision

**Escalation Required:** NO

**Reason:**

The alert was classified as a False Positive because the detected process execution represents legitimate Windows task-host activity.

The executable path, parent process, and `KEYROAMING` command-line argument are consistent with normal Windows functionality. No evidence of unauthorized access, malicious payload execution, or security policy violations was identified.

No additional incident response or remediation actions are required.

### 10. Final Case Report

**Time of Activity:**

03/12/2026 06:21:17.336

**List of Related Entities:**

- **Host:** `win-3451`
- **Process:** `taskhostw.exe` (PID: 3585)
- **Parent Process:** `svchost.exe` (PID: 3653)
- **Command Line:** `taskhostw.exe KEYROAMING`
- **Process Path:** `C:\Windows\system32\taskhostw.exe`
- **Working Directory:** `C:\Windows\system32\`
- **Event ID:** `1`
- **Event Action:** Process Create

**Reason for Classifying as False Positive:**

- **Legitimate binary and path:** taskhostw.exe is a native Windows Task Host process executing from its expected system location (`C:\Windows\system32\`). No masquerading or execution from a suspicious directory was identified.
- **Expected parent process:** svchost.exe is a legitimate Windows Service Host, and its relationship with taskhostw.exe is consistent with normal Windows task execution.
- **Recognized command-line argument:** The `KEYROAMING` argument is associated with Windows key-roaming functionality and is consistent with legitimate system task execution.
- **No secondary indicators:** No suspicious scripts, encoded commands, unusual child processes, or malicious execution patterns were identified in the available event.
- **No indicators of process abuse:** There is no evidence of process injection, privilege escalation, defense evasion, or unauthorized payload execution.

Based on the available investigation evidence, the alert is classified as a False Positive. The detected process activity is consistent with legitimate Windows operating system behavior, and no security impact was identified.

### 11. Alert Resolution

| Field | Result |
|---|---|
| Final Classification | FP |
| Escalation | No |
| Case Report Submitted | Yes |
| Alert Closed | Yes |

**Investigation Conclusion:**

The investigation confirmed that `taskhostw.exe` was executed by `svchost.exe` on host `win-3451` with the `KEYROAMING` argument.

The executable location, parent process, and command-line argument are consistent with legitimate Windows task-host and key-roaming functionality.

The detection rule incorrectly identified this legitimate process execution as suspicious.

Therefore, the alert is classified as a False Positive, and no escalation is required.

---

<!-- End of reusable alert template -->