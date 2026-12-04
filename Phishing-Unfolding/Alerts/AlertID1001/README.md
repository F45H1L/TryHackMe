# Alert ID 1001

# Alert Investigations

## Alert 1001 – Suspicious Parent Child Relationship

### 1. Alert Overview

| Field | Details |
|---|---|
| ID | 1001 |
| Alert Rule | Suspicious Parent Child Relationship |
| Severity | Low |
| Type | Process |
| Date | Dec 3rd 2026 at 06:20 |
| Description | A suspicious process with an uncommon parent-child relationship was detected in your environment. |
| datasource | sysmon |
| timestamp | 12/03/2026 06:18:53.336 |
| event.code | 1 |
| host.name | win-3459 |
| process.name | TrustedInstaller.exe |
| process.pid | 3577 |
| process.parent.pid | 3506 |
| process.parent.name | services.exe |
| process.command_line | C:\Windows\servicing\TrustedInstaller.exe |
| process.working_directory | C:\Windows\system32\\ |
| event.action | Process Create (rule: ProcessCreate) |

### 2. Alert Description

A suspicious process with an uncommon parent-child relationship was detected on the Windows host `win-3459`.

The Sysmon Event ID 1 (Process Create) recorded the execution of `TrustedInstaller.exe`, with `services.exe` identified as its parent process.

The detection rule flagged this process relationship as potentially suspicious. Further investigation is required to determine whether the process execution represents legitimate Windows operating system activity or malicious process execution.

### 3. Initial Triage

**Initial Observations:**

- **Process Identification:** The detected process is `TrustedInstaller.exe`, a legitimate Windows Modules Installer component responsible for installing, modifying, and removing Windows updates and optional components.
- **Parent Process:** The parent process is `services.exe`, which is the Windows Service Control Manager responsible for managing Windows services.
- **Legitimate Process Path:** The executable is running from `C:\Windows\servicing\TrustedInstaller.exe`, which is the expected installation directory for this Windows component.
- **Expected Process Relationship:** TrustedInstaller operates as a Windows service, making `services.exe` a legitimate parent process.
- **Clean Command Line:** The process command line contains only the executable path, without suspicious arguments, encoded commands, or script execution.
- **Working Directory:** The process working directory is `C:\Windows\system32\`.

**Initial Hypothesis:** Potential False Positive caused by legitimate Windows service execution being flagged by the detection rule.

**Entities Identified:**

| Entity Type | Value | Description |
|---|---|---|
| Host | win-3459 | Affected Windows host |
| Process | TrustedInstaller.exe | Windows Modules Installer |
| Parent Process | services.exe | Windows Service Control Manager |
| Process PID | 3577 | Detected process identifier |
| Parent PID | 3506 | Parent process identifier |
| Process Path | C:\Windows\servicing\TrustedInstaller.exe | Expected Windows servicing directory |
| Working Directory | C:\Windows\system32\ | Process working directory |

### 4. SIEM Investigation

**Investigation Objective:**

- Identify the process execution event that triggered the alert.
- Verify the parent-child process relationship.
- Validate whether TrustedInstaller.exe was executed from its legitimate Windows directory.
- Examine the command line for suspicious arguments or execution patterns.
- Determine whether the process activity indicates privilege escalation, process injection, or other malicious behavior.

**Queries Executed:**

```text
event.code: 1 AND process.name: "TrustedInstaller.exe"
```

```text
host.name: "win-3459" AND process.pid: 3577
```

```text
host.name: "win-3459" AND process.parent.name: "services.exe"
```

**Query Explanation:**

The first query identifies Sysmon process creation events involving TrustedInstaller.exe.

The second query retrieves process-related activity associated with PID 3577 on the affected host.

The third query searches for processes created with services.exe as their parent process on the affected host.

**Findings:**

- A process creation event was recorded for `TrustedInstaller.exe`.
- The process was executed on the Windows host `win-3459`.
- The parent process was identified as `services.exe`.
- The process was executed from its expected Windows servicing directory.
- The command line contained no suspicious arguments.
- No suspicious script execution or malicious payload indicators were identified in the provided event.

### 5. IOC Analysis

**Indicators Identified:**

| Indicator Type | Indicator | Analysis |
|---|---|---|
| Host | win-3459 | Affected Windows workstation |
| Process | TrustedInstaller.exe | Legitimate Windows component |
| Parent Process | services.exe | Legitimate Windows service manager |
| Process Path | C:\Windows\servicing\TrustedInstaller.exe | Expected executable location |
| Process PID | 3577 | Process identifier |
| Parent PID | 3506 | Parent process identifier |

**IOC Analysis Summary:**

The detected process name and execution path are consistent with the legitimate Windows Modules Installer component.

The parent process `services.exe` is also a legitimate Windows system process responsible for managing services.

No suspicious command-line arguments, unexpected executable locations, or other indicators of process abuse were identified in the available event data.

### 6. Attack Timeline

| Time | Event | Description |
|---|---|---|
| Dec 3, 2026 @ 06:18:53.336 | Process Creation | TrustedInstaller.exe was created on host win-3459 with services.exe as its parent process. |
| Dec 3, 2026 @ 06:20 | Alert Generated | The Suspicious Parent Child Relationship detection rule generated a Low-severity alert. |

### 7. Investigation Findings

**Summary of Findings:**

The investigation identified that `TrustedInstaller.exe` was executed on the Windows host `win-3459`, with `services.exe` as its parent process.

Further analysis of the process information revealed that:

- TrustedInstaller.exe is a legitimate Windows Modules Installer component.
- The executable was launched from its expected location (`C:\Windows\servicing\TrustedInstaller.exe`).
- The parent process `services.exe` is responsible for managing Windows services.
- The command line contained no suspicious arguments or encoded commands.
- No indicators of malicious process execution were identified in the available event.

The detected parent-child relationship is consistent with normal Windows service execution. Therefore, the alert appears to have been triggered by legitimate operating system activity rather than malicious behavior.

**Attacker's Objectives:**

- No attacker activity identified.
- No evidence of privilege escalation.
- No evidence of process injection or defense evasion.
- No malicious payload execution identified.

### 8. Alert Classification

**Classification:** FALSE POSITIVE

**Reason for Classifying as False Positive:**

This event reflects normal and expected Windows operating system behavior rather than malicious activity.

1. **Legitimate Binary and Path** – `TrustedInstaller.exe` is a core Windows Modules Installer component. It was executed from its expected location (`C:\Windows\servicing\TrustedInstaller.exe`). There is no evidence of path spoofing, masquerading, or execution from an unusual writable directory such as Temp, AppData, or Downloads.

2. **Correct Parent-Child Relationship** – `TrustedInstaller.exe` being spawned by `services.exe` is consistent with its normal Windows service execution. The Windows Service Control Manager is responsible for starting and managing the TrustedInstaller service.

3. **Clean Command Line** – The command line contains only the legitimate executable path. No suspicious arguments, encoded PowerShell commands, script execution, or unusual execution flags were identified.

4. **No Indicators of Misuse** – Common malicious patterns involving TrustedInstaller may include attempts to modify protected system files, disable security controls, or execute unauthorized payloads with elevated privileges. No such activity was identified in the available process creation event.

5. **No Evidence of Malicious Activity** – The available Sysmon event does not indicate process injection, privilege escalation, or execution of an attacker-controlled binary.

Based on the investigation, the process execution is consistent with legitimate Windows operating system activity, and the detection rule incorrectly flagged the parent-child relationship.

### 9. Escalation Decision

**Escalation Required:** NO

**Reason:**

The alert was classified as a False Positive because the detected process execution represents legitimate Windows service activity.

The executable path, parent process, and command line are consistent with normal Windows behavior. No evidence of unauthorized access, malicious payload execution, or security policy violations was identified.

No additional incident response or remediation actions are required.

### 10. Final Case Report

**Time of Activity:**

03/12/2026 06:18:53.336

**List of Related Entities:**

- **Host:** `win-3459`
- **Process:** `TrustedInstaller.exe`
- **Parent Process:** `services.exe`
- **Process Path:** `C:\Windows\servicing\TrustedInstaller.exe`
- **Process PID:** `3577`
- **Parent PID:** `3506`
- **Working Directory:** `C:\Windows\system32\`
- **Event ID:** `1`
- **Event Action:** Process Create

**Reason for Classifying as False Positive:**

- **Legitimate binary and path:** TrustedInstaller.exe is a legitimate Windows Modules Installer component executing from its expected directory (`C:\Windows\servicing\TrustedInstaller.exe`).
- **Correct parent-child relationship:** services.exe is the Windows Service Control Manager, and its relationship with TrustedInstaller.exe is consistent with normal Windows service execution.
- **Clean command line:** The process was launched without suspicious arguments, encoded commands, or unusual execution parameters.
- **No indicators of process abuse:** No evidence of process injection, privilege escalation, defense evasion, or malicious payload execution was identified.
- **Expected Windows behavior:** The observed process execution is consistent with legitimate Windows operating system activity.

Based on the available investigation evidence, the alert is classified as a False Positive. No malicious activity or security impact was identified.

### 11. Alert Resolution

| Field | Result |
|---|---|
| Final Classification | FP |
| Escalation | No |
| Case Report Submitted | Yes |
| Alert Closed | Yes |

**Investigation Conclusion:**

The investigation confirmed that `TrustedInstaller.exe` was executed by `services.exe` from its legitimate Windows servicing directory on host `win-3459`.

The process execution behavior is consistent with normal Windows operating system operations. The detection rule incorrectly identified this legitimate parent-child process relationship as suspicious.

Therefore, the alert is classified as a False Positive, and no escalation is required.

---

<!-- End of reusable alert template --> 