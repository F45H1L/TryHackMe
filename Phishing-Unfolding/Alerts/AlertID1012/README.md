# Alert 1012 – Suspicious Parent Child Relationship

## 1. Alert Overview

| Field | Details |
|---|---|
| Alert ID | 1012 |
| Alert Name | Suspicious Parent Child Relationship |
| Severity | Low |
| Alert Type | Process |
| Status | Awaiting action |
| Alert Time | December 3, 2026 – 06:46 |
| Data Source | Sysmon |
| Classification | False Positive (FP) |
| Affected Host | `win-3459` |
| Process | `svchost.exe` |

## 2. Alert Description

The alert detected a process creation event involving an uncommon parent-child relationship.

The process `svchost.exe` was launched by `services.exe` on host `win-3459`. The detection rule flagged this relationship for further investigation because unusual process creation patterns can sometimes indicate malicious execution or process abuse.

However, `svchost.exe` is a legitimate Windows Service Host process, and `services.exe` is the Windows Service Control Manager responsible for managing background services.

The event was reviewed to determine whether the process execution and command-line arguments were consistent with normal Windows service activity.

## 3. Initial Triage

The initial triage focused on identifying the executable, parent process, execution path, command-line arguments, and affected host.

**Key observations:**

- `svchost.exe` is a legitimate Windows Service Host process.
- `services.exe` is a legitimate Windows Service Control Manager process.
- The executable is launched from `C:\Windows\System32\`.
- The command line specifies the `wsappx` service group.
- The `-p` parameter is a legitimate service-host option.
- No suspicious scripts, encoded commands, or unusual executable references were identified.

The observed process relationship and command line are consistent with normal Windows service initialization.

## 4. SIEM Investigation

### 4.1 Event Details

| Field | Value |
|---|---|
| Timestamp | `12/03/2026 06:44:00.923` |
| Event Code | `1` |
| Host | `win-3459` |
| Process Name | `svchost.exe` |
| Process PID | `3842` |
| Parent Process | `services.exe` |
| Parent PID | `3700` |
| Process Path | `C:\Windows\System32\svchost.exe` |
| Working Directory | `C:\Windows\system32\\` |
| Command Line | `C:\Windows\system32\svchost.exe -k wsappx -p` |
| Event Action | `Process Create (rule: ProcessCreate)` |

**Path discrepancy:** The related entities list contains `C:\Windows\system32\scvhost.exe`, while the event command line identifies `C:\Windows\system32\svchost.exe`. The former appears to be a spelling error (`scvhost.exe` versus `svchost.exe`). The actual image path should be verified from the original Sysmon event before closing the alert.

### 4.2 Process Relationship

The observed process relationship is:

```text
services.exe (PID: 3700)
    └── svchost.exe (PID: 3842)
        └── Service Group: wsappx
```

**Analysis:**

- `services.exe` manages Windows background services.
- `svchost.exe` hosts services implemented as DLLs.
- The `-k wsappx` parameter specifies the service group to host.
- The `-p` parameter is a legitimate protected-process option used by Windows service hosting.

This parent-child relationship is a standard Windows service initialization pattern.

### 4.3 Command-Line Analysis

The observed command line is:

```text
C:\Windows\system32\svchost.exe -k wsappx -p
```

**Analysis:**

- The executable is launched from the standard Windows System32 directory.
- The `-k wsappx` argument identifies the service-host group.
- The `-p` argument is consistent with Windows service-host configuration.
- No encoded PowerShell commands, suspicious scripts, or external executable references are present.

The command line is consistent with legitimate Windows service activity.

### 4.4 Suggested SIEM Queries

The following queries can be used to investigate the event and correlate related process activity. They are suggested queries and are not confirmed as executed.

**Search for the process:**

```spl
index=* "svchost.exe" "win-3459"
```

**Search for the parent-child relationship:**

```spl
index=* process.name="svchost.exe" process.parent.name="services.exe"
```

**Search for the specific service group:**

```spl
index=* process.command_line="*svchost.exe -k wsappx -p*"
```

**Search for related process creation events:**

```spl
index=* host.name="win-3459" event.code=1
```

**Search for suspicious child processes:**

```spl
index=* host.name="win-3459" process.parent.pid=3842
```

## 5. IOC Analysis

| Indicator | Observed Value | Analysis |
|---|---|---|
| Host | `win-3459` | Affected endpoint |
| Process | `svchost.exe` | Legitimate Windows Service Host process |
| Process PID | `3842` | Process identifier |
| Parent Process | `services.exe` | Windows Service Control Manager |
| Parent PID | `3700` | Parent process identifier |
| Process Path | `C:\Windows\System32\svchost.exe` | Expected Windows system directory |
| Service Group | `wsappx` | Windows service-host group |
| Command Line | `svchost.exe -k wsappx -p` | Consistent with service-host execution |

**IOC Assessment:**

No confirmed malicious indicators were identified in the supplied Sysmon event.

The process path, parent process, and command-line parameters are consistent with legitimate Windows service-host behavior.

The digital signature, file hash, and exact services hosted by this process instance were not independently verified.

## 6. Attack Timeline

| Date and Time | Event |
|---|---|
| December 3, 2026 – 06:44:00.923 | Sysmon recorded the creation of `svchost.exe` on host `win-3459`. |
| December 3, 2026 – 06:46 | SIEM generated Alert 1012 for a suspicious parent-child relationship. |

**Time of Activity:** `12/03/2026 06:44:00.923`

The supplied Time of Activity matches the Sysmon event timestamp.

## 7. Investigation Findings

### 7.1 Process Legitimacy

`svchost.exe` (Service Host) is a legitimate Windows system process responsible for hosting services implemented as dynamic-link libraries (DLLs).

Multiple instances of `svchost.exe` commonly run on Windows systems, with each instance hosting one or more services.

The observed executable path is:

```text
C:\Windows\System32\svchost.exe
```

This is the expected location for the legitimate Windows executable.

### 7.2 Parent Process Analysis

`services.exe` is the Windows Service Control Manager. It is responsible for starting, stopping, and managing Windows services.

The observed relationship is:

```text
services.exe
    └── svchost.exe
```

This is the standard process lineage for Windows service initialization.

The parent-child relationship does not independently indicate process injection, DLL hijacking, or malicious activity.

### 7.3 Service Group Analysis

The command line contains:

```text
-k wsappx
```

The `wsappx` service group is associated with Windows Store and application deployment-related services.

It can host Windows components involved in application installation, licensing, and deployment operations.

The process also includes:

```text
-p
```

This is a legitimate option used by Windows to configure protected service-host behavior.

These arguments are consistent with normal Windows service execution.

### 7.4 Suspicious Activity Assessment

The supplied event does not show:

- An executable running from a temporary or user-writable directory.
- Suspicious script interpreters or encoded commands.
- Unusual command-line arguments indicating payload execution.
- A clearly malicious parent process.
- Evidence of privilege escalation or security-control tampering.
- Confirmed malicious child processes or network activity.

The only discrepancy is the `scvhost.exe` spelling in the related entities list, which should be checked against the original event.

### 7.5 Investigation Conclusion

The investigation indicates that `svchost.exe` was launched by `services.exe` using the `wsappx` service group and the `-p` option.

The executable path and command-line parameters are consistent with legitimate Windows service-host functionality.

No additional suspicious behavior or indicators of compromise were identified in the supplied event. The path spelling discrepancy in the related entities list should be verified, but it does not by itself establish malicious activity.

Therefore, the alert is classified as a **False Positive (FP)** based on the available evidence.

## 8. Alert Classification

**Classification: FALSE POSITIVE (FP)**

**Reason for Classification:**

1. `svchost.exe` is a legitimate Windows Service Host process.
2. `services.exe` is the standard parent process responsible for managing Windows services.
3. The executable is launched from the standard Windows System32 directory.
4. The `-k wsappx` argument identifies a legitimate Windows service-host group.
5. The `-p` parameter is consistent with Windows service-host configuration.
6. No suspicious scripts, encoded commands, malicious payloads, or unusual execution paths were identified.
7. No additional evidence of compromise or malicious activity was supplied.

The alert appears to have been triggered by a process relationship that is expected during normal Windows service initialization.

## 9. Escalation Decision

**Escalation Required: NO**

**Reason:**

- No confirmed malicious execution was identified.
- No evidence of unauthorized access or privilege escalation was provided.
- The process path and command-line arguments are consistent with legitimate Windows functionality.
- No confirmed indicators of compromise or related malicious activity were identified.

The alert does not currently meet the criteria for incident escalation.

## 10. Recommended Remediation Actions

Although no immediate remediation is required, the following validation steps are recommended:

1. Verify the digital signature of `svchost.exe` and confirm that it is signed by Microsoft.
2. Confirm the actual executable image path is `C:\Windows\System32\svchost.exe`.
3. Verify that the process is associated with the expected `wsappx` service group.
4. Review the services hosted by PID `3842` using service or endpoint telemetry.
5. Check surrounding Sysmon Event ID 1 records for unusual parent or child processes.
6. Investigate the `scvhost.exe` spelling discrepancy in the related entities list.
7. Continue monitoring the endpoint for suspicious process execution or unexpected service activity.

No host isolation, credential reset, or malware removal is recommended based solely on the supplied event.

## 11. MITRE ATT&CK Mapping

| Technique | Name | Assessment |
|---|---|---|
| None confirmed | No established ATT&CK technique | The available evidence supports legitimate Windows service activity. |

No MITRE ATT&CK technique is assigned because the investigation did not establish malicious behavior.

## 12. Final Case Report

**Alert ID:** 1012  
**Alert Name:** Suspicious Parent Child Relationship  
**Severity:** Low  
**Affected Host:** `win-3459`  
**Affected Process:** `svchost.exe`  
**Parent Process:** `services.exe`  
**Service Group:** `wsappx`  
**Classification:** False Positive (FP)  
**Escalation:** No  

**Summary:**

The alert was generated after Sysmon recorded `svchost.exe` being launched by `services.exe` on host `win-3459`.

The investigation identified `svchost.exe` as a legitimate Windows Service Host process. The executable was launched from the standard Windows System32 directory with the command-line arguments `-k wsappx -p`, which are consistent with normal Windows service-host behavior.

The parent process, `services.exe`, is the Windows Service Control Manager and is expected to launch service-host processes.

A spelling discrepancy was observed in the related entities list (`scvhost.exe` instead of `svchost.exe`). This should be verified against the original event, but no other suspicious indicators were identified.

Based on the available evidence, the activity is considered legitimate Windows behavior and the alert is classified as a False Positive. No incident escalation is required.

## 13. Alert Resolution

| Field | Status |
|---|---|
| Investigation Completed | Yes, based on supplied evidence |
| Classification | False Positive |
| Escalation Required | No |
| Immediate Remediation | Not Required |
| Case Documentation | Completed |
| Alert Closed in SIEM | Pending confirmation |

**Investigation Conclusion:**

Alert 1012 was triggered by the process creation relationship between `services.exe` and `svchost.exe`.

The investigation found that the executable path and command-line parameters are consistent with legitimate Windows service-host functionality, specifically the `wsappx` service group. No evidence of malicious execution or endpoint compromise was identified in the supplied telemetry.

The alert is classified as a **False Positive (FP)** and does not require escalation. The executable path discrepancy should be verified before final closure. The alert can be closed after the findings are documented and the classification is submitted in the SIEM.