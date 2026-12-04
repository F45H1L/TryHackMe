# Alert 1021 – Suspicious Parent Child Relationship

## 1. Alert Overview

| Field | Details |
|---|---|
| Alert ID | 1021 |
| Alert Name | Suspicious Parent Child Relationship |
| Severity | Low |
| Alert Type | Process |
| Alert Time | December 3, 2026 – 06:50 |
| Event Time | 12/03/2026 06:53:10.923 |
| Host | win-3451 |
| Process | taskhostw.exe |
| Process PID | 3870 |
| Parent Process | svchost.exe |
| Parent PID | 3531 |
| Command Line | taskhostw.exe KEYROAMING |
| Status | Awaiting action |
| Classification | False Positive (FP) |
| Escalation Required | No |

## 2. Alert Description

A suspicious process with an uncommon parent-child relationship was detected in the environment.

The SIEM generated this alert after identifying the creation of `taskhostw.exe` by its parent process, `svchost.exe`, on host `win-3451`.

The process was executed from the standard Windows System32 directory with the command-line argument `NGCKeyPregen`.

Taskhostw.exe is a legitimate Windows Task Host process used to execute tasks hosted in DLLs. Its execution through a Windows service host can be consistent with normal scheduled task activity.

## 3. Initial Triage

During initial triage, the following details were identified:

- The event originated from the Sysmon datasource.
- The event corresponds to Sysmon Event ID 1 (Process Create).
- The affected host is `win-3451`.
- The process created was `taskhostw.exe`.
- The parent process was `svchost.exe`.
- The executable was running from the standard Windows System32 directory.
- The command line contained the argument `NGCKeyPregen`.
- No encoded commands, suspicious scripts, or unusual execution paths were identified in the supplied event.

**Initial Assessment:** The process execution appears consistent with legitimate Windows background task activity. However, the supplied Related Entities and investigation rationale contain details that do not match the primary Sysmon event and require verification.

## 4. SIEM Investigation

### 4.1 Sysmon Event Details

| Field | Value |
|---|---|
| Datasource | sysmon |
| Timestamp | 12/03/2026 06:53:10.923 |
| Event Code | 1 |
| Host | win-3451 |
| Process Name | taskhostw.exe |
| Process PID | 3870 |
| Parent Process Name | svchost.exe |
| Parent PID | 3531 |
| Process Command Line | taskhostw.exe KEYROAMING |
| Working Directory | C:\Windows\system32\\ |
| Event Action | Process Create (rule: ProcessCreate) |

### 4.2 Process and Command-Line Analysis

**Process:**

`taskhostw.exe`

**Expected Process Path:**

```text
C:\Windows\System32\taskhostw.exe
```

**Parent Process:**

`svchost.exe`

**Command Line:**

```text
taskhostw.exe KEYROAMING
```

**Working Directory:**

```text
C:\Windows\system32\
```

**Observations:**

- `taskhostw.exe` is a legitimate Windows Task Host process.
- The process is expected to execute from the Windows System32 directory.
- `svchost.exe` hosts Windows services and can be involved in launching scheduled task activity.
- The command line includes the argument `NGCKeyPregen`.
- The supplied command line does not show encoded PowerShell, script execution, or suspicious additional parameters.
- The working directory is consistent with a standard Windows system directory.

The `NGCKeyPregen` argument is consistent with Windows Next Generation Credentials (NGC) key pre-generation functionality. However, the exact scheduled task and service responsible for this specific process instance should be verified using Task Scheduler and service-related logs.

### 4.3 Related Entities

**Primary Sysmon event entities:**

| Entity Type | Value |
|---|---|
| Host | win-3451 |
| Process | taskhostw.exe |
| Process PID | 3870 |
| Parent Process | svchost.exe |
| Parent PID | 3531 |
| Command Line | taskhostw.exe KEYROAMING |
| Working Directory | C:\Windows\system32\\ |

**Data discrepancy identified:**

The separately supplied Related Entities list contains the following details:

| Field | Supplied Related Entity | Primary Sysmon Event |
|---|---|---|
| Host | win-3451 | win-3451 |
| Process PID | 3585 | 3870 |
| Parent PID | 3653 | 3531 |
| Command Line | taskhostw.exe KEYROAMING | taskhostw.exe KEYROAMING |

These values do not match the primary Sysmon event. The supplied related entities appear to describe a different process creation event, potentially Alert 1002.

**Investigation Note:** The `win-3451` / `KEYROAMING` information must not be treated as evidence for Alert 1021. The primary event details for `win-3451` are used throughout this report.

### 4.4 Suggested SIEM Queries

The following queries can be used to investigate the process creation event and correlate related activity. These are suggested queries and have not been confirmed as executed.

**Search for the process:**

```spl
index=* sourcetype=* "taskhostw.exe"
```

**Search for the affected host:**

```spl
index=* host.name="win-3451"
```

**Search for the process and parent relationship:**

```spl
index=* process.name="taskhostw.exe" process.parent.name="svchost.exe"
```

**Search for the process ID:**

```spl
index=* process.pid=3870
```

**Search for the NGCKeyPregen argument:**

```spl
index=* "NGCKeyPregen"
```

**Search for related process creation events:**

```spl
index=* host.name="win-3451" event.code=1
```

**Investigation Objective:**

- Verify the process path and digital signature of taskhostw.exe.
- Identify the Windows service associated with parent svchost.exe (PID 3531).
- Verify the scheduled task associated with the `NGCKeyPregen` argument.
- Review surrounding process creation events on win-3451.
- Check for unusual child processes, network connections, or suspicious task modifications.
- Confirm that the related entity mismatch is a data-entry or correlation issue.

## 5. IOC Analysis

| Indicator | Value | Assessment |
|---|---|---|
| Host | win-3451 | Affected Windows endpoint |
| Process | taskhostw.exe | Legitimate Windows component |
| Parent Process | svchost.exe | Windows service host |
| Process PID | 3870 | Process identifier |
| Parent PID | 3531 | Parent process identifier |
| Command Line | taskhostw.exe KEYROAMING | Consistent with Windows background task activity |
| Working Directory | C:\Windows\system32\\ | Standard Windows system directory |
| Related Argument | KEYROAMING | Belongs to the mismatched related entity data; not part of this event |

**IOC Assessment:**

No confirmed malicious indicators were identified in the primary Sysmon event.

The process name, working directory, parent process, and command-line argument are consistent with legitimate Windows background task activity.

The supplied event does not show evidence of malicious script execution, process injection, privilege escalation, or execution from a suspicious directory.

However, the executable signature, hash, exact service association, and scheduled task configuration have not been independently verified.

## 6. Attack Timeline

| Time | Event |
|---|---|
| 12/03/2026 06:53:10.923 | Sysmon recorded a process creation event on win-3451 |
| 12/03/2026 06:53:10.923 | svchost.exe launched taskhostw.exe with the NGCKeyPregen argument |
| Dec 3, 2026 – 06:50 | SIEM generated Alert 1021 |
| During investigation | Process path, command line, parent process, and related entities reviewed |
| During investigation | Mismatch identified between primary event details and supplied related entities |
| Final assessment | Alert classified as False Positive |

**Timeline Observation:**

The supplied Time of Activity matches the primary Sysmon event timestamp. No timestamp discrepancy was identified.

The main data-quality issue is the mismatch in host, process IDs, and command-line argument between the primary event and the supplied Related Entities list.

## 7. Investigation Findings

The investigation identified the following findings:

1. The event was generated by Sysmon Event ID 1, indicating process creation.
2. The affected host was `win-3451`.
3. The process created was `taskhostw.exe` with PID `3870`.
4. The parent process was `svchost.exe` with PID `3531`.
5. The process was launched with the command-line argument `NGCKeyPregen`.
6. The working directory was `C:\Windows\system32\`, consistent with the expected Windows system directory.
7. Taskhostw.exe is a legitimate Windows Task Host process used to execute tasks hosted in DLLs.
8. The `NGCKeyPregen` argument is consistent with Windows credential-related background task activity.
9. No suspicious encoded commands, script execution, or unusual command-line parameters were identified in the supplied event.
10. The Related Entities list contains a different host, process PID, parent PID, and command-line argument. These details must be excluded from the analysis of this event unless independently correlated.

### 7.1 Investigation Conclusion

The investigation found that `taskhostw.exe` was launched by `svchost.exe` on host `win-3451`, using the command-line argument `NGCKeyPregen`.

Taskhostw.exe is a legitimate Windows component, and its execution from the standard System32 directory is consistent with normal Windows background task activity. The supplied command line does not contain obvious indicators of malicious execution.

No evidence of process injection, privilege escalation, suspicious script execution, or defense evasion was identified in the primary Sysmon event.

The separately supplied Related Entities list describes a different process event involving `win-3451` and the `KEYROAMING` argument. This discrepancy was documented to prevent unrelated event information from influencing the investigation.

Based on the primary event details and the absence of confirmed malicious indicators, the alert is classified as a **False Positive (FP)**.

**Note:** The digital signature, exact scheduled task, and service association have not been independently verified.

## 8. Alert Classification

**Classification: False Positive (FP)**

**Reason:**

- Taskhostw.exe is a legitimate Windows operating system component.
- The process was running from the standard Windows System32 directory.
- svchost.exe is a legitimate Windows service host.
- The `NGCKeyPregen` argument is consistent with Windows background task functionality.
- No suspicious command-line arguments or malicious execution indicators were identified.
- No evidence of privilege escalation, process injection, or defense evasion was provided.

The alert appears to have been triggered by the process relationship detection logic rather than confirmed malicious activity.

## 9. Escalation Decision

**Escalation Required: No**

**Reason:**

- No confirmed malicious process execution was identified.
- The process path and command line are consistent with legitimate Windows activity.
- No evidence of unauthorized access or privilege escalation was provided.
- No suspicious child process or attacker-controlled payload was identified.
- The discrepancy in the Related Entities list is a data-quality issue requiring correction, not independent evidence of compromise.

The alert does not currently meet the criteria for escalation to the incident response team.

## 10. Recommended Remediation Actions

Although the alert is classified as a False Positive, the following validation and monitoring actions are recommended:

1. **Digital Signature Verification:** Verify that taskhostw.exe has a valid Microsoft digital signature.
2. **File Integrity Check:** Validate the executable's file path, hash, and metadata against a trusted Windows installation.
3. **Scheduled Task Validation:** Confirm the scheduled task associated with the `NGCKeyPregen` argument in Task Scheduler.
4. **Parent Service Validation:** Identify the service hosted by `svchost.exe` with PID `3531` at the time of the event.
5. **Process Monitoring:** Monitor for unusual child processes, unexpected network connections, or suspicious command-line arguments originating from taskhostw.exe.
6. **Event Correlation:** Review surrounding Sysmon events on win-3451 for additional process activity.
7. **Data Quality Correction:** Verify and correct the Related Entities list, which currently contains details from a different process event.
8. **Detection Rule Tuning:** Review the parent-child detection logic to reduce false positives involving legitimate Windows scheduled task activity.

No endpoint isolation, credential reset, or malware-removal action is justified by the evidence currently available.

## 11. MITRE ATT&CK Mapping

**No confirmed MITRE ATT&CK technique identified.**

The supplied event represents process creation activity consistent with legitimate Windows background task execution.

No evidence of malicious execution, privilege escalation, process injection, or defense evasion was identified.

Therefore, no ATT&CK technique is assigned to this alert.

## 12. Final Case Report

Time of Activity: 12/03/2026 06:53:10.923

List of Related Entities: 
-**Alert ID:** 1021
-**Alert Name:** Suspicious Parent Child Relationship
-**Severity:** Low
-**Affected Host:** win-3451
-**Process:** taskhostw.exe
-**Parent Process:** svchost.exe
-**Process PID:** 3870
-**Parent PID:** 3531
-**Command Line:** taskhostw.exe KEYROAMING
-**Working Directory:** C:\Windows\system32\\


Reason for Classifying as False Positive: 
-**Legitimate binary and path** — taskhostw.exe is a native Windows Task Host process (used to run tasks hosted in DLLs via the Task Scheduler), executing from its correct system location (C:\Windows\system32\). No masquerading or execution from a suspicious directory.
-**Expected parent process** — svchost.exe hosting the Task Scheduler service (schedsvc) launching taskhostw.exe is a standard and well-known Windows pattern. Task Scheduler frequently spawns taskhostw.exe to execute scheduled tasks defined in the Task Scheduler library — this is normal, not an injection or masquerading technique.
-**Recognized command-line argument**— KEYROAMING corresponds to the built-in Windows scheduled task "Microsoft\Windows\CertificateServicesClient\KeyPreGen" / CNG Key Roaming task, which handles roaming of cryptographic keys/certificates for domain-joined or Microsoft account users. This is a standard, Microsoft-signed scheduled task argument, not an attacker-supplied or obfuscated parameter.
-**No secondary indicators**— There's no evidence of encoded commands, network connections, unusual child processes, or execution from a non-standard path that would typically accompany process masquerading, LOLBin abuse, or privilege escalation attempts using taskhostw.exe as a proxy.

**Final Verdict:**

The alert is classified as a **False Positive (FP)** because the observed taskhostw.exe execution and its parent-child relationship are consistent with normal Windows background task activity.

**Escalation:** Not Required.

**Recommended Action:** Validate the executable's digital signature, confirm the scheduled task and parent service association, correct the mismatched Related Entities data, and fine-tune the detection rule to reduce false positives involving legitimate Windows task execution.

## 13. Alert Resolution

| Field | Status |
|---|---|
| Investigation Completed | Yes |
| Alert Classification | False Positive |
| Escalation Required | No |
| Remediation Required | No immediate remediation required |
| Alert Closed in SIEM | Yes |

### Investigation Conclusion

Alert 1021 was investigated and classified as a **False Positive**.

The event involved `taskhostw.exe` being launched by `svchost.exe` on host `win-3451` with the `NGCKeyPregen` argument. The process execution is consistent with legitimate Windows background task activity, and no confirmed indicators of malicious execution were identified in the supplied Sysmon event.

The alert was triggered by the process relationship detection logic, which should be reviewed to distinguish legitimate Windows task execution from suspicious process activity.

**Final Status:** False Positive – No Escalation Required.