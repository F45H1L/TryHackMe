# Alert 1015 – Suspicious Parent Child Relationship

## 1. Alert Overview


| Field | Details |
|---|---|
| Alert ID | 1015 |
| Alert Name | Suspicious Parent Child Relationship |
| Severity | Low |
| Alert Type | Process |
| Alert Time | December 3, 2026 – 06:50 |
| Event Time | 12/03/2026 06:48:58.923 |
| Host | win-3449 |
| Process | TrustedInstaller.exe |
| Process PID | 3535 |
| Parent Process | services.exe |
| Parent PID | 3965 |
| Status | Awaiting action |
| Classification | False Positive (FP) |
| Escalation Required | No |

## 2. Alert Description

A suspicious process with an uncommon parent-child relationship was detected in the environment.

The SIEM generated this alert after identifying the creation of `TrustedInstaller.exe` by its parent process, `services.exe`, on host `win-3449`.

TrustedInstaller.exe is a legitimate Windows component associated with the Windows Modules Installer service. Its execution from the expected Windows servicing directory, together with the observed parent process, is consistent with normal Windows operating system behavior.

## 3. Initial Triage

During initial triage, the following details were identified:

- The event originated from the Sysmon datasource.
- The event corresponds to Sysmon Event ID 1 (Process Create).
- The affected host is `win-3449`.
- The process created was `TrustedInstaller.exe`.
- The parent process was `services.exe`.
- The executable was launched from the expected Windows servicing directory.
- The command line contained no additional arguments or suspicious commands.

**Initial Assessment:** The process execution appears consistent with legitimate Windows Modules Installer activity. No immediate indicators of malicious process execution were identified from the supplied event.

## 4. SIEM Investigation

### 4.1 Sysmon Event Details

| Field | Value |
|---|---|
| Datasource | sysmon |
| Timestamp | 12/03/2026 06:48:58.923 |
| Event Code | 1 |
| Host | win-3449 |
| Process Name | TrustedInstaller.exe |
| Process PID | 3535 |
| Parent Process Name | services.exe |
| Parent PID | 3965 |
| Process Command Line | C:\Windows\servicing\TrustedInstaller.exe |
| Working Directory | C:\Windows\system32\\ |
| Event Action | Process Create (rule: ProcessCreate) |

### 4.2 Process and Command-Line Analysis

**Process:**

`TrustedInstaller.exe`

**Process Path:**

```text
C:\Windows\servicing\TrustedInstaller.exe
```

**Parent Process:**

`services.exe`

**Command Line:**

```text
C:\Windows\servicing\TrustedInstaller.exe
```

**Working Directory:**

```text
C:\Windows\system32\
```

**Observations:**

- `TrustedInstaller.exe` is a legitimate Windows Modules Installer component.
- The executable is located in the expected Windows servicing directory.
- `services.exe` is the Windows Service Control Manager and commonly manages Windows services.
- The observed parent-child relationship is consistent with the normal TrustedInstaller service startup pattern.
- The command line contains no suspicious arguments, encoded commands, or script execution.
- No unusual execution path or obvious masquerading behavior is indicated by the supplied event.

### 4.3 Related Entities

| Entity Type | Value |
|---|---|
| Host | win-3449 |
| Process | TrustedInstaller.exe |
| Parent Process | services.exe |
| Process Path | C:\Windows\servicing\TrustedInstaller.exe |
| Process PID | 3535 |
| Parent PID | 3965 |

### 4.4 Suggested SIEM Queries

The following queries can be used to investigate the process creation event and correlate related activity. These are suggested queries and have not been confirmed as executed.

**Search for the process:**

```spl
index=* sourcetype=* "TrustedInstaller.exe"
```

**Search for the affected host:**

```spl
index=* host.name="win-3449"
```

**Search for the process and parent relationship:**

```spl
index=* process.name="TrustedInstaller.exe" process.parent.name="services.exe"
```

**Search for the process ID:**

```spl
index=* process.pid=3535
```

**Search for related process creation events:**

```spl
index=* host.name="win-3449" event.code=1
```

**Investigation Objective:**

- Verify whether TrustedInstaller.exe is consistently launched from the expected Windows servicing directory.
- Confirm the executable's digital signature and file integrity.
- Review the parent process and associated Windows service activity.
- Identify any unusual child processes created by TrustedInstaller.exe.
- Check for suspicious file modifications, privilege changes, or Windows Defender configuration changes around the event.

## 5. IOC Analysis

| Indicator | Value | Assessment |
|---|---|---|
| Host | win-3449 | Affected Windows endpoint |
| Process | TrustedInstaller.exe | Legitimate Windows component |
| Parent Process | services.exe | Expected Windows service manager |
| Process Path | C:\Windows\servicing\TrustedInstaller.exe | Expected servicing directory |
| Process PID | 3535 | Process identifier |
| Parent PID | 3965 | Parent process identifier |
| Command Line | C:\Windows\servicing\TrustedInstaller.exe | No suspicious arguments observed |
| Working Directory | C:\Windows\system32\\ | Standard Windows system directory |

**IOC Assessment:**

No confirmed malicious indicators were identified in the supplied Sysmon event.

The process name, executable location, parent process, and command line are consistent with legitimate Windows service activity.

The event does not provide evidence of process injection, privilege escalation, defense evasion, or execution of an attacker-controlled payload.

**Additional Validation:** The digital signature, file hash, and service configuration were not supplied and should be verified if further assurance is required.

## 6. Attack Timeline

| Time | Event |
|---|---|
| 12/03/2026 06:48:58.923 | Sysmon recorded a process creation event on win-3449 |
| 12/03/2026 06:48:58.923 | services.exe launched TrustedInstaller.exe |
| Dec 3, 2026 – 06:50 | SIEM generated Alert 1015 |
| During investigation | Process path, parent-child relationship, and command line reviewed |
| Final assessment | Alert classified as False Positive |

**Timeline Observation:**

The supplied Time of Activity matches the Sysmon event timestamp. No timestamp discrepancy was identified.

## 7. Investigation Findings

The investigation identified the following findings:

1. The event was generated by Sysmon Event ID 1, indicating process creation.
2. The affected host was `win-3449`.
3. The process created was `TrustedInstaller.exe` with PID `3535`.
4. The parent process was `services.exe` with PID `3965`.
5. TrustedInstaller.exe was executed from its expected location: `C:\Windows\servicing\TrustedInstaller.exe`.
6. The parent-child relationship is consistent with the normal Windows Modules Installer service startup pattern.
7. The command line contained no suspicious arguments, encoded PowerShell, script execution, or unusual flags.
8. No evidence of suspicious child processes, privilege escalation, or defense evasion was provided.
9. No indicators of malicious process execution were identified from the available event details.

### 7.1 Investigation Conclusion

The investigation found that `TrustedInstaller.exe` was launched by `services.exe` from the expected Windows servicing directory.

TrustedInstaller.exe is a legitimate Windows Modules Installer component, and its execution through the Service Control Manager is consistent with normal Windows operating system behavior.

The supplied command line contained no suspicious arguments or indications of malicious execution. No evidence of process injection, privilege escalation, or defense evasion was identified.

Therefore, the alert was classified as a **False Positive (FP)**.

**Note:** The executable's digital signature, hash, and exact service configuration were not independently verified. The classification is based on the supplied Sysmon event and its consistency with expected Windows behavior.

## 8. Alert Classification

<PRIVATE_PERSON>

**Classification: False Positive (FP)**

**Reason:**

- TrustedInstaller.exe is a legitimate Windows operating system component.
- The executable was launched from its expected Windows servicing directory.
- services.exe is the expected Windows Service Control Manager parent.
- The command line contains no suspicious arguments or additional payload execution.
- No indicators of malicious process behavior were identified.

The detection rule appears to have flagged a legitimate Windows service process relationship.

## 9. Escalation Decision

**Escalation Required: No**

**Reason:**

- No confirmed malicious process execution was identified.
- The process path and parent-child relationship are consistent with legitimate Windows behavior.
- No evidence of unauthorized access or privilege escalation was provided.
- No indicators of malware execution or defense evasion were observed.

The alert does not currently meet the criteria for escalation to the incident response team.

## 10. Recommended Remediation Actions

Although the alert is classified as a False Positive, the following validation and monitoring actions are recommended:

1. **Digital Signature Verification:** Verify that TrustedInstaller.exe has a valid Microsoft digital signature.
2. **File Integrity Check:** Compare the executable's hash and file metadata against a trusted Windows installation.
3. **Service Validation:** Confirm that the Windows Modules Installer service is configured correctly.
4. **Process Monitoring:** Monitor for unusual child processes or unexpected command-line arguments originating from TrustedInstaller.exe.
5. **System Activity Review:** Check for unexpected ownership changes, protected system file modifications, or Windows Defender configuration changes around the event.
6. **Detection Rule Tuning:** Review the parent-child detection logic to avoid repeatedly flagging legitimate Windows service startup behavior.

No endpoint isolation, credential reset, or malware-removal action is justified by the evidence currently available.

## 11. MITRE ATT&CK Mapping

**No confirmed MITRE ATT&CK technique identified.**

The supplied event represents a process creation activity consistent with legitimate Windows service behavior.

No evidence of malicious execution, privilege escalation, process injection, or defense evasion was identified.

Therefore, no ATT&CK technique is assigned to this alert.

## 12. Final Case Report

**Alert ID:** 1015

**Alert Name:** Suspicious Parent Child Relationship

**Severity:** Low

**Affected Host:** win-3449

**Process:** TrustedInstaller.exe

**Parent Process:** services.exe

**Process PID:** 3535

**Parent PID:** 3965

**Process Path:** C:\Windows\servicing\TrustedInstaller.exe

**Event Time:** 12/03/2026 06:48:58.923

**Investigation Summary:**

A process creation event was detected on host `win-3449`, where `services.exe` launched `TrustedInstaller.exe`. The SIEM generated an alert because the process was identified as having an uncommon parent-child relationship.

During the investigation, the process path, parent process, command line, and related event details were reviewed. TrustedInstaller.exe was found executing from its expected Windows servicing directory. Its parent process, services.exe, is the Windows Service Control Manager and is responsible for managing Windows services, including the Windows Modules Installer service.

The command line contained no suspicious arguments, encoded commands, script execution, or unusual flags. No evidence of process injection, privilege escalation, defense evasion, or attacker-controlled payload execution was identified in the supplied event.

The observed process relationship is consistent with legitimate Windows operating system behavior.

**Final Verdict:**

The alert is classified as a **False Positive (FP)** because the observed TrustedInstaller.exe execution and its parent-child relationship are consistent with normal Windows Modules Installer service activity.

**Escalation:** Not Required.

**Recommended Action:** Validate the executable's digital signature and file integrity, monitor related process activity, and fine-tune the detection rule to reduce false positives involving legitimate Windows service processes.

## 13. Alert Resolution

| Field | Status |
|---|---|
| Investigation Completed | Yes |
| Alert Classification | False Positive |
| Escalation Required | No |
| Remediation Required | No immediate remediation required |
| Case Documentation | Completed |
| Alert Closed in SIEM | Pending confirmation |

### Investigation Conclusion

Alert 1015 was investigated and classified as a **False Positive**.

The event involved `TrustedInstaller.exe`, a legitimate Windows Modules Installer component, being launched by `services.exe` from its expected Windows servicing directory. The supplied command line contained no suspicious arguments or evidence of malicious execution.

The alert was triggered by the process relationship detection logic, which should be reviewed to distinguish legitimate Windows service activity from suspicious process execution.

**Final Status:** False Positive – No Escalation Required.