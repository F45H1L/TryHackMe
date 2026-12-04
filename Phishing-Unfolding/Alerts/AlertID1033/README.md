# Alert 1033 – Suspicious Parent Child Relationship

## 1. Alert Overview

| Field | Details |
|---|---|
| Alert ID | 1033 |
| Alert Name | Suspicious Parent Child Relationship |
| Severity | High |
| Category | Process |
| Alert Status | Awaiting Investigation / Pending Containment |
| Alert Time | Dec 3rd 2026 at 06:57 |
| Event Timestamp | 12/03/2026 06:55:55.923 |
| Data Source | Sysmon |
| Event ID | 1 – Process Create |
| Host | `win-3450` |
| User | `michael.ascot` |
| Process | `nslookup.exe` |
| Process PID | `3700` |
| Parent Process | `powershell.exe` |
| Parent PID | `3728` |
| Destination Domain | `haz4rdw4re.io` |

## 2. Alert Description

The alert detected an unusual parent-child process relationship in which `powershell.exe` launched `nslookup.exe`.

The process command line contains an encoded-looking subdomain of `haz4rdw4re.io`:

```cmd
"C:\Windows\system32\nslookup.exe" VEhNezE0OTczMjFmNGY2ZjA1OWE1Mm.haz4rdw4re.io
```

The reported process working directory is:

```text
C:\Users\michael.ascot\downloads\
```

This differs from the `C:\Users\michael.ascot\downloads\exfiltration\` working directory recorded in several preceding alerts. This discrepancy should be verified against the original Sysmon event.

Although `nslookup.exe` is a legitimate Windows DNS utility, its repeated execution by PowerShell with changing encoded-looking subdomains is suspicious. The activity is also correlated with earlier PowerView-related activity, access to a sensitive financial records share, and local data staging.

## 3. Initial Triage

**Initial Observations:**

- PowerShell PID `3728` launched `nslookup.exe` PID `3700`.
- The command-line argument contains a changing subdomain of `haz4rdw4re.io`.
- The DNS label begins with `VEhNezE0OTczMjFmNGY2ZjA1OWE1Mm`, resembling Base64-encoded text.
- The event occurred at `06:55:55.923`, later than the preceding DNS-query events timestamped `06:55:39.923`.
- The reported working directory is the user's Downloads directory, not the `exfiltration` subdirectory.
- The activity follows multiple suspicious DNS-query executions from the same PowerShell parent process.

**Entities Identified:**

| Entity Type | Value | Description |
|---|---|---|
| Host | `win-3450` | Endpoint where the suspicious process was created |
| User | `michael.ascot` | Associated user account |
| Parent Process | `powershell.exe` | Process responsible for launching the DNS utility |
| Parent PID | `3728` | PowerShell process identifier |
| Child Process | `nslookup.exe` | DNS query utility |
| Child PID | `3700` | Process identifier for this alert |
| Domain | `haz4rdw4re.io` | Domain used in the DNS query |
| DNS Label | `VEhNezE0OTczMjFmNGY2ZjA1OWE1Mm` | Encoded-looking subdomain |
| Working Directory | `C:\Users\michael.ascot\downloads\` | Working directory reported in the Sysmon event |

## 4. SIEM Investigation

**Investigation Objective:**

Determine whether this DNS query is part of the suspected DNS-based data exfiltration sequence, establish why the process was launched from a different working directory, and identify whether staged sensitive information was transferred outside the environment.

**Suggested SIEM Queries (Splunk SPL):**

**Query 1 – Investigate the specific process creation event**

```spl
index=* host.name="win-3450" event.code=1
process.name="nslookup.exe"
process.pid=3700
| table @timestamp host.name user.name process.name process.pid
        process.parent.name process.parent.pid process.command_line
        process.working_directory
```

**Query 2 – Identify all DNS utility executions from the same parent process**

```spl
index=* host.name="win-3450" event.code=1
process.name="nslookup.exe"
process.parent.pid=3728
| table @timestamp process.name process.pid
        process.parent.name process.parent.pid
        process.command_line process.working_directory
| sort @timestamp
```

**Query 3 – Search for activity involving the suspicious domain**

```spl
index=* "haz4rdw4re.io"
| table _time host.name process.name process.command_line
        dns.question.name source.ip destination.ip
| sort _time
```

**Query 4 – Investigate the parent PowerShell process**

```spl
index=* host.name="win-3450"
process.name="powershell.exe"
process.pid=3728
| table _time user.name process.pid process.parent.name
        process.command_line process.working_directory
```

**Query 5 – Compare process working directories**

```spl
index=* host.name="win-3450" event.code=1
process.name="nslookup.exe"
process.parent.pid=3728
| stats count values(process.working_directory) as working_directories
        values(process.command_line) as commands
        by process.pid
```

**Query Explanation:**

- Query 1 retrieves the process creation event for `nslookup.exe` PID `3700`.
- Query 2 identifies other DNS utility executions associated with PowerShell PID `3728`.
- Query 3 searches available telemetry for communications involving `haz4rdw4re.io`.
- Query 4 investigates the parent PowerShell process and its execution details.
- Query 5 compares the working directories used by the different child processes to investigate the change from the `exfiltration` folder to the Downloads directory.

*Note: These are proposed investigation queries, not confirmed executed searches. Field names and index patterns may need adjustment to match the available Splunk data.*

**Findings:**

- Sysmon Event ID 1 confirms that PowerShell launched `nslookup.exe` PID `3700` with an encoded-looking subdomain.
- The child process shares parent PID `3728` with the DNS-query executions in Alerts 1025–1032.
- The event timestamp is 16 seconds later than the preceding cluster timestamp of `06:55:39.923`.
- The process working directory is reported as `C:\Users\michael.ascot\downloads\`, differing from the exfiltration directory reported in earlier events.
- The DNS label follows the same general pattern of changing encoded-looking subdomains.
- The event supports the suspected DNS-based exfiltration sequence, but does not independently prove successful DNS resolution or external data receipt.

**Relevant Log Events:**

| Timestamp | Event Type | Source | Description |
|---|---|---|---|
| 12/03/2026 06:54:41.923 | Process Create | Sysmon EID 1 | PowerShell launched Robocopy to stage files from the mapped financial records share. |
| 12/03/2026 06:54:52.923 | Process Create | Sysmon EID 1 | The mapped network drive was disconnected. |
| 12/03/2026 06:55:39.923 | Process Create | Sysmon EID 1 | Multiple `nslookup.exe` processes were reported under PowerShell PID `3728` in Alerts 1025–1032. |
| 12/03/2026 06:55:55.923 | Process Create | Sysmon EID 1 | PowerShell PID `3728` launched `nslookup.exe` PID `3700` with a query to `haz4rdw4re.io`. |

## 5. IOC Analysis

**Indicators Identified:**

| Indicator Type | Indicator | Analysis / Reputation |
|---|---|---|
| Domain | `haz4rdw4re.io` | Suspicious domain associated with repeated encoded-looking DNS queries |
| Process | `nslookup.exe` | Legitimate Windows utility used in a suspicious execution context |
| Parent Process | `powershell.exe` | Launched multiple DNS utility processes |
| Parent PID | `3728` | Shared parent process across related alerts |
| Child PID | `3700` | Process identifier associated with Alert 1033 |
| Working Directory | `C:\Users\michael.ascot\downloads\` | Downloads directory reported for this execution |
| DNS Label | `VEhNezE0OTczMjFmNGY2ZjA1OWE1Mm` | Encoded-looking subdomain; complete payload not verified |

**TryDetectThis Analysis:**

- Indicator: `haz4rdw4re.io`
- Threat Score: Not provided
- Verdict: Not independently verified
- Additional Details: The domain is suspicious based on its repeated use in the observed DNS-query sequence. No external reputation result was supplied.

**IOC Analysis Summary:**

The DNS label begins with `VEhNez`, which resembles Base64-encoded text. The exact contents of the complete label have not been verified.

The repeated use of changing subdomains under `haz4rdw4re.io`, combined with the PowerShell parent process and the earlier exfiltration-related activity, is consistent with suspected DNS tunneling or data exfiltration.

The change in working directory is an additional investigation point. It may reflect a change in the script's execution context, but the available event does not establish why it occurred.

## 6. Attack Timeline

| Time | Event | Description |
|---|---|---|
| 12/03/2026 06:51:59.923 | PowerView-related file creation – Alert 1020 | PowerShell-related file creation was detected in the user's Downloads directory. |
| 12/03/2026 06:53:54.923 | Network drive mapping – Alert 1022 | PowerShell launched `net.exe` to map the financial records share to drive `Z:`. |
| 12/03/2026 06:54:41.923 | Data staging – Alert 1023 | PowerShell launched Robocopy to copy contents from `Z:` into the local `exfiltration` directory. |
| 12/03/2026 06:54:52.923 | Network drive disconnection – Alert 1024 | The mapped `Z:` drive was disconnected. |
| 12/03/2026 06:55:39.923 | DNS query activity – Alerts 1025–1032 | Multiple `nslookup.exe` processes were launched by PowerShell PID `3728` with changing encoded-looking subdomains of `haz4rdw4re.io`. |
| 12/03/2026 06:55:55.923 | DNS query – Alert 1033 | PowerShell PID `3728` launched `nslookup.exe` PID `3700` with the DNS label `VEhNezE0OTczMjFmNGY2ZjA1OWE1Mm`. The reported working directory was the user's Downloads directory. |

## 7. Investigation Findings

**Summary of Findings:**

- PowerShell PID `3728` launched another instance of `nslookup.exe`, identified by PID `3700`.
- The DNS query used a changing encoded-looking subdomain of `haz4rdw4re.io`.
- The event occurred 16 seconds after the preceding group of DNS process events.
- The working directory reported for this event is `C:\Users\michael.ascot\downloads\`, unlike the `exfiltration` directory reported in earlier alerts.
- The activity follows a repeated pattern of suspicious DNS utility executions.
- Earlier alerts identify suspicious PowerView-related activity, network-share mapping, and Robocopy staging.
- The combined activity strongly suggests an attempted DNS-based data exfiltration operation.
- Successful transmission and the exact contents of any transferred data remain unverified.

**Affected Entities:**

| Entity | Details |
|---|---|
| Endpoint | `win-3450` |
| User Account | `michael.ascot` |
| Parent Process | `powershell.exe` – PID `3728` |
| Child Process | `nslookup.exe` – PID `3700` |
| Destination Domain | `haz4rdw4re.io` |
| Working Directory | `C:\Users\michael.ascot\downloads\` |
| Related Staging Directory | `C:\Users\michael.ascot\downloads\exfiltration\` |
| Network Share | `\\FILESRV-01\SSF-FinancialRecords` |
| Related Alerts | 1020, 1022–1032 |

**Attacker's Objectives:**

The suspected objective is to collect sensitive financial records from the network share, stage the files locally, and transfer information outside the environment through DNS queries.

The changing encoded-looking DNS labels may represent fragments of data transmitted through DNS requests. This behavior could be intended to conceal the transfer or bypass conventional network monitoring controls.

The later execution from the Downloads directory may indicate a change in the execution context or script behavior. Further PowerShell and process telemetry is required to establish its significance.

The exact payload and successful external receipt must be confirmed through DNS logs, network captures, and analysis of the staged files.

## 8. Alert Classification

**Classification:** TRUE POSITIVE

**Reason for Classification:**

This alert is classified as a True Positive because PowerShell PID `3728` launched `nslookup.exe` PID `3700` with an encoded-looking subdomain of `haz4rdw4re.io`.

The event follows the repeated DNS-query pattern identified in previous alerts and occurs in the context of suspicious network-share access and local data staging.

The shared PowerShell parent process and repeated use of changing DNS labels strongly support the suspected malicious activity. The working-directory difference is a detail requiring further investigation, but does not negate the broader suspicious pattern.

## 9. Escalation Decision

**Escalation Required:** YES

**Reason:**

The alert is part of a high-priority incident involving suspected collection and exfiltration of sensitive financial information.

Repeated DNS queries containing changing encoded-looking labels, combined with earlier network-share access and Robocopy staging activity, indicate a potential data breach.

The later process execution from a different working directory also requires investigation to determine whether the suspicious script changed its execution context or continued operating from another location.

Immediate containment and forensic investigation are required.

## 10. Recommended Remediation Actions

1. **Isolate the affected endpoint:** Immediately isolate `win-3450` from the network while preserving forensic evidence.
2. **Block suspicious infrastructure:** Block and investigate `haz4rdw4re.io` and related indicators at DNS, firewall, and proxy layers.
3. **Preserve forensic evidence:** Collect Sysmon, PowerShell, Windows Security, DNS, firewall, and proxy logs.
4. **Investigate staged files:** Examine `C:\Users\michael.ascot\downloads\exfiltration\` and identify all files copied or accessed.
5. **Investigate the working-directory change:** Compare this event with the previous `nslookup.exe` executions and verify the original Sysmon working-directory field.
6. **Analyze DNS payloads:** Recover complete DNS query logs and investigate whether the encoded-looking labels contain sensitive information.
7. **Review network-share activity:** Audit access to `\\FILESRV-01\SSF-FinancialRecords` and identify potentially exposed files.
8. **Investigate PowerShell execution:** Examine PID `3728`, command history, scripts, and related process activity.
9. **Search for additional affected systems:** Identify other endpoints communicating with `haz4rdw4re.io`.
10. **Secure user credentials:** Reset credentials associated with `michael.ascot` if compromise or credential exposure is suspected.
11. **Conduct a broader compromise assessment:** Investigate persistence, privilege escalation, lateral movement, and additional malicious tools.

## 11. MITRE ATT&CK Mapping

| Tactic | Technique ID | Technique Name | Relevance |
|---|---|---|---|
| Execution | T1059.001 | PowerShell | PowerShell PID `3728` launched the suspicious DNS utility. |
| Command and Control | T1071.004 | Application Layer Protocol: DNS | DNS queries containing changing encoded-looking subdomains were observed. |
| Exfiltration | T1048.003 | Exfiltration Over Unencrypted Non-C2 Protocol | Potentially applicable if DNS is confirmed to have transferred data outside an established C2 channel. |
| Exfiltration | T1041 | Exfiltration Over C2 Channel | Conditional mapping if the DNS activity is confirmed to be part of an established C2 channel. |
| Command and Control | T1572 | Protocol Tunneling | Conditional mapping if DNS tunneling is confirmed through network traffic analysis. |
| Collection | T1039 | Data from Network Shared Drive | Relevant to the preceding access to the financial records network share. |
| Collection | T1074.001 | Local Data Staging | Relevant to the preceding Robocopy activity and local exfiltration directory. |

## 12. Final Case Report

**Time of Activity:**

12/03/2026 06:55:55.923

**List of Affected Entities:**

- Host: `win-3450`
- User: `michael.ascot`
- Parent Process: `powershell.exe` (PID `3728`)
- Child Process: `nslookup.exe` (PID `3700`)
- Destination Domain: `haz4rdw4re.io`
- Working Directory: `C:\Users\michael.ascot\downloads\`
- Related Staging Directory: `C:\Users\michael.ascot\downloads\exfiltration\`
- Related Network Share: `\\FILESRV-01\SSF-FinancialRecords`
- Related Alerts: 1020, 1022, 1023, 1024, 1025, 1026, 1027, 1028, 1029, 1030, 1031, and 1032

**Reason for Classification:**

The alert is classified as a True Positive because PowerShell launched another `nslookup.exe` process with an encoded-looking DNS query directed at `haz4rdw4re.io`.

The event follows the same suspicious execution pattern identified in previous alerts. Its correlation with sensitive network-share access and local file staging provides additional evidence of attempted DNS-based data exfiltration.

**Reason for Escalation:**

The activity indicates a likely attempt to transfer sensitive information outside the organization's environment through DNS. The potential exposure of financial records makes this a high-priority security incident requiring immediate containment and forensic investigation.

**Recommended Remediation Actions:**

- Isolate `win-3450`.
- Block and investigate `haz4rdw4re.io`.
- Preserve endpoint and network forensic evidence.
- Investigate the staged files and determine their contents.
- Analyze DNS logs to reconstruct the suspected transfer.
- Review financial-share access logs.
- Investigate PowerShell PID `3728` and its execution history.
- Verify why the working directory differs from earlier DNS-query events.
- Search the environment for other systems communicating with the suspicious domain.
- Reset affected credentials if compromise is confirmed or suspected.
- Assess the environment for persistence and lateral movement.

**List of Attack Indicators:**

- **IP Addresses:** Not provided.
- **Domains:** `haz4rdw4re.io`
- **URLs:** Not provided.
- **File Names:** PowerView-related file (exact filename/path requires verification); staged files not individually identified.
- **File Hashes:** Not provided.
- **Processes:** `powershell.exe`, `nslookup.exe`
- **Process IDs:** PowerShell PID `3728`; `nslookup.exe` PID `3700`
- **Working Directory:** `C:\Users\michael.ascot\downloads\`
- **Related Staging Directory:** `C:\Users\michael.ascot\downloads\exfiltration\`
- **DNS Query Label:** `VEhNezE0OTczMjFmNGY2ZjA1OWE1Mm`
- **Related DNS Labels:** `UEsDB...`, `8AAAAbAAAAQ2xpZW50UG9ydGZvbGlv...`, `U3VtbWFyeS...`, `AFBLAw...`, `AdAAAAHQAAAEludmVzdG9yUHJlc2Vu...`, `RmYj...`, `dGF0aW9uMjAyMy5wcHR...`, and `8KKEotTs0rSSzJzM8zMjAy1isoKKkA`
- **Related Network Share:** `\\FILESRV-01\SSF-FinancialRecords`

## 13. Alert Resolution

| Field | Result |
|---|---|
| Final Classification | TRUE POSITIVE |
| Escalation | Yes |
| Case Report Submitted | Yes |
| Endpoint Containment | Recommended – confirmation pending |
| Domain Blocking | Recommended – confirmation pending |
| Data Exfiltration | Suspected – successful transfer not independently confirmed |
| Working Directory Discrepancy | Requires verification |
| Alert Closed | No – pending containment and forensic investigation |

**Investigation Conclusion:**

Alert 1033 identifies another suspicious execution of `nslookup.exe` by PowerShell PID `3728` on endpoint `win-3450`. The command contains the encoded-looking DNS label `VEhNezE0OTczMjFmNGY2ZjA1OWE1Mm`, directed at `haz4rdw4re.io`.

Unlike several preceding DNS-query events, this process was recorded with the working directory `C:\Users\michael.ascot\downloads\` rather than the `exfiltration` subdirectory. This difference should be verified and investigated as part of the endpoint analysis.

When correlated with Alerts 1020 and 1022–1032, this event contributes to a broader attack sequence involving suspicious PowerView-related activity, access to the `SSF-FinancialRecords` network share, local data staging through Robocopy, and repeated DNS queries containing changing encoded-looking strings.

The overall behavior strongly indicates an attempted DNS-based data exfiltration operation. The alert is therefore classified as a **TRUE POSITIVE** and requires escalation.

Immediate containment and forensic investigation are recommended. The incident should remain open until the organization determines what data was staged, whether any information was successfully transferred, and whether additional systems or accounts were compromised.