# Alert 1034 – Suspicious Parent Child Relationship

## 1. Alert Overview

| Field | Details |
|---|---|
| Alert ID | 1034 |
| Alert Name | Suspicious Parent Child Relationship |
| Severity | High |
| Category | Process |
| Status | Awaiting Investigation / Escalation |
| Detection Source | Sysmon |
| Event ID | 1 – Process Create |
| Event Action | Process Create (rule: ProcessCreate) |
| Alert Time | Dec 3rd 2026 at 06:57 |
| Event Timestamp | 12/03/2026 06:55:55.923 |
| Affected Host | `win-3450` |
| User | `michael.ascot` |
| Parent Process | `powershell.exe` |
| Parent PID | `3728` |
| Child Process | `nslookup.exe` |
| Child PID | `3648` |
| Destination Domain | `haz4rdw4re.io` |
| Classification | TRUE POSITIVE |
| Escalation Required | YES |

## 2. Alert Description

The alert detected an unusual parent-child process relationship in which `powershell.exe` launched `nslookup.exe` on the affected endpoint.

The child process executed a DNS lookup using an encoded-looking subdomain of `haz4rdw4re.io`:

```cmd
"C:\Windows\system32\nslookup.exe" RmYjEyNGZiMTY1NjZlfQ==.haz4rdw4re.io
```

The process was created under PowerShell PID `3728`, with child PID `3648`.

This event is part of a broader sequence involving repeated DNS queries with changing encoded-looking subdomains. In combination with earlier suspicious PowerShell activity, access to the `SSF-FinancialRecords` network share, and Robocopy staging activity, it is consistent with suspected DNS-based data exfiltration.

## 3. Initial Triage

**Initial Observations:**

- A PowerShell process launched the legitimate Windows utility `nslookup.exe`.
- The DNS query targeted the external domain `haz4rdw4re.io`.
- The subdomain label `RmYjEyNGZiMTY1NjZlfQ==` appears encoded or obfuscated.
- Multiple `nslookup.exe` executions were observed with different query labels.
- The activity is associated with the same PowerShell parent process, PID `3728`, seen in earlier alerts.
- The recorded process working directory is `C:\Users\michael.ascot\downloads\`.
- The affected directory was also associated with earlier exfiltration-related activity.

**Entities Identified:**

| Entity Type | Value | Description |
|---|---|---|
| Host | `win-3450` | Affected Windows endpoint |
| User | `michael.ascot` | Account associated with the activity |
| Parent Process | `powershell.exe` | Launched the DNS lookup process |
| Parent PID | `3728` | PowerShell process identifier |
| Child Process | `nslookup.exe` | Windows DNS lookup utility |
| Child PID | `3648` | Process identifier for this execution |
| Domain | `haz4rdw4re.io` | Domain used in the DNS query |
| DNS Query Label | `RmYjEyNGZiMTY1NjZlfQ==` | Encoded-looking subdomain label |
| Working Directory | `C:\Users\michael.ascot\downloads\` | Recorded process working directory |
| Related Directory | `C:\Users\michael.ascot\downloads\exfiltration\` | Directory associated with earlier staging activity |

**Path Discrepancy:** The process telemetry records the working directory as `C:\Users\michael.ascot\downloads\`, while the affected-entities description associates the activity with `C:\Users\michael.ascot\downloads\exfiltration\`. These paths should be verified against the original Sysmon event and related process telemetry.

## 4. SIEM Investigation

**Investigation Objective:**

Determine whether the PowerShell-launched DNS lookup was part of an attempt to transfer staged data outside the environment and establish its relationship with the earlier financial-share access and file-staging activity.

**Queries Executed:**

The following are suggested Splunk searches for validating the activity. They have not been confirmed as executed. Adapt the index, sourcetype, and field names to the environment.

**1. Identify the suspicious process creation event**

```spl
index=* EventCode=1 host="win-3450"
| search process.name="nslookup.exe" process.parent.name="powershell.exe"
| table _time host user process.name process.pid process.parent.name process.parent.pid process.command_line process.working_directory
| sort _time
```

**2. Search for DNS queries to the suspicious domain**

```spl
index=* host="win-3450"
| search "haz4rdw4re.io"
| table _time host source destination query query_name process.name
| sort _time
```

**3. Correlate all processes launched by the PowerShell parent**

```spl
index=* host="win-3450"
| search process.parent.pid=3728 OR ParentProcessId=3728
| table _time process.name process.pid process.parent.name process.parent.pid process.command_line
| sort _time
```

**4. Identify related file-staging activity**

```spl
index=* host="win-3450"
| search "C:\\Users\\michael.ascot\\downloads\\exfiltration"
| table _time user process.name process.command_line file.path file.name
| sort _time
```

**5. Search for other endpoints communicating with the domain**

```spl
index=*
| search "haz4rdw4re.io"
| stats count values(host) as affected_hosts values(query) as dns_queries by source
```

**Query Explanation:**

- The first query identifies the suspicious `nslookup.exe` process and its parent process.
- The second searches available DNS telemetry for queries involving `haz4rdw4re.io`.
- The third correlates child processes with PowerShell PID `3728`.
- The fourth searches for evidence of files staged in the exfiltration directory.
- The fifth identifies whether other endpoints have contacted or queried the suspicious domain.

**Findings:**

- Sysmon Event ID 1 confirms the creation of `nslookup.exe` with PID `3648`.
- The recorded parent process is `powershell.exe`, PID `3728`.
- The command line contains the DNS query `RmYjEyNGZiMTY1NjZlfQ==.haz4rdw4re.io`.
- The event belongs to a series of suspicious DNS lookup executions using different encoded-looking subdomains.
- Previous alerts connect the same PowerShell parent process to network-share access and Robocopy staging activity.
- DNS resolution success and external receipt of the suspected data have not been independently verified from the supplied process-creation event.

**Relevant Log Events:**

| Timestamp | Event Type | Source | Destination | Description |
|---|---|---|---|---|
| 12/03/2026 06:53:54.923 | Process Create | `powershell.exe` | `net.exe` | Network drive mapped to the financial records share (Alert 1022) |
| 12/03/2026 06:54:41.923 | Process Create | `powershell.exe` | `Robocopy.exe` | Recursive file-copy command targeting the local exfiltration directory (Alert 1023) |
| 12/03/2026 06:54:52.923 | Process Create | `powershell.exe` | `net.exe` | Network drive disconnected (Alert 1024) |
| 12/03/2026 06:55:39.923 | Process Create | `powershell.exe` | Multiple `nslookup.exe` processes | Repeated DNS queries using encoded-looking subdomains (Alerts 1025–1032) |
| 12/03/2026 06:55:55.923 | Process Create | `powershell.exe` | `nslookup.exe` PID `3700` | Additional DNS lookup using another encoded-looking label (Alert 1033) |
| 12/03/2026 06:55:55.923 | Process Create | `powershell.exe` | `nslookup.exe` PID `3648` | DNS lookup using `RmYjEyNGZiMTY1NjZlfQ==.haz4rdw4re.io` (Alert 1034) |

*Note: Alerts 1033 and 1034 share the same event timestamp but have different child process IDs. The supplied telemetry does not establish their exact execution order.*

## 5. IOC Analysis

**Indicators Identified:**

| Indicator Type | Indicator | Analysis / Reputation |
|---|---|---|
| Domain | `haz4rdw4re.io` | Suspicious domain used in repeated DNS queries; external reputation not independently checked |
| Process | `nslookup.exe` | Legitimate Windows utility used in suspicious context |
| Parent Process | `powershell.exe` | Parent of repeated DNS lookup processes |
| Parent PID | `3728` | Consistent with the earlier suspicious execution chain |
| Child PID | `3648` | Process identifier for this alert |
| DNS Query Label | `RmYjEyNGZiMTY1NjZlfQ==` | Encoded-looking label; full content not verified |
| Working Directory | `C:\Users\michael.ascot\downloads\` | Recorded process working directory |
| Related Directory | `C:\Users\michael.ascot\downloads\exfiltration\` | Associated with earlier file-staging activity |

**TryDetectThis Analysis:**

- Indicator: `haz4rdw4re.io`
- Threat Score: Not provided
- Verdict: Not independently verified
- Additional Details: The domain is associated with repeated suspicious DNS query activity in the supplied investigation context. No external reputation result was provided.

**IOC Analysis Summary:**

The DNS query label `RmYjEyNGZiMTY1NjZlfQ==` resembles Base64-encoded data. Other labels observed in the same sequence, including `UEsDB...`, `U3VtbWFyeS...`, and `VEhNez...`, also appear encoded.

These patterns, combined with repeated DNS queries to the same domain and the earlier staging activity, support the suspected DNS exfiltration hypothesis.

However, the exact contents of this label have not been independently decoded or validated. Process creation telemetry alone does not prove that the DNS request succeeded or that data was received by an external system.

## 6. Attack Timeline

| Time | Event | Description |
|---|---|---|
| 12/03/2026 06:51:59.923 | PowerView file creation | PowerShell-related file creation observed in the user's Downloads directory (Alert 1020) |
| 12/03/2026 06:53:54.923 | Network share mapping | PowerShell launched `net.exe` to map `\\FILESRV-01\SSF-FinancialRecords` to drive Z: (Alert 1022) |
| 12/03/2026 06:54:41.923 | File staging | PowerShell launched Robocopy to recursively copy files from Z: into the local exfiltration directory (Alert 1023) |
| 12/03/2026 06:54:52.923 | Network share disconnection | PowerShell launched `net.exe` to disconnect drive Z: (Alert 1024) |
| 12/03/2026 06:55:39.923 | DNS query sequence | Multiple `nslookup.exe` processes launched by PowerShell using different encoded-looking subdomains (Alerts 1025–1032) |
| 12/03/2026 06:55:55.923 | Additional DNS query | `nslookup.exe` PID `3700` launched with another encoded-looking subdomain (Alert 1033) |
| 12/03/2026 06:55:55.923 | Additional DNS query | `nslookup.exe` PID `3648` launched with `RmYjEyNGZiMTY1NjZlfQ==.haz4rdw4re.io` (Alert 1034) |

## 7. Investigation Findings

**Summary of Findings:**

- A suspicious PowerShell process, PID `3728`, repeatedly launched `nslookup.exe`.
- The DNS lookup command in this alert targeted `haz4rdw4re.io` using an encoded-looking subdomain.
- Multiple related alerts show changing DNS query labels, suggesting that the process may be transmitting data through DNS requests.
- Earlier activity involved PowerView-related file creation and access to the `SSF-FinancialRecords` network share.
- Robocopy was launched from the mapped network drive with a recursive copy command targeting a directory named `exfiltration`.
- The sequence is consistent with reconnaissance, collection, local staging, and suspected DNS-based exfiltration.
- The supplied evidence does not independently establish the exact data transferred or confirm successful receipt by the external destination.

**Affected Entities:**

| Entity | Details |
|---|---|
| Host | `win-3450` |
| User | `michael.ascot` |
| Parent Process | `powershell.exe` (PID `3728`) |
| Child Process | `nslookup.exe` (PID `3648`) |
| Destination Domain | `haz4rdw4re.io` |
| Network Share | `\\FILESRV-01\SSF-FinancialRecords` |
| Staging Directory | `C:\Users\michael.ascot\downloads\exfiltration\` |
| Recorded Working Directory | `C:\Users\michael.ascot\downloads\` |

**Attacker's Objectives:**

The observed activity suggests the following possible objectives:

1. Perform reconnaissance using PowerView or related PowerShell tooling.
2. Access sensitive financial records stored on a network share.
3. Copy selected files into a local staging directory.
4. Encode or obfuscate collected data.
5. Transfer the staged information through DNS queries to an external domain, potentially avoiding conventional network monitoring controls.

These objectives are inferred from the correlated activity and require further forensic validation.

## 8. Alert Classification

**Classification:** TRUE POSITIVE

**Reason for Classification:**

This alert is classified as a True Positive because the process-creation event records PowerShell launching `nslookup.exe` with a changing, encoded-looking subdomain of `haz4rdw4re.io`.

The event is consistent with the broader sequence of repeated DNS lookups, suspicious PowerShell activity, sensitive network-share access, and local file staging.

Although `nslookup.exe` is a legitimate Windows utility, its repeated execution by the same suspicious PowerShell parent process with encoded-looking query labels is abnormal in this context.

The combined evidence strongly supports malicious DNS-based data-transfer activity, even though successful exfiltration has not yet been independently confirmed.

## 9. Escalation Decision

**Escalation Required:** YES

**Reason:**

This alert is part of a high-priority incident involving suspected unauthorized access to sensitive financial records and potential data exfiltration.

The repeated DNS queries to `haz4rdw4re.io`, combined with the earlier PowerView-related activity, network-share access, and Robocopy staging, indicate a likely attempt to transfer collected information outside the organization.

Immediate escalation to the incident response team is required to contain the endpoint, preserve forensic evidence, determine the scope of data exposure, and prevent further unauthorized communication.

## 10. Recommended Remediation Actions

1. Immediately isolate `win-3450` from the network while preserving the endpoint for forensic investigation.
2. Block and, where supported, sinkhole `haz4rdw4re.io` and related indicators at DNS, proxy, and firewall layers.
3. Preserve PowerShell, Sysmon, DNS, firewall, proxy, and endpoint detection logs.
4. Collect and investigate files located in `C:\Users\michael.ascot\downloads\exfiltration\`.
5. Determine whether the DNS labels contain encoded file contents or other sensitive information.
6. Review file-access auditing for `\\FILESRV-01\SSF-FinancialRecords` to identify which records were accessed or copied.
7. Search the environment for other endpoints querying `haz4rdw4re.io`.
8. Inspect PowerShell PID `3728`, including its command line, script content, execution history, and associated child processes.
9. Verify the actual working directory for this event against the original Sysmon telemetry.
10. Reset credentials associated with `michael.ascot` if compromise or credential exposure is suspected.
11. Assess the endpoint for persistence, privilege escalation, lateral movement, and additional malware.
12. Preserve relevant evidence and document the scope of any confirmed data exposure before removing malicious artifacts.

## 11. MITRE ATT&CK Mapping

| Tactic | Technique ID | Technique Name | Relevance |
|---|---|---|---|
| Execution | T1059.001 | PowerShell | PowerShell PID `3728` launched the suspicious DNS lookup processes. |
| Command and Control | T1071.004 | Application Layer Protocol: DNS | DNS was used to query an external domain with changing encoded-looking labels. |
| Exfiltration | T1048.003 | Exfiltration Over Unencrypted Non-C2 Protocol | Potentially applicable if DNS is confirmed as the channel for transferring collected information outside the environment. |
| Exfiltration | T1041 | Exfiltration Over C2 Channel | Conditional mapping if the DNS communication is confirmed to be part of an established command-and-control channel. |
| Command and Control | T1572 | Protocol Tunneling | Conditional mapping if investigation confirms that DNS requests were used to tunnel data. |
| Collection | T1039 | Data from Network Shared Drive | Relevant to the earlier access and collection activity involving the financial records share. |
| Collection | T1074.001 | Local Data Staging | Relevant to the earlier Robocopy activity targeting the local exfiltration directory. |

## 12. Final Case Report

**Time of Activity:**

12/03/2026 06:55:55.923

**List of Affected Entities:**

- Host: `win-3450`
- User: `michael.ascot`
- Parent Process: `powershell.exe` (PID `3728`)
- Child Process: `nslookup.exe` (PID `3648`)
- Destination Domain: `haz4rdw4re.io`
- Recorded Working Directory: `C:\Users\michael.ascot\downloads\`
- Related Staging Directory: `C:\Users\michael.ascot\downloads\exfiltration\`
- Related Network Share: `\\FILESRV-01\SSF-FinancialRecords`

**Reason for Classification:**

The alert is classified as a True Positive because PowerShell launched `nslookup.exe` with an encoded-looking subdomain targeting `haz4rdw4re.io`. The execution is consistent with multiple related DNS queries and a broader suspicious activity chain involving sensitive network-share access and local file staging.

**Reason for Escalation:**

The activity indicates a likely attempt to exfiltrate sensitive information through DNS queries. The potential exposure of financial records, repeated suspicious process executions, and possible use of DNS tunneling require immediate incident response.

**Recommended Remediation Actions:**

- Isolate the affected endpoint.
- Block or sinkhole the suspicious domain.
- Preserve relevant endpoint and network logs.
- Investigate and preserve the staged files.
- Analyze the DNS query labels and determine whether sensitive data was transmitted.
- Review network-share access and file-copy records.
- Search for related activity across other endpoints.
- Investigate PowerShell execution and possible persistence.
- Reset potentially compromised credentials.
- Complete a forensic assessment and document confirmed data exposure.

**List of Attack Indicators:**

- **IP Addresses:** Not provided.
- **Domains:** `haz4rdw4re.io`
- **URLs:** Not provided.
- **File Names:** PowerView-related PowerShell file; exact filename/path requires verification.
- **File Hashes:** Not provided.
- **Processes:** `powershell.exe`, `nslookup.exe`, `net.exe`, `Robocopy.exe`
- **Parent PID:** `3728`
- **Child PID:** `3648`
- **DNS Query:** `RmYjEyNGZiMTY1NjZlfQ==.haz4rdw4re.io`
- **Related DNS Labels:** `UEsDB...`, `U3VtbWFyeS...`, `AFBLAw...`, `AdAAAA...`, `VEhNez...`, `RmYjEyNGZiMTY1NjZlfQ==...`
- **Network Share:** `\\FILESRV-01\SSF-FinancialRecords`
- **Staging Directory:** `C:\Users\michael.ascot\downloads\exfiltration\`

## 13. Alert Resolution

| Field | Result |
|---|---|
| Final Classification | TRUE POSITIVE |
| Escalation | Yes |
| Case Report Submitted | Yes |
| Endpoint Containment | Recommended; completion not confirmed |
| Domain Blocking | Recommended; completion not confirmed |
| Forensic Investigation | Pending |
| Data Exfiltration Confirmation | Not independently verified |
| Alert Closed | No – pending containment and investigation |

**Investigation Conclusion:**

Alert 1034 confirms another suspicious execution of `nslookup.exe` launched by PowerShell PID `3728` on host `win-3450`. The process queried `haz4rdw4re.io` using the encoded-looking label `RmYjEyNGZiMTY1NjZlfQ==`.

This event further strengthens the suspected DNS-based exfiltration hypothesis when correlated with Alerts 1025–1033 and the preceding activity involving PowerView-related file creation, access to the financial records share, and Robocopy staging.

The overall sequence is consistent with an attack chain involving reconnaissance, access to sensitive data, local staging, and attempted external transfer through DNS.

**Final Decision:** TRUE POSITIVE – ESCALATION REQUIRED.

The incident should remain open until endpoint containment, DNS investigation, forensic analysis, and assessment of potential data exposure are completed. Successful external receipt of the suspected data has not yet been established by the available evidence.