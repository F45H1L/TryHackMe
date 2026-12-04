# Alert 1023 – Suspicious Parent Child Relationship

### 1. Alert Overview

| Field | Details |
|---|---|
| ID | 1023 |
| Alert Rule | Suspicious Parent Child Relationship |
| Severity | Low |
| Type | Process |
| Date | Dec 3rd 2026 at 06:56 |
| Status | Awaiting action |
| Description | A suspicious process with an uncommon parent-child relationship was detected in your environment. |
| datasource | sysmon |
| timestamp | 12/03/2026 06:54:41.923 |
| event.code | 1 |
| host.name | win-3450 |
| process.name | Robocopy.exe |
| process.pid | 8356 |
| process.parent.pid | 3728 |
| process.parent.name | powershell.exe |
| process.command_line | `"C:\Windows\system32\Robocopy.exe" . C:\Users\michael.ascot\downloads\exfiltration /E` |
| process.working_directory | `Z:\` |
| event.action | Process Create (rule: ProcessCreate) |

### 2. Alert Description

A suspicious process execution was detected on host `win-3450`, involving `Robocopy.exe` launched by `powershell.exe`.

Sysmon Event ID 1 recorded the creation of `Robocopy.exe` with PID `8356`. Its parent process was `powershell.exe` with PID `3728`, which was also responsible for launching the network-drive mapping command identified in Alert 1022.

The executed command was:

```cmd
"C:\Windows\system32\Robocopy.exe" . C:\Users\michael.ascot\downloads\exfiltration /E
```

The process was launched from the working directory `Z:\`, which had previously been mapped to:

```text
\\FILESRV-01\SSF-FinancialRecords
```

The `/E` option instructs Robocopy to copy subdirectories, including empty ones. Since the source directory is represented by `.`, the command appears intended to recursively copy the contents of the current working directory into:

```text
C:\Users\michael.ascot\downloads\exfiltration\
```

This is particularly suspicious because the destination directory is explicitly named `exfiltration` and the source is the previously mapped financial records share.

The activity also correlates with subsequent `nslookup.exe` activity involving the domain `haz4rdw4re.io`, as identified in the supplied investigation findings. This raises concern that the copied information may have been staged before an attempt to transfer data through DNS.

### 3. Initial Triage

**Initial Observations:**

- Sysmon Event ID 1 recorded the creation of `Robocopy.exe` on host `win-3450`.
- The process was launched by `powershell.exe` with PID `3728`.
- The process working directory was `Z:\`, previously mapped to `\\FILESRV-01\SSF-FinancialRecords`.
- The command used the `/E` option to recursively copy the source directory and its subdirectories.
- The destination was `C:\Users\michael.ascot\downloads\exfiltration\`, indicating a potential local staging location.
- The activity follows the network-share mapping identified in Alert 1022.
- Subsequent `nslookup.exe` activity involving `haz4rdw4re.io` raises concern about possible DNS-based data exfiltration.

**Entities Identified:**

| Entity Type | Value | Description |
|---|---|---|
| User | michael.ascot | User context associated with the activity |
| Hostname | win-3450 | Affected endpoint |
| Parent Process | powershell.exe (PID 3728) | Process responsible for launching Robocopy |
| Process | Robocopy.exe (PID 8356) | File-copying utility |
| Source Directory | Z:\ | Previously mapped network drive |
| Network Share | \\FILESRV-01\SSF-FinancialRecords | Potentially sensitive financial records share |
| Destination | C:\Users\michael.ascot\downloads\exfiltration\ | Local directory used as a potential staging location |
| Command | Robocopy.exe . ... /E | Recursive copy command |
| Related Domain | haz4rdw4re.io | Domain associated with subsequent suspicious DNS activity |
| Previous Alert | 1022 | Network drive mapping to financial records share |

### 4. SIEM Investigation

**Investigation Objective:**

The objective was to determine whether `Robocopy.exe` was used to copy information from the previously mapped financial records share into a local staging directory.

The investigation also aimed to correlate the Robocopy execution with the previous network-drive mapping activity and subsequent DNS requests involving `haz4rdw4re.io`.

Additional investigation is required to identify the files copied, determine whether sensitive information was staged, and establish whether any of the collected data was successfully transmitted outside the organization.

**Queries Executed:**

The following are suggested Splunk SPL queries for further investigation. They should be treated as proposed queries unless their execution and results have been independently confirmed.

**1. Identify Robocopy process execution**

```spl
index=* host.name="win-3450" event.code=1 process.name="Robocopy.exe"
| table _time host.name user.name process.name process.pid process.parent.name process.parent.pid process.command_line process.working_directory
| sort _time
```

**2. Investigate the parent PowerShell process**

```spl
index=* host.name="win-3450" process.name="powershell.exe"
| search process.pid=3728
| table _time host.name user.name process.name process.pid process.command_line process.parent.name
| sort _time
```

**3. Investigate files created in the exfiltration directory**

```spl
index=* host.name="win-3450" event.code=11
| search file.path="*\\downloads\\exfiltration\\*"
| table _time user.name process.name process.pid file.path event.action
| sort _time
```

**4. Investigate file-copying activity from the mapped network share**

```spl
index=* host.name="win-3450"
("Robocopy.exe" OR "SSF-FinancialRecords" OR "exfiltration")
| table _time host.name user.name process.name process.pid process.parent.name process.command_line file.path
| sort _time
```

**5. Investigate subsequent DNS activity**

```spl
index=* host.name="win-3450"
("haz4rdw4re.io" OR "nslookup.exe")
| table _time host.name user.name process.name process.command_line query.name query.type destination.ip
| sort _time
```

**6. Correlate the complete activity chain**

```spl
index=* host.name="win-3450"
("PowerView" OR "SSF-FinancialRecords" OR "Robocopy.exe" OR "exfiltration" OR "haz4rdw4re.io")
| table _time host.name user.name process.name process.pid process.parent.name process.command_line file.path query.name event.code
| sort _time
```

**Query Explanation:**

- The first query identifies the Robocopy process and retrieves its execution details, including the parent process, command line, and working directory.
- The second query investigates the PowerShell process responsible for launching Robocopy and helps establish whether it was involved in other suspicious operations.
- The third query searches Sysmon file creation events for files written into the local exfiltration directory.
- The fourth query correlates Robocopy execution with the financial records share and the local staging directory.
- The fifth query investigates DNS activity associated with `haz4rdw4re.io` and searches for evidence of subsequent DNS-based communication.
- The sixth query correlates the PowerView-related file creation, network-share mapping, file-copying activity, and DNS activity to investigate the overall attack sequence.

**Findings:**

- Sysmon Event ID 1 confirmed the creation of `Robocopy.exe` with PID `8356`.
- The parent process was `powershell.exe` with PID `3728`.
- The working directory was `Z:\`, previously mapped to `\\FILESRV-01\SSF-FinancialRecords`.
- The command used `/E` to recursively copy the source directory into the user's Downloads folder under `exfiltration`.
- The activity is directly related to the network-share mapping identified in Alert 1022.
- The supplied investigation findings identify subsequent `nslookup.exe` activity involving `haz4rdw4re.io`.
- The sequence is consistent with possible data collection, local staging, and subsequent DNS-based exfiltration.
- The process-creation event confirms that Robocopy was launched, but file-copy completion, the exact files copied, and successful external transmission require supporting file-system and network telemetry.

**Relevant Log Events:**

| Timestamp | Event Type | Source | Destination | Description |
|---|---|---|---|---|
| 12/03/2026 06:51:59.923 | Sysmon Event ID 11 – FileCreate | powershell.exe | Downloads\PowerView | Alert 1020 recorded PowerView-associated file creation. |
| 12/03/2026 06:53:54.923 | Sysmon Event ID 1 – ProcessCreate | powershell.exe (PID 3728) | net.exe (PID 5784) | Alert 1022 recorded the mapping of the financial records share to drive Z:. |
| 12/03/2026 06:54:41.923 | Sysmon Event ID 1 – ProcessCreate | powershell.exe (PID 3728) | Robocopy.exe (PID 8356) | Robocopy was launched from Z: to copy data into the local exfiltration directory. |
| 08/12/2026 18:22:30.017 | Reported Process Activity | Z:\ | Downloads\exfiltration | Supplied activity time for the Robocopy operation. |
| Subsequent – timestamp not provided | DNS Activity | nslookup.exe | haz4rdw4re.io | Supplied investigation findings identify subsequent DNS activity involving this domain; raw event details are required for verification. |

### 5. IOC Analysis

**Indicators Identified:**

| Indicator Type | Indicator | Analysis / Reputation |
|---|---|---|
| Host | win-3450 | Affected endpoint |
| User | michael.ascot | User context associated with the activity |
| Process | Robocopy.exe | Legitimate Windows file-copying utility that may be abused for bulk data collection |
| Parent Process | powershell.exe (PID 3728) | Parent process responsible for launching Robocopy |
| Source | Z:\ | Previously mapped network share |
| Network Share | \\FILESRV-01\SSF-FinancialRecords | Potentially sensitive financial records share |
| Destination | C:\Users\michael.ascot\downloads\exfiltration\ | Local directory used as a potential data staging location |
| Command | Robocopy.exe . ... /E | Recursive file-copying command |
| Domain | haz4rdw4re.io | Domain associated with subsequent suspicious DNS activity |
| Process | nslookup.exe | Windows DNS lookup utility associated with the reported subsequent activity |
| File Hash | Not available | No hashes supplied for the copied files |
| External IP | Not available | No destination IP supplied for the DNS activity |

**TryDetectThis Analysis:**

- Indicator: `haz4rdw4re.io`
- Threat Score: Not available.
- Verdict: Not independently verified.
- Additional Details: The domain was identified in the supplied investigation findings as being involved in subsequent suspicious DNS activity. Its reputation, DNS records, and associated infrastructure require independent verification.

**IOC Analysis Summary:**

The most significant indicators are the Robocopy command, its source directory, and its destination directory.

The command was executed from `Z:\`, which had previously been mapped to the financial records share. The `/E` option instructs Robocopy to include subdirectories, including empty ones, making the command consistent with recursive collection of the share's contents.

The destination directory is named `exfiltration`, suggesting that the copied data may have been staged locally before an attempt to transmit it elsewhere.

The subsequent `nslookup.exe` activity involving `haz4rdw4re.io` raises additional concern about possible DNS-based exfiltration.

The combined indicators suggest a potential data-theft workflow involving network-share access, local staging, and subsequent external communication. However, the exact files copied and successful transmission of data must be established using file-system, file-server, and DNS/network telemetry.

### 6. Attack Timeline

| Time | Event | Description |
|---|---|---|
| 12/03/2026 06:51:59.923 | PowerView-Associated File Creation | Alert 1020 identified PowerShell-related file creation in the user's Downloads directory. |
| 12/03/2026 06:53:54.923 | Network Drive Mapping | Alert 1022 identified PowerShell launching `net.exe` to map `\\FILESRV-01\SSF-FinancialRecords` to drive Z:. |
| 12/03/2026 06:54:41.923 | Data Collection / Staging | Alert 1023 recorded PowerShell launching Robocopy from Z: to copy the directory contents into the local exfiltration directory. |
| 08/12/2026 18:22:30.017 | Reported Robocopy Activity | Supplied activity time for the file-copying operation. |
| Subsequent – timestamp not provided | Potential DNS-Based Exfiltration | Subsequent `nslookup.exe` activity involving `haz4rdw4re.io` was identified in the supplied investigation findings. |

### 7. Investigation Findings

**Summary of Findings:**

The investigation identified suspicious file-copying activity on host `win-3450`, involving user `michael.ascot`.

Sysmon Event ID 1 recorded the creation of `Robocopy.exe` with PID `8356`, launched by `powershell.exe` with PID `3728`.

The command executed was:

```cmd
"C:\Windows\system32\Robocopy.exe" . C:\Users\michael.ascot\downloads\exfiltration /E
```

The process working directory was `Z:\`, which had previously been mapped to:

```text
\\FILESRV-01\SSF-FinancialRecords
```

This means the command appears intended to copy the contents of the mapped financial records share into a local directory named `exfiltration` under the user's Downloads folder.

This activity directly follows Alert 1022, where the same PowerShell parent process launched `net.exe` to map the financial records share to drive Z:.

The investigation findings also identify subsequent `nslookup.exe` activity involving `haz4rdw4re.io`. When considered alongside the preceding network-share mapping and Robocopy execution, this raises concern about a possible data collection and DNS-based exfiltration sequence.

The activity can be correlated as follows:

1. **Tool staging:** Alert 1020 identified PowerView-associated file creation in the user's Downloads directory.
2. **Network-share access:** Alert 1022 identified PowerShell mapping the financial records share to drive Z:.
3. **Data collection and staging:** Alert 1023 identified Robocopy executing from Z: and targeting a local directory named `exfiltration`.
4. **Potential external transmission:** Subsequent DNS activity involving `haz4rdw4re.io` was identified in the supplied findings.

The sequence strongly suggests an intentional workflow to collect sensitive information and prepare it for potential external transfer.

However, the available process-creation event does not establish whether Robocopy completed successfully or which files were copied. Likewise, the subsequent DNS activity requires packet-level or DNS-log analysis to determine whether data was transmitted and whether the activity represents successful exfiltration.

**Affected Entities:**

- User: michael.ascot
- Host: win-3450
- Department: Not provided
- IP Address: Not provided
- Parent Process: powershell.exe (PID 3728)
- Process: Robocopy.exe (PID 8356)
- Source: Z:\
- Network Share: \\FILESRV-01\SSF-FinancialRecords
- Destination: C:\Users\michael.ascot\downloads\exfiltration\
- Related Domain: haz4rdw4re.io
- Related Process: nslookup.exe
- Related Alerts: 1020 and 1022

**Attacker's Objectives:**

- Collect sensitive financial information from an internal network share.
- Stage copied information locally in preparation for external transfer.
- Potentially transmit collected information through DNS-based communication to external infrastructure.

These objectives are supported as likely explanations by the observed sequence, but successful data exfiltration and the attacker's identity have not yet been independently established.

### 8. Alert Classification

**Classification:** TRUE POSITIVE

**Reason for Classification:**

The activity is classified as a True Positive because `Robocopy.exe` was launched by PowerShell from the previously mapped Z: drive and executed a recursive copy command targeting a local directory explicitly named `exfiltration`.

The following evidence supports the classification:

1. **Suspicious process relationship:** PowerShell launched `Robocopy.exe` with PID `8356`, continuing the suspicious activity associated with the same parent process identified in Alert 1022.
2. **Sensitive source location:** The working directory was `Z:\`, previously mapped to `\\FILESRV-01\SSF-FinancialRecords`.
3. **Recursive file-copying operation:** The `/E` option instructs Robocopy to copy subdirectories, including empty ones.
4. **Suspicious destination:** The destination directory was `C:\Users\michael.ascot\downloads\exfiltration\`, suggesting local staging of collected information.
5. **Correlation with subsequent DNS activity:** The supplied investigation findings identify subsequent `nslookup.exe` activity involving `haz4rdw4re.io`, raising concern about possible external data transmission.

The combination of network-share access, recursive copying, local staging, and subsequent suspicious DNS activity is consistent with a malicious data-theft workflow.

The True Positive classification reflects the suspicious data-collection and staging activity. Successful copying and external exfiltration should be confirmed through additional forensic evidence.

### 9. Escalation Decision

**Escalation Required:** YES

**Reason:**

The activity demonstrates a likely malicious data-collection and staging workflow involving a potentially sensitive financial records share.

The sequence of network-share mapping, recursive copying into a local exfiltration directory, and subsequent DNS activity involving `haz4rdw4re.io` raises serious concern about possible unauthorized collection and transfer of organizational data.

This should be treated as a high-priority security incident because of the potential confidentiality impact.

Escalation is required to determine:

- Exactly which files were copied from the financial records share.
- Whether sensitive financial or business information was staged locally.
- Whether the copied files were subsequently transmitted outside the organization.
- Whether the DNS activity involving `haz4rdw4re.io` carried encoded or otherwise suspicious data.
- Whether the same user credentials were used for additional unauthorized access.
- Whether other endpoints or network shares were affected.

The incident should be escalated immediately to the incident response team, endpoint security team, and file-server administrators.

### 10. Recommended Remediation Actions

- Immediately isolate `win-3450` from the network to prevent further unauthorized data access or transmission.
- Preserve the contents of `C:\Users\michael.ascot\downloads\exfiltration\` for forensic analysis.
- Determine exactly which files were copied from `Z:\` and calculate hashes of the collected files.
- Review `\\FILESRV-01\SSF-FinancialRecords` access logs for activity associated with `michael.ascot`.
- Investigate the PowerShell process responsible for launching `Robocopy.exe`.
- Review Robocopy output logs, if available, to determine which files were successfully copied.
- Correlate the staged files with the subsequent DNS queries to determine whether any information was transmitted.
- Preserve DNS logs and packet captures associated with `haz4rdw4re.io`.
- Block `haz4rdw4re.io` and related infrastructure after validating the indicators, and monitor for further communication.
- Review and potentially reset credentials for `michael.ascot` based on the compromise assessment.
- Search the environment for similar Robocopy commands, the same destination directory, and related DNS activity.
- Investigate the endpoint for persistence, additional offensive tools, and other signs of compromise.
- Preserve relevant logs and forensic evidence for incident response and possible data-breach assessment.

### 11. MITRE ATT&CK Mapping

| Tactic | Technique ID | Technique Name | Relevance |
|---|---|---|---|
| Execution | T1059.001 | PowerShell | PowerShell launched Robocopy to perform the file-copying operation. |
| Collection | T1039 | Data from Network Shared Drive | Robocopy was launched from Z:, which was previously mapped to the financial records share. |
| Collection | T1074.001 | Local Data Staging | The command targeted a local directory named `exfiltration` for potential staging of collected files. |
| Exfiltration | T1048.003 | Exfiltration Over Unencrypted Non-C2 Protocol | Potentially relevant if DNS telemetry confirms that collected information was transmitted using a non-C2 protocol. |
| Command and Control | T1071.004 | Application Layer Protocol: DNS | Relevant to the subsequent DNS activity involving `haz4rdw4re.io` if it is confirmed to represent adversary communication. |

*The process execution and local staging intent are supported by the supplied command. Successful collection and DNS-based exfiltration require additional evidence before these techniques can be considered confirmed.*

### 12. Final Case Report

**Time of Activity:** `12/03/2026 06:54:41.923`

Related activity:
- Alert 1020 – PowerView-associated file creation.
- Alert 1022 – Network drive mapping.
- Alert 1023 – Robocopy execution and potential data staging.
- Subsequent DNS activity involving `haz4rdw4re.io` – Exact timestamp not provided.

The supplied activity time and primary Sysmon timestamp do not match and require verification.

**List of Affected Entities:**

- User: `michael.ascot`
- Host: `win-3450`
- Parent Process: `powershell.exe` (PID 3728)
- Process: `Robocopy.exe` (PID 8356)
- Source: `Z:\`
- Network Share: `\\FILESRV-01\SSF-FinancialRecords`
- Destination: `C:\Users\michael.ascot\downloads\exfiltration\`
- Related Process: `nslookup.exe`
- Related Domain: `haz4rdw4re.io`
- Related Alerts: 1020 and 1022

**Reason for Classification:**

The alert is classified as a True Positive because PowerShell launched Robocopy from the previously mapped financial records share and executed a recursive copy command targeting a local directory named `exfiltration`.

The subsequent DNS activity involving `haz4rdw4re.io` further raises concern about possible data exfiltration.

**Reason for Escalation:**

The activity may represent unauthorized collection and staging of sensitive financial information followed by an attempt to transmit the collected data externally.

The potential confidentiality impact is significant. Immediate incident response is required to establish which files were copied, whether data was transmitted, and whether other systems were affected.

**Recommended Remediation Actions:**

- Isolate `win-3450` from the network.
- Preserve and analyze the local exfiltration directory.
- Identify all files copied from the financial records share.
- Review file-server access logs and Robocopy execution details.
- Investigate the PowerShell process and related activity.
- Analyze DNS logs and packet captures involving `haz4rdw4re.io`.
- Block verified malicious infrastructure.
- Review and reset potentially compromised credentials.
- Search for similar activity across the environment.
- Investigate persistence and possible additional compromise.

**List of Attack Indicators:**

- IP Addresses: Not available.
- Domains: `haz4rdw4re.io`
- URLs: Not available.
- File Names: Files inside the local `exfiltration` directory; exact names not provided.
- File Paths: `C:\Users\michael.ascot\downloads\exfiltration\`
- Source: `Z:\`
- Network Share: `\\FILESRV-01\SSF-FinancialRecords`
- Process: `Robocopy.exe` (PID 8356).
- Parent Process: `powershell.exe` (PID 3728).
- Related Process: `nslookup.exe`.
- Command: `Robocopy.exe . C:\Users\michael.ascot\downloads\exfiltration /E`
- User Account: `michael.ascot`
- Host: `win-3450`
- File Hashes: Not available.

### 13. Alert Resolution

| Field | Result |
|---|---|
| Final Classification | TRUE POSITIVE |
| Escalation | Yes |
| Case Report Submitted | Yes |
| Alert Closed | No – Incident response and forensic investigation are pending |

**Investigation Conclusion:**

The investigation identified highly suspicious file-copying activity on host `win-3450`, involving user `michael.ascot`.

Sysmon Event ID 1 confirmed that PowerShell launched `Robocopy.exe` from the previously mapped Z: drive and executed a recursive copy command targeting `C:\Users\michael.ascot\downloads\exfiltration\`.

The source drive had previously been mapped to `\\FILESRV-01\SSF-FinancialRecords` in Alert 1022. This establishes a strong relationship between the network-share mapping and the subsequent file-copying operation.

The supplied investigation findings also identify subsequent `nslookup.exe` activity involving `haz4rdw4re.io`. When correlated with the earlier PowerView-associated file creation, network-share mapping, and local file staging, the sequence strongly suggests a possible data-theft workflow involving collection, staging, and attempted DNS-based exfiltration.

The alert is classified as a **True Positive** and requires immediate escalation. The endpoint should be isolated, the staged files preserved, and the file-server and DNS logs analyzed to establish the extent of data exposure.

Successful external transmission has not yet been independently confirmed. The incident should remain open until the copied data, DNS activity, potential exfiltration, and full scope of compromise have been investigated.

---

<!-- End of reusable alert template -->