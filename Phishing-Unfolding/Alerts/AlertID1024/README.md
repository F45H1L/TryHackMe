# Alert 1024 – Network Drive Disconnected from a Local Drive

### 1. Alert Overview

| Field | Details |
|---|---|
| ID | 1024 |
| Alert Rule | Network drive disconnected from a local drive |
| Severity | Medium |
| Type | Execution |
| Date | Dec 3rd 2026 at 06:56 |
| Description | A network drive was disconnected from a local drive. Normally, this is not a cause for concern, but investigate further to determine if it is malicious. |
| datasource | sysmon |
| timestamp | 12/03/2026 06:54:52.923 |
| event.code | 1 |
| host.name | win-3450 |
| process.name | net.exe |
| process.pid | 8004 |
| process.parent.pid | 3728 |
| process.parent.name | powershell.exe |
| process.command_line | `"C:\Windows\system32\net.exe" use Z: /delete` |
| process.working_directory | `C:\Users\michael.ascot\downloads\` |
| event.action | Process Create (rule: ProcessCreate) |

### 2. Alert Description

A network-drive disconnection operation was detected on host `win-3450`.

Sysmon Event ID 1 recorded the creation of `net.exe` with PID `8004`, launched by `powershell.exe` with parent PID `3728`.

The command executed was:

```cmd
"C:\Windows\system32\net.exe" use Z: /delete
```

This command disconnects the mapped network drive `Z:`.

The drive had previously been mapped to:

```text
\\FILESRV-01\SSF-FinancialRecords
```

The process originated from the working directory:

```text
C:\Users\michael.ascot\downloads\
```

This activity is suspicious because the same PowerShell parent process was previously involved in mapping the financial records share and launching `Robocopy.exe` to copy its contents into a local directory named `exfiltration`.

The disconnection occurred at `12/03/2026 06:54:52.923`, approximately 59 seconds after the network-drive mapping event in Alert 1022 and only 11 seconds after the Robocopy process creation event in Alert 1023.

The timing suggests that the drive may have been disconnected after the suspected file-collection operation. This could represent an attempt to remove the temporary network connection after collecting information from the share.

### 3. Initial Triage

**Initial Observations:**

- Sysmon Event ID 1 recorded the creation of `net.exe` on host `win-3450`.
- The process was launched by `powershell.exe` with parent PID `3728`.
- The executed command was `net use Z: /delete`, which disconnects the mapped network drive.
- The drive had previously been mapped to `\\FILESRV-01\SSF-FinancialRecords`.
- The disconnection occurred approximately 59 seconds after the original mapping operation.
- The disconnection occurred only 11 seconds after the Robocopy process was created to copy data from `Z:\` into the local `exfiltration` directory.
- The activity is part of a suspicious sequence involving PowerView-associated file creation, network-share access, file staging, and drive disconnection.

**Entities Identified:**

| Entity Type | Value | Description |
|---|---|---|
| User | michael.ascot | User context associated with the activity |
| Hostname | win-3450 | Affected endpoint |
| Parent Process | powershell.exe (PID 3728) | Process responsible for launching the network commands |
| Child Process | net.exe (PID 8004) | Process responsible for disconnecting the mapped drive |
| Network Share | \\FILESRV-01\SSF-FinancialRecords | Potentially sensitive financial records share |
| Mapped Drive | Z: | Local drive previously mapped to the network share |
| Working Directory | C:\Users\michael.ascot\downloads\ | Working directory of the process |
| Command | net use Z: /delete | Command used to disconnect the mapped drive |
| Previous Alert | 1022 | Network drive mapping to the financial records share |
| Related Alert | 1023 | Robocopy execution targeting the local exfiltration directory |

### 4. SIEM Investigation

**Investigation Objective:**

The objective was to determine whether the network-drive disconnection was part of a suspicious sequence involving temporary access to the financial records share.

The investigation aimed to correlate the disconnection command with the previous network-drive mapping and Robocopy execution events, establish the duration of the mapped-drive session, and determine whether the disconnection occurred after the suspected file-copying operation.

Additional investigation is required to establish whether the Robocopy operation completed successfully, whether files were copied, and whether the subsequent DNS activity involving `haz4rdw4re.io` resulted in external data transmission.

**Queries Executed:**

The following are suggested Splunk SPL queries for further investigation. They should be treated as proposed queries unless their execution and results have been independently confirmed.

**1. Identify the network-drive disconnection process**

```spl
index=* host.name="win-3450" event.code=1 process.name="net.exe"
| search process.command_line="*Z:*delete*"
| table _time host.name user.name process.name process.pid process.parent.name process.parent.pid process.command_line process.working_directory
| sort _time
```

**2. Correlate network-drive mapping and disconnection**

```spl
index=* host.name="win-3450"
("SSF-FinancialRecords" OR "net use Z:")
| table _time host.name user.name process.name process.pid process.parent.name process.command_line
| sort _time
```

**3. Investigate the PowerShell parent process**

```spl
index=* host.name="win-3450" process.name="powershell.exe"
| search process.pid=3728
| table _time host.name user.name process.name process.pid process.command_line process.parent.name
| sort _time
```

**4. Correlate Robocopy execution with drive disconnection**

```spl
index=* host.name="win-3450"
("Robocopy.exe" OR "net use Z:")
| table _time host.name user.name process.name process.pid process.parent.pid process.command_line process.working_directory
| sort _time
```

**5. Investigate the local exfiltration directory**

```spl
index=* host.name="win-3450" event.code=11
| search file.path="*\\downloads\\exfiltration\\*"
| table _time host.name user.name process.name process.pid file.path event.action
| sort _time
```

**6. Correlate the complete suspicious activity sequence**

```spl
index=* host.name="win-3450"
("PowerView" OR "SSF-FinancialRecords" OR "Robocopy.exe" OR "exfiltration" OR "net use Z:" OR "haz4rdw4re.io")
| table _time host.name user.name process.name process.pid process.parent.name process.command_line file.path query.name event.code
| sort _time
```

**Query Explanation:**

- The first query identifies the `net.exe` process responsible for disconnecting the mapped network drive.
- The second query correlates the original mapping command with the subsequent disconnection command to establish the network-share access sequence.
- The third query investigates the PowerShell parent process to identify other commands launched during the suspicious activity.
- The fourth query correlates Robocopy execution with the drive-disconnection event to determine whether the disconnection followed the suspected file-copying operation.
- The fifth query searches for file creation events in the local exfiltration directory to identify files potentially staged from the network share.
- The sixth query correlates the PowerView-associated file creation, network-share mapping, Robocopy execution, drive disconnection, and subsequent DNS activity.

**Findings:**

- Sysmon Event ID 1 confirmed that `net.exe` was created with PID `8004`.
- The parent process was `powershell.exe` with PID `3728`.
- The command `net use Z: /delete` was executed to disconnect the mapped drive.
- The network drive had previously been mapped to `\\FILESRV-01\SSF-FinancialRecords`.
- The disconnection occurred approximately 59 seconds after the original mapping event.
- The disconnection occurred approximately 11 seconds after the Robocopy process creation event identified in Alert 1023.
- The activity is consistent with temporary access to the financial records share, followed by a suspected file-collection operation and network-drive disconnection.
- The supplied investigation findings also identify subsequent DNS activity involving `haz4rdw4re.io`.
- The available event confirms the disconnection command, but does not independently establish whether the copied files were successfully staged or transmitted externally.

**Relevant Log Events:**

| Timestamp | Event Type | Source | Destination | Description |
|---|---|---|---|---|
| 12/03/2026 06:51:59.923 | Sysmon Event ID 11 – FileCreate | powershell.exe | Downloads\PowerView | Alert 1020 identified PowerView-associated file creation. |
| 12/03/2026 06:53:54.923 | Sysmon Event ID 1 – ProcessCreate | powershell.exe (PID 3728) | net.exe (PID 5784) | Alert 1022 recorded the mapping of the financial records share to drive Z:. |
| 12/03/2026 06:54:41.923 | Sysmon Event ID 1 – ProcessCreate | powershell.exe (PID 3728) | Robocopy.exe (PID 8356) | Alert 1023 recorded Robocopy execution from Z: to the local exfiltration directory. |
| 12/03/2026 06:54:52.923 | Sysmon Event ID 1 – ProcessCreate | powershell.exe (PID 3728) | net.exe (PID 8004) | Alert 1024 recorded the disconnection of drive Z:. |
| Subsequent – timestamp not provided | DNS Activity | nslookup.exe | haz4rdw4re.io | Supplied investigation findings identify subsequent suspicious DNS activity involving this domain. |

### 5. IOC Analysis

**Indicators Identified:**

| Indicator Type | Indicator | Analysis / Reputation |
|---|---|---|
| Host | win-3450 | Affected endpoint |
| User | michael.ascot | User context associated with the activity |
| Parent Process | powershell.exe (PID 3728) | Process responsible for launching the network-drive mapping and disconnection commands |
| Process | net.exe (PID 8004) | Legitimate Windows networking utility used to disconnect the mapped drive |
| Network Share | \\FILESRV-01\SSF-FinancialRecords | Potentially sensitive financial records share |
| Mapped Drive | Z: | Local drive previously mapped to the network share |
| Command | net use Z: /delete | Command used to disconnect the mapped network drive |
| Working Directory | C:\Users\michael.ascot\downloads\ | Working directory associated with the disconnection process |
| Related Process | Robocopy.exe (PID 8356) | Process previously launched to copy data into the local exfiltration directory |
| Related Directory | C:\Users\michael.ascot\downloads\exfiltration\ | Potential local staging directory |
| Related Domain | haz4rdw4re.io | Domain associated with subsequent suspicious DNS activity |
| File Hash | Not available | No file hashes supplied |

**TryDetectThis Analysis:**

- Indicator: `\\FILESRV-01\SSF-FinancialRecords`
- Threat Score: Not available.
- Verdict: Not independently verified.
- Additional Details: The share name suggests potentially sensitive financial information. The suspicious context comes from its mapping, the subsequent Robocopy command, and the rapid disconnection. The share itself has not been independently classified as malicious.

**IOC Analysis Summary:**

The primary indicator is the execution of `net use Z: /delete` by `net.exe`, launched through the same PowerShell parent process involved in the previous network-share mapping and file-copying operations.

The command is a legitimate Windows operation when used for normal administration. However, its timing is suspicious in this case:

- The financial records share was mapped to drive Z:.
- Robocopy was launched from Z: to copy its contents into a local directory named `exfiltration`.
- The mapped drive was disconnected approximately 11 seconds after the Robocopy process was created.

This sequence is consistent with temporary network-share access followed by local data staging and disconnection.

The subsequent DNS activity involving `haz4rdw4re.io` raises further concern about possible external transmission of the collected information.

The drive-disconnection event is therefore suspicious in the context of the wider activity chain, rather than inherently malicious on its own.

### 6. Attack Timeline

| Time | Event | Description |
|---|---|---|
| 12/03/2026 06:51:59.923 | PowerView-Associated File Creation | Alert 1020 identified PowerShell-related file creation in the user's Downloads directory. |
| 12/03/2026 06:53:54.923 | Network Drive Mapping | Alert 1022 recorded PowerShell launching `net.exe` to map `\\FILESRV-01\SSF-FinancialRecords` to drive Z:. |
| 12/03/2026 06:54:41.923 | Data Collection / Staging | Alert 1023 recorded PowerShell launching Robocopy from Z: to copy the directory contents into the local exfiltration directory. |
| 12/03/2026 06:54:52.923 | Network Drive Disconnection | Alert 1024 recorded PowerShell launching `net.exe` to disconnect drive Z:. |
| Subsequent – timestamp not provided | Potential DNS-Based Exfiltration | Supplied investigation findings identify subsequent `nslookup.exe` activity involving `haz4rdw4re.io`. |

### 7. Investigation Findings

**Summary of Findings:**

The investigation identified suspicious network-drive disconnection activity on host `win-3450`, involving the user context `michael.ascot`.

Sysmon Event ID 1 recorded the creation of `net.exe` with PID `8004`, launched by `powershell.exe` with PID `3728`.

The command executed was:

```cmd
"C:\Windows\system32\net.exe" use Z: /delete
```

This command disconnected drive Z:, which had previously been mapped to:

```text
\\FILESRV-01\SSF-FinancialRecords
```

The disconnection is particularly significant because the same PowerShell parent process had previously launched Robocopy to copy the contents of the mapped drive into:

```text
C:\Users\michael.ascot\downloads\exfiltration\
```

The timeline establishes the following sequence:

1. **Tool staging – Alert 1020:** PowerView-associated file creation was detected in the user's Downloads directory.
2. **Network-share access – Alert 1022:** PowerShell launched `net.exe` to map the financial records share to drive Z:.
3. **Data collection and staging – Alert 1023:** PowerShell launched Robocopy from Z: to copy the source directory into the local exfiltration directory.
4. **Network-drive disconnection – Alert 1024:** PowerShell launched `net.exe` to disconnect drive Z: approximately 11 seconds after the Robocopy process was created.
5. **Potential external transmission:** Subsequent DNS activity involving `haz4rdw4re.io` was identified in the supplied investigation findings.

The timing and process relationships suggest that the drive was disconnected after the suspected collection operation, potentially to remove the temporary network connection.

This sequence is consistent with an organized data-collection and staging workflow, potentially followed by DNS-based exfiltration.

However, the available process-creation event does not prove that Robocopy completed successfully, nor does the disconnection event prove that the copied data was transmitted externally. File-server auditing, local file-system evidence, Robocopy output, and DNS or packet-capture analysis are required to establish the full impact.

**Affected Entities:**

- User: michael.ascot
- Host: win-3450
- Department: Not provided
- IP Address: Not provided
- Parent Process: powershell.exe (PID 3728)
- Child Process: net.exe (PID 8004)
- Related Process: Robocopy.exe (PID 8356)
- Network Share: \\FILESRV-01\SSF-FinancialRecords
- File Server: FILESRV-01
- Mapped Drive: Z:
- Working Directory: C:\Users\michael.ascot\downloads\
- Related Directory: C:\Users\michael.ascot\downloads\exfiltration\
- Related Domain: haz4rdw4re.io
- Related Alerts: 1020, 1022, and 1023

**Attacker's Objectives:**

- Access a potentially sensitive financial records share through a temporary network-drive mapping.
- Collect and stage information from the network share in a local directory.
- Disconnect the mapped drive after the suspected collection operation.
- Potentially transmit the staged information through DNS-based communication to external infrastructure.

These objectives are based on the observed activity sequence and remain subject to confirmation through forensic analysis.

### 8. Alert Classification

**Classification:** TRUE POSITIVE

**Reason for Classification:**

The alert is classified as a True Positive because the network-drive disconnection occurred as part of a suspicious sequence involving PowerView-associated file creation, network-share mapping, and recursive file-copying activity.

The following evidence supports the classification:

1. **Correlation with previous suspicious activity:** Alert 1020 identified PowerView-associated file creation on the same endpoint and user context.
2. **Previous network-share mapping:** Alert 1022 confirmed that PowerShell launched `net.exe` to map `\\FILESRV-01\SSF-FinancialRecords` to drive Z:.
3. **Related data-collection activity:** Alert 1023 identified Robocopy executing from Z: and targeting a local directory named `exfiltration`.
4. **Rapid disconnection:** Alert 1024 recorded the removal of drive Z: only 11 seconds after the Robocopy process creation event.
5. **Potential external communication:** Subsequent DNS activity involving `haz4rdw4re.io` raises concern about possible data exfiltration.

Although disconnecting a network drive is normally a legitimate administrative operation, the surrounding process activity and timing make this particular event suspicious.

The True Positive classification reflects the suspicious disconnection within a broader potential data-theft workflow. Successful data collection and external exfiltration must still be verified.

### 9. Escalation Decision

**Escalation Required:** YES

**Reason:**

The disconnection may represent the cleanup or termination of a temporary network-share connection after a suspected data-collection operation.

The sequence involving PowerView-associated file creation, access to a potentially sensitive financial records share, Robocopy execution into a local exfiltration directory, and subsequent drive disconnection raises serious concern about unauthorized collection of organizational information.

Escalation is required to determine:

- Whether the Robocopy operation completed successfully before the drive was disconnected.
- Which financial records were copied into the local exfiltration directory.
- Whether any staged information was subsequently transmitted externally.
- Whether the DNS activity involving `haz4rdw4re.io` carried encoded or otherwise suspicious data.
- Whether the user account `michael.ascot` was compromised or misused.
- Whether other endpoints or network shares were affected.

The incident should be escalated immediately to the incident response team, endpoint security team, and file-server administrators.

### 10. Recommended Remediation Actions

- Immediately isolate `win-3450` from the network to prevent further unauthorized access or data transmission.
- Preserve the contents of `C:\Users\michael.ascot\downloads\exfiltration\` for forensic analysis.
- Determine exactly which files were copied from `Z:\` before the drive was disconnected.
- Review file-access auditing on `\\FILESRV-01\SSF-FinancialRecords` for activity associated with `michael.ascot`.
- Verify whether the Robocopy operation completed successfully using available logs and file-system metadata.
- Investigate the PowerShell process responsible for launching the mapping, copying, and disconnection commands.
- Preserve DNS logs and packet captures involving `haz4rdw4re.io`.
- Correlate the staged files with subsequent DNS activity to determine whether information was transmitted externally.
- Block `haz4rdw4re.io` and related infrastructure after validating the indicators.
- Review and potentially reset credentials for `michael.ascot` based on the compromise assessment.
- Search the environment for similar network-drive mapping, Robocopy, and drive-disconnection sequences.
- Investigate the endpoint for persistence, additional offensive tools, and other signs of compromise.
- Preserve all relevant endpoint, file-server, and network logs for forensic analysis and possible data-breach assessment.

### 11. MITRE ATT&CK Mapping

| Tactic | Technique ID | Technique Name | Relevance |
|---|---|---|---|
| Execution | T1059.001 | PowerShell | PowerShell launched `net.exe` to disconnect the mapped network drive. |
| Collection | T1039 | Data from Network Shared Drive | The drive being disconnected had previously been used as the source for the Robocopy operation. |
| Collection | T1074.001 | Local Data Staging | The preceding Robocopy command targeted a local directory named `exfiltration`. |
| Exfiltration | T1048.003 | Exfiltration Over Unencrypted Non-C2 Protocol | Potentially relevant if DNS telemetry confirms that collected information was transmitted using a non-C2 protocol. |
| Command and Control | T1071.004 | Application Layer Protocol: DNS | Relevant to the subsequent DNS activity involving `haz4rdw4re.io`, if confirmed as adversary communication. |

*The network-drive disconnection and process relationship are confirmed by the supplied event. The collection and exfiltration techniques describe the wider suspected activity chain and require additional evidence to establish successful execution.*

### 12. Final Case Report

**Time of Activity:**

`12/03/2026 06:54:52.923`

Related activity:
- Alert 1020 – PowerView-associated file creation at `06:51:59.923`.
- Alert 1022 – Network-drive mapping at `06:53:54.923`.
- Alert 1023 – Robocopy process creation at `06:54:41.923`.
- Alert 1024 – Network-drive disconnection at `06:54:52.923`.
- Subsequent DNS activity involving `haz4rdw4re.io` – Exact timestamp not provided.

The drive was disconnected approximately 59 seconds after mapping and 11 seconds after the Robocopy process creation event.

**List of Affected Entities:**

- User: `michael.ascot`
- Host: `win-3450`
- Parent Process: `powershell.exe` (PID 3728)
- Child Process: `net.exe` (PID 8004)
- Related Process: `Robocopy.exe` (PID 8356)
- Network Share: `\\FILESRV-01\SSF-FinancialRecords`
- File Server: `FILESRV-01`
- Mapped Drive: `Z:`
- Working Directory: `C:\Users\michael.ascot\downloads\`
- Local Staging Directory: `C:\Users\michael.ascot\downloads\exfiltration\`
- Related Domain: `haz4rdw4re.io`
- Related Alerts: 1020, 1022, and 1023

**Reason for Classification:**

The activity is classified as a True Positive because PowerShell launched `net.exe` to disconnect the previously mapped financial records share shortly after Robocopy was launched from that drive to copy its contents into a local exfiltration directory.

The timing and relationship with the previous alerts make this a suspicious activity within a potential data-theft sequence.

**Reason for Escalation:**

The activity may indicate that a temporary network-share connection was removed after collecting sensitive financial information. When correlated with the subsequent DNS activity involving `haz4rdw4re.io`, it raises concern about possible external transmission of collected data.

Immediate incident response is required to determine the extent of data collection and potential exfiltration.

**Recommended Remediation Actions:**

- Isolate `win-3450` from the network.
- Preserve and analyze the local exfiltration directory.
- Identify files copied from the financial records share.
- Verify Robocopy completion and review file-server access logs.
- Investigate PowerShell and related process activity.
- Analyze DNS logs and packet captures involving `haz4rdw4re.io`.
- Block verified malicious infrastructure.
- Review and reset potentially compromised credentials.
- Search for similar activity across the environment.
- Preserve forensic evidence and investigate possible data exposure.

**List of Attack Indicators:**

- IP Addresses: Not available.
- Domains: `haz4rdw4re.io`
- URLs: Not available.
- File Names: `PowerView.ps1` (related indicator from Alert 1020; exact filename requires verification).
- File Paths: `C:\Users\michael.ascot\downloads\`
- Staging Directory: `C:\Users\michael.ascot\downloads\exfiltration\`
- Network Share: `\\FILESRV-01\SSF-FinancialRecords`
- File Server: `FILESRV-01`
- Mapped Drive: `Z:`
- Process: `net.exe` (PID 8004).
- Parent Process: `powershell.exe` (PID 3728).
- Related Process: `Robocopy.exe` (PID 8356).
- Disconnection Command: `net use Z: /delete`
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

The investigation identified suspicious network-drive disconnection activity on host `win-3450`, involving user `michael.ascot`.

Sysmon Event ID 1 confirmed that PowerShell launched `net.exe` to execute `net use Z: /delete`, disconnecting the previously mapped financial records share.

This event is directly connected to the preceding activity identified in Alerts 1020, 1022, and 1023. The sequence involved PowerView-associated file creation, mapping the financial records share to drive Z:, launching Robocopy to stage its contents in a local directory named `exfiltration`, and subsequently disconnecting the network drive.

The disconnection occurred approximately 11 seconds after the Robocopy process creation event, suggesting that the temporary network connection may have been removed after the suspected collection operation.

The supplied investigation findings also identify subsequent DNS activity involving `haz4rdw4re.io`, raising concern about possible DNS-based data exfiltration.

The alert is classified as a **True Positive** and requires escalation. The endpoint should be isolated, the staged files preserved, and the file-server and DNS logs investigated to establish the extent of data exposure.

Although the activity strongly suggests a data-collection and staging workflow, successful file copying and external transmission must still be confirmed through forensic evidence. The incident should remain open until the full scope of the suspected data theft has been established.

---

<!-- End of reusable alert template -->