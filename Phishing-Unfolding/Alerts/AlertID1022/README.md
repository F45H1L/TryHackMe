# Alert 1022 – Network Drive Mapped to a Local Drive

### 1. Alert Overview

| Field | Details |
|---|---|
| ID | 1022 |
| Alert Rule | Network drive mapped to a local drive |
| Severity | Medium |
| Type | Execution |
| Date | Dec 3rd 2026 at 06:55 |
| Description | A network drive was mapped to a local drive. Normally, this is not a cause for concern, but investigate further to determine if it is malicious. |
| datasource | sysmon |
| timestamp | 12/03/2026 06:53:54.923 |
| event.code | 1 |
| host.name | win-3450 |
| process.name | net.exe |
| process.pid | 5784 |
| process.parent.pid | 3728 |
| process.parent.name | powershell.exe |
| process.command_line | `"C:\Windows\system32\net.exe" use Z: \\FILESRV-01\SSF-FinancialRecords` |
| process.working_directory | `C:\Users\michael.ascot\downloads\` |
| event.action | Process Create (rule: ProcessCreate) |

### 2. Alert Description

A network drive mapping operation was detected on host `win-3450`.

Sysmon Event ID 1 recorded the creation of `net.exe` with PID `5784`, launched by `powershell.exe` with parent PID `3728`.

The command executed was:

```cmd
net use Z: \\FILESRV-01\SSF-FinancialRecords
```

This command maps the network share `\\FILESRV-01\SSF-FinancialRecords` to the local drive letter `Z:`.

The activity originated from the working directory:

```text
C:\Users\michael.ascot\downloads\
```

This event is particularly concerning because it follows Alert 1020, which recorded the creation of a PowerView-associated PowerShell file in the same user's Downloads directory on the same endpoint.

The target share appears to contain financial records, making it a potentially sensitive internal resource. The reported subsequent disconnection of the mapped drive approximately one minute later also requires investigation.

The combination of suspicious tool staging, PowerShell-launched network-share mapping, and reported rapid disconnection may indicate unauthorized access to internal resources.

### 3. Initial Triage

**Initial Observations:**

- Sysmon Event ID 1 recorded the creation of `net.exe` on host `win-3450`.
- The process was launched by `powershell.exe`, indicating that the network-drive mapping was initiated through a PowerShell process.
- The command mapped `\\FILESRV-01\SSF-FinancialRecords` to drive letter `Z:`.
- The process working directory was the Downloads folder of user `michael.ascot`.
- The activity occurred shortly after Alert 1020, which identified PowerView-associated file creation on the same endpoint.
- The supplied investigation details report that the mapped drive was subsequently disconnected using `net use Z: /delete`.
- The mapping and reported disconnection raise concern about possible temporary access to sensitive financial records.

**Entities Identified:**

| Entity Type | Value | Description |
|---|---|---|
| User | michael.ascot | User context associated with the activity |
| Hostname | win-3450 | Affected endpoint |
| Process | powershell.exe | Parent process that launched the network mapping command |
| Child Process | net.exe (PID 5784) | Process responsible for mapping the network drive |
| Parent PID | 3728 | PID of the PowerShell parent process |
| Network Share | \\FILESRV-01\SSF-FinancialRecords | Potentially sensitive financial records share |
| Mapped Drive | Z: | Local drive letter assigned to the network share |
| Working Directory | C:\Users\michael.ascot\downloads\ | Working directory of the process |
| File Server | FILESRV-01 | Server hosting the network share |
| Previous Alert | 1020 | PowerView-associated file creation on the same endpoint |

### 4. SIEM Investigation

**Investigation Objective:**

The objective was to determine how the network-drive mapping was initiated, identify the user and endpoint involved, and establish whether the activity was connected to the earlier PowerView-related file creation.

The investigation should also determine whether the user accessed, copied, modified, or transferred files from the financial records share during the mapped-drive interval.

Additional investigation is required to establish whether the activity was authorized and whether other suspicious commands or network connections occurred during the same period.

**Queries Executed:**

The following are suggested Splunk SPL queries for further investigation. They should be treated as proposed queries unless their execution and results have been independently confirmed.

**1. Identify the network-drive mapping process**

```spl
index=* host.name="win-3450" event.code=1 process.name="net.exe"
| search process.command_line="*SSF-FinancialRecords*"
| table _time host.name user.name process.name process.pid process.parent.name process.parent.pid process.command_line process.working_directory
| sort _time
```

**2. Investigate PowerShell activity around the mapping event**

```spl
index=* host.name="win-3450" process.name="powershell.exe"
| table _time user.name process.name process.pid process.parent.name process.command_line
| sort _time
```

**3. Search for network-drive mapping and removal commands**

```spl
index=* host.name="win-3450"
("net use Z:" OR "SSF-FinancialRecords" OR "FILESRV-01")
| table _time host.name user.name process.name process.command_line event.code
| sort _time
```

**4. Investigate access to the financial records share**

```spl
index=* ("SSF-FinancialRecords" OR "FILESRV-01")
("michael.ascot" OR "win-3450")
| table _time host.name user.name source.ip destination.ip file.path file.name process.name event.action
| sort _time
```

**5. Investigate file access and modification activity**

```spl
index=* host.name="FILESRV-01"
("SSF-FinancialRecords" OR "michael.ascot")
| table _time user.name source.ip file.path file.name event.action access_mask
| sort _time
```

**6. Correlate the activity with the earlier PowerView alert**

```spl
index=* host.name="win-3450"
("PowerView" OR "SSF-FinancialRecords" OR "net use" OR "powershell.exe")
| table _time user.name process.name process.pid process.parent.name process.command_line file.path event.code
| sort _time
```

**Query Explanation:**

- The first query identifies the process responsible for mapping the financial records share and retrieves its parent process, command line, and working directory.
- The second query examines PowerShell activity around the network-drive mapping to identify other commands that may be related to the operation.
- The third query searches for both the mapping and reported removal commands to establish the complete drive-mapping sequence.
- The fourth query searches available telemetry for activity involving the financial records share and the affected user or endpoint.
- The fifth query investigates possible file access, modification, or other operations on the file server. It requires relevant file-server auditing data to be available in the SIEM.
- The sixth query correlates the network-share activity with the earlier PowerView-related file creation to investigate whether both alerts belong to the same activity sequence.

**Findings:**

- Sysmon Event ID 1 confirmed that `net.exe` was created on `win-3450`.
- The process was launched by `powershell.exe` with parent PID `3728`.
- The command mapped `\\FILESRV-01\SSF-FinancialRecords` to drive letter `Z:`.
- The process working directory was `C:\Users\michael.ascot\downloads\`.
- The supplied investigation details report that the drive was subsequently disconnected using `net use Z: /delete`.
- The activity occurred shortly after Alert 1020, which identified PowerView-associated file creation on the same host and user context.
- The available process-creation event confirms the mapping command, but file access, copying, modification, and exfiltration have not yet been established from the supplied evidence.

**Relevant Log Events:**

| Timestamp | Event Type | Source | Destination | Description |
|---|---|---|---|---|
| 12/03/2026 06:51:59.923 | Sysmon Event ID 11 – FileCreate | powershell.exe | Downloads\PowerView | Previous Alert 1020 recorded PowerShell-related file creation in the user's Downloads directory. |
| 12/03/2026 06:53:54.923 | Sysmon Event ID 1 – ProcessCreate | powershell.exe (PID 3728) | net.exe (PID 5784) | PowerShell launched `net.exe` to map the financial records share to drive Z:. |
| 08/12/2026 18:22:41.017 | Reported Drive Removal | User/process activity | Z: | Supplied investigation details report `net use Z: /delete`; the corresponding raw event was not included. |

**Timestamp Note:** The supplied primary Sysmon event timestamp is `12/03/2026 06:53:54.923`, while the supplied Time of Activity is `08/12/2026 18:21:43.017 – 18:22:41.017`. These values do not match. Both are preserved here pending timestamp and timezone verification.

### 5. IOC Analysis

**Indicators Identified:**

| Indicator Type | Indicator | Analysis / Reputation |
|---|---|---|
| Host | win-3450 | Affected endpoint |
| User | michael.ascot | User context associated with the activity |
| Process | powershell.exe | Legitimate Windows interpreter that can be abused to automate unauthorized activity |
| Process | net.exe | Legitimate Windows networking utility used to map network shares |
| Process Command | `net use Z: \\FILESRV-01\SSF-FinancialRecords` | Maps the specified network share to drive Z: |
| Network Share | `\\FILESRV-01\SSF-FinancialRecords` | Potentially sensitive financial records share requiring access validation |
| Mapped Drive | Z: | Drive letter assigned to the network share |
| Reported Command | `net use Z: /delete` | Removes the mapped drive; requires raw event verification |
| Working Directory | `C:\Users\michael.ascot\downloads\` | User Downloads directory from which the process was launched |
| Previous Indicator | PowerView.ps1 | PowerView-associated file identified in Alert 1020; exact filename and contents require verification |
| File Hash | Not available | No hash supplied for the PowerView-associated file |
| External IP / Domain | Not available | No external network indicators supplied |

**TryDetectThis Analysis:**

- Indicator: `\\FILESRV-01\SSF-FinancialRecords`
- Threat Score: Not available.
- Verdict: Not independently verified.
- Additional Details: The share name suggests financial records, but its sensitivity, ownership, access permissions, and reputation have not been independently established. Its access should be reviewed against the user's authorization.

**IOC Analysis Summary:**

The primary indicators are the PowerShell-to-`net.exe` process relationship, the network-share mapping command, the financial records share name, and the associated user Downloads directory.

Neither `powershell.exe` nor `net.exe` is inherently malicious. Both are legitimate Windows components. However, their use in this context is suspicious because the mapping activity follows the PowerView-associated file creation detected in Alert 1020.

The reported rapid disconnection may indicate temporary access to the share, but it does not prove that data was copied, deleted, or exfiltrated.

The activity should be investigated as potentially unauthorized access to internal resources.

### 6. Attack Timeline

| Time | Event | Description |
|---|---|---|
| 12/03/2026 06:51:59.923 | PowerView-Associated File Creation | Alert 1020 recorded a PowerShell file creation event in the Downloads directory of `michael.ascot` on `win-3450`. |
| 12/03/2026 06:53:54.923 | Network Drive Mapping | PowerShell launched `net.exe` to map `\\FILESRV-01\SSF-FinancialRecords` to drive Z:. |
| 08/12/2026 18:21:43.017 | Reported Start of Activity Window | The supplied investigation details identify this as the beginning of the network-drive activity window. |
| 08/12/2026 18:22:41.017 | Reported Drive Removal | The supplied details report that the mapped drive was disconnected using `net use Z: /delete`. The corresponding raw event requires verification. |

### 7. Investigation Findings

**Summary of Findings:**

The investigation identified suspicious network-drive mapping activity on host `win-3450`, involving the user context `michael.ascot`.

Sysmon Event ID 1 recorded the creation of `net.exe` with PID `5784`, launched by `powershell.exe` with parent PID `3728`.

The command executed was:

```cmd
net use Z: \\FILESRV-01\SSF-FinancialRecords
```

This operation mapped the network share `\\FILESRV-01\SSF-FinancialRecords` to drive letter `Z:`.

The activity originated from the user's Downloads directory, which is significant because Alert 1020 had previously identified PowerView-associated file creation in the same directory on the same endpoint.

The sequence raises concern that the PowerView-associated tool may have been introduced before an attempt to access internal network resources.

The supplied investigation details also report that the mapped drive was removed approximately one minute later using:

```cmd
net use Z: /delete
```

This could represent temporary access followed by disconnection. However, the corresponding raw process event and file-server access logs have not been supplied, so the drive-removal action and any subsequent data access must be independently verified.

The combination of PowerView-associated file staging, PowerShell-launched network-share mapping, and reported rapid disconnection is suspicious and may indicate unauthorized access to a potentially sensitive financial records share.

**Affected Entities:**

- User: michael.ascot
- Host: win-3450
- Department: Not provided
- IP Address: Not provided
- Parent Process: powershell.exe (PID 3728)
- Child Process: net.exe (PID 5784)
- Network Share: \\FILESRV-01\SSF-FinancialRecords
- File Server: FILESRV-01
- Mapped Drive: Z:
- Working Directory: C:\Users\michael.ascot\downloads\
- Related Alert: 1020 – PowerShell Script in Downloads Folder

**Attacker's Objectives:**

Potential objectives if the activity was unauthorized:

- Gain access to sensitive financial records stored on an internal network share.
- Identify and collect valuable organizational information for further exploitation.
- Stage or prepare access to internal resources as part of a broader reconnaissance or lateral-movement operation.

These objectives are potential explanations for the observed activity, not confirmed attacker actions. File access and data collection must be established through additional evidence.

### 8. Alert Classification

**Classification:** TRUE POSITIVE

**Reason for Classification:**

The activity is suspicious because it follows the creation of a PowerView-associated PowerShell file in the same user's Downloads directory shortly before the network-drive activity.

The following evidence supports the True Positive classification:

1. **Connection to previous suspicious activity** – Alert 1020 identified PowerView-associated file creation on the same endpoint and user context.
2. **PowerShell-launched network mapping** – `powershell.exe` launched `net.exe` to map an internal network share to drive Z:.
3. **Potentially sensitive target** – The mapped share is named `SSF-FinancialRecords`, suggesting that it may contain sensitive financial information.
4. **Suspicious working directory** – The process was launched from the user's Downloads directory, where the PowerView-associated file was previously identified.
5. **Reported rapid disconnection** – The supplied investigation details report that the mapped drive was removed approximately one minute later, which warrants investigation into possible temporary access and cleanup.

The combination of these indicators is consistent with potential unauthorized access to internal resources.

The True Positive classification reflects the suspicious network-drive mapping activity and its correlation with the earlier alert. It does not independently confirm that financial records were accessed, copied, or exfiltrated.

### 9. Escalation Decision

**Escalation Required:** YES

**Reason:**

The activity may indicate an attempt to access sensitive financial data after introducing or using an offensive security tool on the affected endpoint.

The mapping of `\\FILESRV-01\SSF-FinancialRecords` through PowerShell, followed by the reported drive disconnection, raises concern about temporary access to internal resources.

Escalation is required to determine:

- Whether `michael.ascot` was authorized to access the financial records share.
- Whether files were opened, copied, modified, or deleted during the mapped-drive interval.
- Whether data was transferred from the file server to another location.
- Whether PowerView was executed before the network-share activity.
- Whether additional reconnaissance, credential-access, or lateral-movement activity occurred.
- Whether the endpoint or user credentials were compromised.

The investigation should involve the endpoint security team and the administrators responsible for `FILESRV-01`.

### 10. Recommended Remediation Actions

- Investigate the execution of `PowerView.ps1` and determine how the file was introduced onto `win-3450`.
- Review file-access auditing on `\\FILESRV-01\SSF-FinancialRecords` for activity associated with `michael.ascot`.
- Check for file creation, modification, deletion, and copying activity involving the mapped drive during the reported activity window.
- Review PowerShell, Sysmon, Windows Security, and network logs around the activity period.
- Verify the reported `net use Z: /delete` command using process-creation telemetry or other available logs.
- Validate whether `michael.ascot` was authorized to access the financial records share.
- Investigate other reconnaissance, credential-access, or lateral-movement activity originating from `win-3450`.
- Review file-server authentication and SMB access logs to identify the source endpoint and accessed resources.
- If unauthorized access or active compromise is confirmed, isolate the affected endpoint.
- Rotate potentially exposed credentials if credential compromise is identified.
- Remove unauthorized tooling and investigate for persistence or further compromise.
- Preserve relevant endpoint and file-server logs for forensic analysis.

### 11. MITRE ATT&CK Mapping

| Tactic | Technique ID | Technique Name | Relevance |
|---|---|---|---|
| Execution | T1059.001 | PowerShell | PowerShell launched `net.exe` to perform the network-drive mapping operation. |
| Lateral Movement | T1021.002 | SMB/Windows Admin Shares | Potentially relevant because the command accessed a network share using a UNC path. The mapping alone does not prove lateral movement. |
| Discovery | T1135 | Network Share Discovery | Relevant if further investigation confirms that the activity involved discovering or enumerating available network shares. |
| Collection | T1039 | Data from Network Shared Drive | Relevant only if logs establish that files were accessed or collected from the mapped share. |

*The PowerShell execution and network-share mapping are supported by the supplied process event. Discovery, lateral movement, and collection should remain potential mappings until additional telemetry confirms those behaviors.*

### 12. Final Case Report

**Time of Activity:** `12/03/2026 06:53:54.923`

**List of Affected Entities:**

- User: `michael.ascot`
- Host: `win-3450`
- Parent Process: `powershell.exe` (PID 3728)
- Child Process: `net.exe` (PID 5784)
- Network Share: `\\FILESRV-01\SSF-FinancialRecords`
- Mapped Drive: `Z:`
- File Server: `FILESRV-01`
- Working Directory: `C:\Users\michael.ascot\downloads\`
- Related Alert: 1020 – PowerShell Script in Downloads Folder

**Reason for Classification:**

The activity is classified as a True Positive because PowerShell launched `net.exe` to map a potentially sensitive financial records share shortly after PowerView-associated file creation was detected on the same endpoint and user context.

The reported rapid drive disconnection adds to the suspicion of temporary or unauthorized access to internal resources.

**Reason for Escalation:**

The activity may indicate an attempt to access sensitive financial records after staging an offensive security tool. Investigation is required to establish whether the user accessed or copied files, whether data was transferred, and whether the activity was part of a larger compromise.

**Recommended Remediation Actions:**

- Investigate PowerView file origin and execution.
- Review file-access auditing on `FILESRV-01`.
- Identify files accessed or modified during the mapped-drive interval.
- Verify the reported drive-removal command.
- Review endpoint, PowerShell, authentication, and network telemetry.
- Validate the user's authorization to access the share.
- Investigate possible reconnaissance and lateral movement.
- Isolate the endpoint and rotate affected credentials if compromise is confirmed.
- Preserve forensic evidence and remove unauthorized tooling.

**List of Attack Indicators:**

- IP Addresses: Not available.
- Domains: Not available.
- URLs: Not available.
- File Names: `PowerView.ps1` (reported indicator from Alert 1020; verify exact filename).
- File Paths: `C:\Users\michael.ascot\downloads\`
- Network Share: `\\FILESRV-01\SSF-FinancialRecords`
- File Server: `FILESRV-01`
- Mapped Drive: `Z:`
- Process Chain: `powershell.exe` → `net.exe`
- Process Command: `net use Z: \\FILESRV-01\SSF-FinancialRecords`
- Reported Removal Command: `net use Z: /delete`
- User Account: `michael.ascot`
- Host: `win-3450`
- File Hashes: Not available.

### 13. Alert Resolution

| Field | Result |
|---|---|
| Final Classification | TRUE POSITIVE |
| Escalation | Yes |
| Case Report Submitted | Yes |
| Alert Closed | No – Further investigation and remediation are pending |

**Investigation Conclusion:**

The investigation identified suspicious network-drive mapping activity on host `win-3450`, involving user `michael.ascot`.

Sysmon Event ID 1 confirmed that `powershell.exe` launched `net.exe` to map `\\FILESRV-01\SSF-FinancialRecords` to drive letter `Z:`. This activity occurred shortly after Alert 1020 identified PowerView-associated file creation in the same user's Downloads directory.

The supplied investigation details also report that the mapped drive was disconnected approximately one minute later. The combination of suspicious tool staging, PowerShell-launched network-share mapping, and reported rapid disconnection is consistent with possible unauthorized access to internal resources.

The alert is classified as a **True Positive** and requires escalation. Further investigation must determine whether financial records were accessed, copied, modified, or exfiltrated and whether the activity was part of a broader compromise.

The alert should remain open until the file-server access logs, endpoint telemetry, user authorization, and reported drive-removal activity have been verified.

---

<!-- End of reusable alert template -->