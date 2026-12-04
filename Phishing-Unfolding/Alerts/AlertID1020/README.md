# Alert 1020 – PowerShell Script in Downloads Folder

### 1. Alert Overview

| Field | Details |
|---|---|
| ID | 1020 |
| Alert Rule | PowerShell Script in Downloads Folder |
| Severity | Low |
| Type | Execution |
| Date | Dec 3rd 2026 at 06:53 |
| Description | A PowerShell script was created in the Downloads folder. |
| datasource | sysmon |
| timestamp | 12/03/2026 06:51:59.923 |
| event.code | 11 |
| host.name | win-3450 |
| process.name | powershell.exe |
| process.pid | 9060 |
| event.action | File created (rule: FileCreate) |
| file.path | C:\Users\michael.ascot\Downloads\PowerView\.ps1 |
| User Context | michael.ascot |

### 2. Alert Description

A PowerShell process created a file within the Downloads directory of user `michael.ascot` on host `win-3450`.

The event was recorded by Sysmon as Event ID 11 (FileCreate), indicating that a file creation operation occurred. The process responsible was `powershell.exe`, running with PID `9060`.

The directory name `PowerView` is particularly significant because PowerView is a PowerShell-based Active Directory reconnaissance tool commonly used to enumerate domain users, groups, computers, permissions, and other directory information. Attackers may use it during internal reconnaissance and privilege-escalation activities.

The presence of a potentially offensive security tool in a user's Downloads directory requires investigation to establish its origin, authorization status, execution history, and possible impact.

### 3. Initial Triage

**Initial Observations:**

- Sysmon Event ID 11 recorded a file creation event on host `win-3450`.
- The responsible process was `powershell.exe` with PID `9060`.
- The file was created under the Downloads directory of user `michael.ascot`, inside a directory named `PowerView`.
- PowerView is associated with Active Directory reconnaissance and may be abused during post-compromise activity.
- The available event confirms file creation but does not establish whether the script was subsequently executed.

**Entities Identified:**

| Entity Type | Value | Description |
|---|---|---|
| User | michael.ascot | User context associated with the affected Downloads directory |
| Hostname | win-3450 | Affected endpoint |
| Process | powershell.exe (PID 9060) | Process responsible for file creation |
| File Path | C:\Users\michael.ascot\Downloads\PowerView\.ps1 | File path recorded by Sysmon |
| Directory | PowerView | Directory associated with the potentially offensive tool |
| Event ID | 11 | Sysmon file creation event |

### 4. SIEM Investigation

**Investigation Objective:**

The objective was to determine which process created the PowerShell script, identify the affected user and endpoint, and establish whether the file was part of unauthorized Active Directory reconnaissance activity.

The investigation should also determine whether the script was executed, whether additional PowerShell commands were launched, and whether the endpoint generated suspicious authentication, network, or domain enumeration activity.

**Queries Executed:**

The following are suggested Splunk SPL queries for investigation. They are not confirmed as executed unless separately validated in the SIEM.

**1. Identify the file creation event**

```spl
index=* host.name="win-3450" event.code=11
| search file.path="*PowerView*"
| table _time host.name user.name process.name process.pid file.path event.action
| sort _time
```

**2. Investigate PowerShell process activity**

```spl
index=* host.name="win-3450" process.name="powershell.exe"
| table _time user.name process.name process.pid process.parent.name process.command_line
| sort _time
```

**3. Search for PowerView execution indicators**

```spl
index=* host.name="win-3450"
("PowerView" OR "PowerView.ps1" OR "Invoke-ShareFinder" OR "Get-DomainUser" OR "Get-DomainGroup")
| table _time host.name user.name process.name process.command_line
| sort _time
```

**4. Investigate additional file creation in Downloads**

```spl
index=* host.name="win-3450" event.code=11
| search file.path="*\\Users\\michael.ascot\\Downloads\\*"
| table _time process.name process.pid file.path
| sort _time
```

**5. Investigate PowerShell script block logging**

```spl
index=* host.name="win-3450"
(EventCode=4104 OR event.code=4104)
| table _time host.name user.name ScriptBlockText
| sort _time
```

**Query Explanation:**

- The first query identifies file creation events associated with the PowerView directory on the affected endpoint.
- The second query examines PowerShell process activity, including parent process information and command-line arguments, to identify potentially suspicious execution patterns.
- The third query searches for PowerView-related commands and common Active Directory enumeration functions.
- The fourth query identifies other files created in the user's Downloads directory that may be related to the same activity.
- The fifth query searches for PowerShell Script Block Logging events that may reveal the commands or script contents executed by PowerShell.

**Findings:**

- A file creation event was recorded by Sysmon on host `win-3450`.
- The responsible process was `powershell.exe` with PID `9060`.
- The file was created in the `PowerView` directory under the Downloads folder of `michael.ascot`.
- The directory and script naming are consistent with the staging of a potentially offensive Active Directory reconnaissance tool.
- The available event does not establish the file's download source, cryptographic hash, execution status, or whether reconnaissance commands were successfully performed.

**Relevant Log Events:**

| Timestamp | Event Type | Source | Destination | Description |
|---|---|---|---|---|
| 12/03/2026 06:51:59.923 | Sysmon Event ID 11 – FileCreate | powershell.exe (PID 9060) | C:\Users\michael.ascot\Downloads\PowerView\.ps1 | PowerShell created a file in the user's PowerView directory on win-3450. |

### 5. IOC Analysis

**Indicators Identified:**

| Indicator Type | Indicator | Analysis / Reputation |
|---|---|---|
| Host | win-3450 | Affected endpoint |
| User | michael.ascot | User context associated with the file path |
| Process | powershell.exe | Legitimate Windows interpreter that can also be abused to execute malicious scripts |
| File Name | `.ps1` | Filename as recorded in the alert; requires verification |
| Directory | `PowerView` | Associated with an Active Directory reconnaissance tool |
| File Path | C:\Users\michael.ascot\Downloads\PowerView\.ps1 | Suspicious file location requiring investigation |
| File Hash | Not available | Requires file collection and hashing |
| Domain | Not available | No related domain indicator supplied |
| IP Address | Not available | No related network indicator supplied |
| URL | Not available | No download URL supplied |

**TryDetectThis Analysis:**

- Indicator: PowerView script / file path associated with the alert.
- Threat Score: Not available.
- Verdict: Not independently verified.
- Additional Details: The tool name is associated with Active Directory reconnaissance. The actual file contents, origin, hash, and reputation must be examined before assigning a file-level threat verdict.

**IOC Analysis Summary:**

The presence of a file in a directory named `PowerView` is suspicious because PowerView is a known Active Directory reconnaissance tool that can be abused by attackers to collect information about a domain environment.

The combination of a PowerShell-created file, a user Downloads directory, and a PowerView-related directory name warrants investigation for unauthorized tool staging.

However, the file's actual contents and functionality have not been verified. The exact filename also requires confirmation because the event records `...\PowerView\.ps1`, whereas the supplied indicator list refers to `PowerView.ps1`.

### 6. Attack Timeline

| Time | Event | Description |
|---|---|---|
| Dec 3rd 2026 at 06:51:59.923 | File Creation | Sysmon recorded Event ID 11 when `powershell.exe` created a file under the user's PowerView directory. |
| Dec 3rd 2026 at 06:53 | Alert Generated | The SIEM generated a low-severity alert for a PowerShell script created in the Downloads folder. |
| Pending Investigation | Script Analysis | The file must be collected and examined to establish its contents, origin, and authorization status. |
| Pending Investigation | Execution Verification | PowerShell logs and endpoint telemetry must be reviewed to determine whether the script was executed and whether reconnaissance followed. |

### 7. Investigation Findings

**Summary of Findings:**

The investigation identified suspicious PowerShell-related file creation activity on host `win-3450`.

Sysmon recorded Event ID 11 at `12/03/2026 06:51:59.923`, showing that `powershell.exe` with PID `9060` created a file in the Downloads directory of user `michael.ascot`.

The directory name `PowerView` is significant because PowerView is commonly used to enumerate Active Directory environments. Its functionality can support attacker activities such as identifying domain users, groups, computers, permissions, and potential privilege-escalation paths.

The file's presence in a user-writable Downloads directory raises concern that an offensive security tool may have been introduced onto the endpoint without authorization.

The available telemetry confirms the file creation event, but does not yet establish how the file arrived on the system, whether it was executed, or whether Active Directory reconnaissance or lateral movement occurred.

**Affected Entities:**

- User: michael.ascot
- Host: win-3450
- Department: Not provided
- IP Address: Not provided
- Process: powershell.exe (PID 9060)
- File Path: C:\Users\michael.ascot\Downloads\PowerView\.ps1
- Other Assets: PowerView directory under the user's Downloads folder

**Attacker's Objectives:**

Potential objectives if the tool was introduced and used without authorization:

- Enumerate Active Directory users, groups, computers, and domain information.
- Identify privileged accounts, permissions, and potential privilege-escalation opportunities.
- Gather information about the internal domain environment to support further compromise or lateral movement.

These objectives are investigative hypotheses based on the tool's association with Active Directory reconnaissance; they are not confirmed attacker actions.

**Investigation Conclusion:**

The file creation event is considered a True Positive because it identifies suspicious staging of a PowerView-associated PowerShell file in a user's Downloads directory. PowerView can be used for Active Directory reconnaissance and other post-compromise activities.

Further investigation is required to establish the file's origin, whether it was executed, and whether any domain enumeration or follow-on malicious activity occurred.

### 8. Alert Classification

**Classification:** TRUE POSITIVE

**Reason for Classification:**

The alert represents suspicious activity involving the creation of a PowerShell file within a directory named `PowerView` in the user's Downloads folder.

The following evidence supports the classification:

1. **Suspicious tool association** – PowerView is a known PowerShell-based Active Directory reconnaissance tool that can be abused by attackers.
2. **Unusual file location** – The file was created inside a user Downloads directory rather than an established administrative or software deployment location.
3. **PowerShell involvement** – Sysmon identifies `powershell.exe` as the process responsible for creating the file.
4. **Potential reconnaissance preparation** – Staging PowerView on an endpoint may precede Active Directory enumeration, privilege escalation, or lateral movement.

The True Positive classification reflects the suspicious file-staging activity. It does not independently confirm successful script execution or compromise of the Active Directory environment.

### 9. Escalation Decision

**Escalation Required:** YES

**Reason:**

PowerView can provide attackers with detailed information about an organization's Active Directory environment and is commonly associated with internal reconnaissance and privilege-escalation workflows.

Its presence on `win-3450`, particularly within a user's Downloads directory, may indicate that an attacker or unauthorized user introduced an offensive security tool onto the endpoint.

The alert requires escalation to determine:

- How the file was obtained and whether the download was authorized.
- Whether the PowerView script was executed.
- Whether PowerShell was used to perform Active Directory enumeration.
- Whether suspicious authentication activity or lateral movement followed.
- Whether other offensive tools or malicious files were introduced onto the endpoint.

Escalation is necessary because the activity may represent an early stage of a broader compromise.

### 10. Recommended Remediation Actions

- Collect and securely preserve the suspicious file from `win-3450` for forensic analysis.
- Calculate the file's SHA-256 hash and inspect its contents in a controlled environment.
- Verify the exact filename and path, particularly the discrepancy between `PowerView\.ps1` and `PowerView.ps1`.
- Determine the file's origin by reviewing browser download history, email logs, and other potential delivery mechanisms.
- Review PowerShell operational logs and Script Block Logging events to identify whether PowerView was executed.
- Investigate Sysmon process creation events and related PowerShell command lines for Active Directory enumeration activity.
- Review authentication, process, and network activity from `win-3450` for signs of domain reconnaissance or lateral movement.
- Search the endpoint and other systems for additional PowerView files or related offensive security tools.
- Remove the file if it is confirmed to be unauthorized, following evidence preservation.
- Isolate `win-3450` if additional evidence indicates active compromise or ongoing malicious activity.
- If compromise is confirmed, rotate affected credentials and investigate for persistence, privilege escalation, and lateral movement.

### 11. MITRE ATT&CK Mapping

| Tactic | Technique ID | Technique Name | Relevance |
|---|---|---|---|
| Execution | T1059.001 | PowerShell | PowerShell was the process responsible for creating the suspicious file. The available event does not establish execution of the PowerView script itself. |
| Command and Control | T1105 | Ingress Tool Transfer | Potentially relevant if investigation confirms that PowerView was downloaded or transferred onto the endpoint. The current event does not establish the transfer method. |
| Discovery | T1087.002 | Account Discovery: Domain Account | Relevant if subsequent logs confirm that PowerView was used to enumerate domain accounts. |
| Discovery | T1069.002 | Permission Groups Discovery: Domain Groups | Relevant if subsequent evidence confirms enumeration of Active Directory groups and their permissions. |
| Discovery | T1018 | Remote System Discovery | Relevant if the tool was used to identify other systems in the domain environment. |

*The discovery and tool-transfer techniques are potential mappings, not confirmed behaviors. They should only be treated as observed techniques if supporting telemetry is found.*

### 12. Final Case Report

**Time of Activity:**

Dec 3rd 2026 at 06:51:59.923 – File creation event recorded by Sysmon.

Alert generated: Dec 3rd 2026 at 06:53.

**List of Affected Entities:**

- User: `michael.ascot`
- Host: `win-3450`
- Process: `powershell.exe` (PID 9060)
- File Path: `C:\Users\michael.ascot\Downloads\PowerView\.ps1`
- Directory: `PowerView`

**Reason for Classification:**

The event records PowerShell creating a file in a user Downloads directory associated with PowerView, a tool commonly used for Active Directory reconnaissance. This behavior is suspicious and requires investigation as potential unauthorized tool staging.

**Reason for Escalation:**

PowerView may be used to enumerate Active Directory information and support privilege escalation or lateral movement. Escalation is required to determine how the file was introduced, whether it was executed, and whether additional reconnaissance or compromise occurred.

**Recommended Remediation Actions:**

- Preserve and analyze the suspicious PowerShell file.
- Calculate its cryptographic hash and verify its contents.
- Investigate the file's origin and download history.
- Review PowerShell, Sysmon, and endpoint telemetry for execution and reconnaissance activity.
- Investigate authentication and network logs for signs of lateral movement.
- Remove the file if unauthorized.
- Isolate the endpoint if evidence of active compromise is discovered.
- Rotate affected credentials and investigate persistence if compromise is confirmed.

**List of Attack Indicators:**

- IP Addresses: Not available.
- Domains: Not available.
- URLs: Not available.
- File Names: `.ps1` (as recorded in the alert; verify whether the intended file is `PowerView.ps1`).
- File Paths: `C:\Users\michael.ascot\Downloads\PowerView\.ps1`
- Process: `powershell.exe` (PID 9060).
- User Account: `michael.ascot`.
- Host: `win-3450`.
- File Hashes: Not available.
- Tool Association: PowerView – potential Active Directory reconnaissance tooling.

### 13. Alert Resolution

| Field | Result |
|---|---|
| Final Classification | TRUE POSITIVE |
| Escalation | Yes |
| Case Report Submitted | Yes |
| Alert Closed | No – Further investigation and remediation are pending |

**Investigation Conclusion:**

The investigation identified suspicious PowerShell file creation activity on `win-3450`, affecting the user context `michael.ascot`. Sysmon Event ID 11 confirms that `powershell.exe` created a file in a directory named `PowerView` within the user's Downloads folder.

Because PowerView is commonly used for Active Directory reconnaissance, the activity is classified as a **True Positive** and requires escalation.

The file's origin, contents, and execution status remain to be verified. Further investigation must determine whether the tool was used for domain enumeration, privilege escalation, or lateral movement. The alert should remain open until the file has been analyzed and the endpoint has been assessed for additional malicious activity.

---

<!-- End of reusable alert template --> 