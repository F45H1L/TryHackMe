# Alert 1025 – Suspicious Parent Child Relationship

### 1. Alert Overview


| Field | Details |
|---|---|
| ID | 1025 |
| Alert Rule | Suspicious Parent Child Relationship |
| Severity | High |
| Type | Process |
| Date | Dec 3rd 2026 at 06:57 |
| Description | A suspicious process with an uncommon parent-child relationship was detected in your environment. |
| datasource | sysmon |
| timestamp | 12/03/2026 06:55:39.923 |
| event.code | 1 |
| host.name | win-3450 |
| process.name | nslookup.exe |
| process.pid | 5520 |
| process.parent.pid | 3728 |
| process.parent.name | powershell.exe |
| process.command_line | `"C:\Windows\system32\nslookup.exe" UEsDBBQAAAAIANigLlfVU3cDIgAAAI.haz4rdw4re.io` |
| process.working_directory | `C:\Users\michael.ascot\downloads\exfiltration\` |
| event.action | Process Create (rule: ProcessCreate) |

### 2. Alert Description

A suspicious process execution was detected on host `win-3450`. Sysmon Event ID 1 recorded the creation of `nslookup.exe` with PID `5520`, launched by `powershell.exe` with parent PID `3728`.

The command executed was:

```cmd
"C:\Windows\system32\nslookup.exe" UEsDBBQAAAAIANigLlfVU3cDIgAAAI.haz4rdw4re.io
```

The command uses `nslookup.exe`, a legitimate Windows DNS lookup utility, to query a subdomain of `haz4rdw4re.io`.

The subdomain begins with `UEsDB...`, a prefix commonly associated with Base64-encoded ZIP data. Additional investigation findings identify multiple DNS queries containing different encoded-looking labels, suggesting that data may have been divided into smaller chunks and transmitted through DNS queries.

The process was launched from the following working directory:

```text
C:\Users\michael.ascot\downloads\exfiltration\
```

This directory is particularly significant because Alert 1023 previously identified Robocopy copying contents from the mapped financial records share into this local directory.

The activity is strongly correlated with the preceding alerts:

- Alert 1020: PowerView-associated file creation.
- Alert 1022: Mapping of `\\FILESRV-01\SSF-FinancialRecords` to drive Z:.
- Alert 1023: Robocopy execution targeting the local exfiltration directory.
- Alert 1024: Disconnection of the mapped network drive.
- Alert 1025: Suspicious DNS queries using encoded-looking subdomains.

This sequence is consistent with a potential data-theft operation involving network-share access, local data staging, and DNS-based exfiltration.

### 3. Initial Triage

**Initial Observations:**

- Sysmon Event ID 1 recorded the creation of `nslookup.exe` on host `win-3450`.
- The process was launched by `powershell.exe` with parent PID `3728`.
- The command queried a subdomain of `haz4rdw4re.io`.
- The queried subdomain begins with `UEsDB`, a prefix commonly associated with Base64-encoded ZIP content.
- The process working directory was explicitly named `exfiltration`.
- Multiple `nslookup.exe` executions reportedly occurred in rapid succession, using different encoded-looking subdomains.
- The activity followed the suspected collection and staging of files from the financial records network share.
- The sequence is consistent with possible DNS tunneling or DNS-based data exfiltration.

**Entities Identified:**

| Entity Type | Value | Description |
|---|---|---|
| User | michael.ascot | User context associated with the suspicious activity |
| Hostname | win-3450 | Affected endpoint |
| Parent Process | powershell.exe (PID 3728) | Process responsible for launching nslookup.exe |
| Process | nslookup.exe (PID 5520) | DNS lookup utility used to query the suspicious domain |
| Destination Domain | haz4rdw4re.io | Domain associated with encoded-looking DNS queries |
| Working Directory | C:\Users\michael.ascot\downloads\exfiltration\ | Local directory associated with the suspected staged data |
| Related Network Share | \\FILESRV-01\SSF-FinancialRecords | Potential source of collected financial records |
| Related Process | Robocopy.exe (PID 8356) | Process previously used to copy data into the local staging directory |
| DNS Query Data | UEsDB... | Encoded-looking subdomain label |
| Related Alerts | 1020, 1022, 1023, 1024 | Previous events in the suspected attack chain |

### 4. SIEM Investigation

**Investigation Objective:**

The objective was to determine whether the suspicious `nslookup.exe` execution represented normal DNS resolution or an attempt to transmit collected information through DNS queries.

The investigation aimed to:

- Identify all `nslookup.exe` executions launched by the suspicious PowerShell process.
- Extract and compare the subdomains queried under `haz4rdw4re.io`.
- Determine whether the DNS labels contain Base64-encoded or otherwise structured data.
- Correlate the DNS queries with files staged in the local exfiltration directory.
- Identify other endpoints communicating with the same domain.
- Establish whether sensitive information from the financial records share may have been transmitted externally.

**Queries Executed:**

The following are suggested Splunk SPL queries for further investigation. They should be treated as proposed queries unless their execution and results have been independently confirmed.

**1. Identify suspicious nslookup process executions**

```spl
index=* host.name="win-3450" process.name="nslookup.exe"
| table _time host.name user.name process.name process.pid process.parent.name process.parent.pid process.command_line process.working_directory
| sort _time
```

**2. Search for DNS queries involving the suspicious domain**

```spl
index=* ("haz4rdw4re.io" OR "*.haz4rdw4re.io")
| table _time host.name source.ip destination.ip query.name dns.question.name process.name
| sort _time
```

**3. Investigate encoded-looking DNS subdomains**

```spl
index=* host.name="win-3450"
| search query.name="*.haz4rdw4re.io" OR process.command_line="*.haz4rdw4re.io"
| table _time process.name process.pid process.command_line query.name
| sort _time
```

**4. Correlate DNS activity with the PowerShell parent process**

```spl
index=* host.name="win-3450" process.name="powershell.exe"
| search process.pid=3728
| table _time host.name user.name process.pid process.command_line process.parent.name
| sort _time
```

**5. Investigate files in the local exfiltration directory**

```spl
index=* host.name="win-3450"
| search file.path="*\\downloads\\exfiltration\\*"
| table _time host.name user.name process.name process.pid file.path event.action
| sort _time
```

**6. Correlate all related attack-chain indicators**

```spl
index=* host.name="win-3450"
("PowerView" OR "SSF-FinancialRecords" OR "Robocopy.exe" OR "exfiltration" OR "haz4rdw4re.io")
| table _time host.name user.name process.name process.pid process.parent.name process.command_line file.path query.name event.code
| sort _time
```

**7. Identify other systems querying the suspicious domain**

```spl
index=* "haz4rdw4re.io"
| stats count values(query.name) as DNS_Queries values(source.ip) as Source_IPs by host.name
| sort - count
```

**Query Explanation:**

- The first query identifies all `nslookup.exe` executions on the affected endpoint and reveals their parent processes, command lines, and working directories.
- The second query searches available DNS telemetry for requests involving `haz4rdw4re.io` and its subdomains.
- The third query focuses on encoded-looking DNS labels and helps identify repeated queries containing changing data.
- The fourth query investigates the PowerShell parent process to identify the commands responsible for initiating the DNS activity.
- The fifth query searches for file creation activity in the local exfiltration directory to identify potentially staged information.
- The sixth query correlates the PowerView-associated file creation, financial-share access, Robocopy execution, drive disconnection, and suspicious DNS activity.
- The seventh query identifies other systems that may have communicated with the same domain, helping determine whether the activity affected additional endpoints.

**Findings:**

- Sysmon Event ID 1 confirmed the creation of `nslookup.exe` with PID `5520`.
- The parent process was `powershell.exe` with PID `3728`.
- The command queried `UEsDBBQAAAAIANigLlfVU3cDIgAAAI.haz4rdw4re.io`.
- The process working directory was `C:\Users\michael.ascot\downloads\exfiltration\`.
- Multiple executions reportedly used different encoded-looking subdomains of `haz4rdw4re.io`.
- Some supplied query labels resemble Base64-encoded content, including strings beginning with `UEsDB`, `U3VtbWFyeS`, and `VEhNez`.
- The suspicious DNS activity occurred after the financial records share was mapped and its contents were targeted by Robocopy.
- The supplied evidence strongly suggests possible DNS-based data exfiltration.
- The exact contents transmitted, the number of successfully received DNS requests, and the amount of data transferred require confirmation through DNS logs, packet captures, and analysis of the encoded labels.

**Relevant Log Events:**

| Timestamp | Event Type | Source | Destination | Description |
|---|---|---|---|---|
| 12/03/2026 06:51:59.923 | Sysmon Event ID 11 – FileCreate | powershell.exe | Downloads\PowerView | Alert 1020 identified PowerView-associated file creation. |
| 12/03/2026 06:53:54.923 | Sysmon Event ID 1 – ProcessCreate | powershell.exe | net.exe | Alert 1022 recorded mapping of the financial records share to Z:. |
| 12/03/2026 06:54:41.923 | Sysmon Event ID 1 – ProcessCreate | powershell.exe | Robocopy.exe | Alert 1023 identified copying activity from Z: to the local exfiltration directory. |
| 12/03/2026 06:54:52.923 | Sysmon Event ID 1 – ProcessCreate | powershell.exe | net.exe | Alert 1024 recorded disconnection of the mapped network drive. |
| 12/03/2026 06:55:39.923 | Sysmon Event ID 1 – ProcessCreate | powershell.exe | nslookup.exe | Alert 1025 identified a DNS query containing an encoded-looking subdomain of haz4rdw4re.io. |
| Subsequent – timestamps not provided | DNS Activity | win-3450 | haz4rdw4re.io | Additional DNS queries reportedly contained different encoded-looking subdomains. |

### 5. IOC Analysis

**Indicators Identified:**

| Indicator Type | Indicator | Analysis / Reputation |
|---|---|---|
| Domain | haz4rdw4re.io | Suspicious domain associated with repeated encoded-looking DNS queries; reputation not independently verified |
| Process | nslookup.exe | Legitimate Windows utility used in a suspicious execution context |
| Parent Process | powershell.exe (PID 3728) | Parent process responsible for launching the DNS lookup commands |
| Host | win-3450 | Affected endpoint |
| User | michael.ascot | User context associated with the activity |
| Working Directory | C:\Users\michael.ascot\downloads\exfiltration\ | Local directory associated with the suspected staged data |
| DNS Label | UEsDBBQAAAAIANigLlfVU3cDIgAAAI... | Encoded-looking string; prefix resembles Base64-encoded ZIP data |
| DNS Label | 8AAAAbAAAAQ2xpZW50UG9ydGZvbGlv... | Encoded-looking string; full contents require decoding and validation |
| DNS Label | U3VtbWFyeS54bHN4c87JTM0rCcgvKk... | Encoded-looking string; prefix resembles Base64-encoded `Summary.xlsx` |
| DNS Label | AFBLAwQUAAAACAC9oC5XHhlO5R8AAA... | Encoded-looking string; prefix resembles Base64-encoded ZIP data |
| DNS Label | AdAAAAHQAAAEludmVzdG9yUHJlc2Vu... | Encoded-looking string; full contents require decoding and validation |
| DNS Label | VEhNezE0OTczMjFmNGY2ZjA1OWE1Mm... | Encoded-looking string; requires decoding and validation |
| DNS Label | RmYjEyNGZiMTY1NjZlfQ==... | Base64-looking string; full contents require validation |
| Related File | PowerView.ps1 | Related PowerView-associated file identified in Alert 1020 |
| Related Directory | C:\Users\michael.ascot\downloads\exfiltration\ | Potential staging location for collected information |
| Related Network Share | \\FILESRV-01\SSF-FinancialRecords | Potential source of sensitive financial records |

**TryDetectThis Analysis:**

- Indicator: `haz4rdw4re.io`
- Threat Score: Not available.
- Verdict: Not independently verified.
- Additional Details: The domain was used in repeated DNS queries containing different encoded-looking subdomain labels. The execution context, suspicious PowerShell parent process, and relationship with the local exfiltration directory make the activity highly suspicious. External reputation and ownership information require independent validation.

**IOC Analysis Summary:**

The most significant indicator is the repeated use of `haz4rdw4re.io` with changing, encoded-looking subdomains.

The first observed query contains:

```text
UEsDBBQAAAAIANigLlfVU3cDIgAAAI.haz4rdw4re.io
```

The `UEsDB` prefix is commonly seen in Base64 representations of ZIP file data because the decoded bytes can begin with the ZIP signature `PK`.

Other supplied labels also appear to contain structured or encoded information:

- `U3VtbWFyeS...` resembles Base64-encoded text beginning with `Summary`.
- `AFBLAwQU...` resembles a Base64 representation of ZIP-related content.
- `VEhNez...` resembles encoded text that requires decoding and validation.

The repeated queries with different labels suggest that data may have been split into smaller chunks and placed into DNS subdomain fields.

This is consistent with DNS tunneling or DNS-based exfiltration, although the exact data contents and successful external receipt must be established through DNS logs or packet captures.

The use of `nslookup.exe` alone is not malicious. However, its execution by the suspicious PowerShell process, from a directory named `exfiltration`, immediately after the suspected collection of financial records, provides strong evidence of malicious intent.

### 6. Attack Timeline

| Time | Event | Description |
|---|---|---|
| 12/03/2026 06:51:59.923 | Tool Staging | Alert 1020 identified PowerView-associated file creation in the user's Downloads directory. |
| 12/03/2026 06:53:54.923 | Network Share Access | Alert 1022 recorded PowerShell mapping `\\FILESRV-01\SSF-FinancialRecords` to drive Z:. |
| 12/03/2026 06:54:41.923 | Data Collection and Staging | Alert 1023 identified Robocopy copying contents from Z: into the local exfiltration directory. |
| 12/03/2026 06:54:52.923 | Network Drive Disconnection | Alert 1024 recorded the disconnection of drive Z:. |
| 12/03/2026 06:55:39.923 | DNS-Based Exfiltration Activity | Alert 1025 identified PowerShell launching nslookup.exe with an encoded-looking subdomain of haz4rdw4re.io. |
| Subsequent – timestamps not provided | Repeated DNS Queries | Additional nslookup executions reportedly used different encoded-looking subdomains, suggesting possible data transmission through DNS. |

### 7. Investigation Findings

**Summary of Findings:**

The investigation identified a suspicious sequence of activity on host `win-3450`, associated with the user context `michael.ascot`.

The activity began with PowerView-associated file creation in the user's Downloads directory, identified in Alert 1020. This was followed by PowerShell launching `net.exe` to map the network share `\\FILESRV-01\SSF-FinancialRecords` to drive Z:, as recorded in Alert 1022.

After obtaining access to the share, PowerShell launched Robocopy from the mapped drive and targeted the local directory:

```text
C:\Users\michael.ascot\downloads\exfiltration\
```

This activity was identified in Alert 1023 and is consistent with collecting and staging information from the network share.

Alert 1024 subsequently recorded the disconnection of drive Z:, suggesting that the temporary network connection was removed after the suspected collection operation.

The investigation then identified Alert 1025, in which PowerShell launched `nslookup.exe` with an encoded-looking subdomain of `haz4rdw4re.io`.

The supplied findings identify multiple additional DNS queries using different encoded-looking labels. Some labels resemble Base64-encoded ZIP data and filenames, suggesting that the DNS queries may have been used to transmit staged information in smaller chunks.

The complete suspected attack chain is:

1. **Tool staging:** PowerView-associated file creation in the Downloads directory.
2. **Network reconnaissance and access:** PowerShell-based activity involving the financial records network share.
3. **Data collection:** Robocopy launched from the mapped network drive.
4. **Local staging:** Files targeted for copying into the `downloads\exfiltration` directory.
5. **Connection cleanup:** The mapped network drive was disconnected.
6. **Potential data exfiltration:** Repeated DNS queries containing encoded-looking subdomains were directed to `haz4rdw4re.io`.

The correlation between these events strongly suggests unauthorized collection and attempted external transmission of organizational information.

However, the available process-creation events do not independently confirm that all files were copied successfully or that the remote DNS infrastructure received and reconstructed the complete data. Further forensic analysis is required to establish the actual scope of data loss.

**Affected Entities:**

- User: michael.ascot
- Host: win-3450
- Department: Not provided
- IP Address: Not provided
- Parent Process: powershell.exe (PID 3728)
- Child Process: nslookup.exe (PID 5520)
- Related Process: Robocopy.exe (PID 8356)
- Related Process: net.exe (PID 5784)
- Related Process: net.exe (PID 8004)
- Network Share: \\FILESRV-01\SSF-FinancialRecords
- File Server: FILESRV-01
- Mapped Drive: Z:
- Staging Directory: C:\Users\michael.ascot\downloads\exfiltration\
- Related Domain: haz4rdw4re.io
- Related File: PowerView.ps1
- Related Alerts: 1020, 1022, 1023, and 1024

**Attacker's Objectives:**

- Obtain information about the internal Active Directory environment using PowerView or related tooling.
- Access potentially sensitive financial records stored on an internal network share.
- Collect and stage files locally for subsequent transmission.
- Transfer collected information outside the organization using DNS queries.
- Potentially bypass conventional network security controls by using DNS as an exfiltration channel.

These objectives are based on the observed activity and require further forensic validation.

### 8. Alert Classification

**Classification:** TRUE POSITIVE

**Reason for Classification:**

This alert is classified as a True Positive because the process execution and DNS query pattern are strongly consistent with malicious data-exfiltration activity.

The following evidence supports the classification:

1. **Suspicious parent-child relationship:** PowerShell launched `nslookup.exe` using an encoded-looking subdomain rather than an ordinary hostname.
2. **Encoded-looking DNS labels:** The supplied query strings contain patterns resembling Base64-encoded data, including ZIP-related prefixes.
3. **Repeated DNS executions:** Multiple `nslookup.exe` executions reportedly queried different subdomains of the same external domain.
4. **Suspicious working directory:** The process was launched from a directory explicitly named `exfiltration`.
5. **Attack-chain correlation:** The DNS activity followed the mapping of a financial records share, Robocopy execution, and local data staging.
6. **Potential external transmission:** The repeated DNS queries to `haz4rdw4re.io` are consistent with a possible DNS-based exfiltration channel.

Although `nslookup.exe` is a legitimate Windows utility, its use in this context is highly suspicious.

The combination of process lineage, encoded-looking DNS labels, working directory, and preceding data-collection activity supports a True Positive classification.

### 9. Escalation Decision

**Escalation Required:** YES

**Reason:**

This is a high-priority security incident because the activity indicates a likely attempt to transmit sensitive organizational information through DNS queries.

The suspicious DNS activity is directly correlated with earlier events involving PowerView-associated file creation, access to the financial records share, and local file staging.

The potential impact includes:

- Unauthorized disclosure of financial records.
- Compromise of the `michael.ascot` user account.
- Possible compromise of the endpoint and associated credentials.
- Data exfiltration through DNS infrastructure.
- Potential exposure of additional organizational systems or network resources.

Immediate escalation to the incident response team, network security team, and data protection team is required.

The endpoint should be contained immediately, and the organization should investigate whether sensitive information was successfully transmitted outside its environment.

### 10. Recommended Remediation Actions

- Immediately isolate `win-3450` from the network to prevent further unauthorized communication.
- Block and sinkhole `haz4rdw4re.io` and related indicators at DNS, proxy, and firewall layers after validating the indicators.
- Preserve and collect PowerShell, Sysmon, DNS, Windows Security, and endpoint detection logs.
- Preserve the contents of `C:\Users\michael.ascot\downloads\exfiltration\` for forensic analysis.
- Identify exactly which files were copied from `\\FILESRV-01\SSF-FinancialRecords`.
- Decode and analyze the supplied DNS labels in a controlled forensic environment.
- Determine whether the encoded data contains financial records, filenames, archive contents, or other sensitive information.
- Review DNS resolver logs and packet captures to establish the number of queries and whether the requests received successful responses.
- Investigate the parent PowerShell process and command history to identify the script or commands responsible for generating the DNS queries.
- Search the environment for other systems querying `haz4rdw4re.io` or related subdomains.
- Review authentication activity and reset credentials associated with `michael.ascot` if compromise is suspected.
- Investigate the endpoint for persistence, privilege escalation, lateral movement, and additional malware.
- Notify the appropriate data protection and incident response teams if unauthorized disclosure of financial records is confirmed.
- Preserve forensic evidence and maintain an incident timeline for further investigation.

### 11. MITRE ATT&CK Mapping

| Tactic | Technique ID | Technique Name | Relevance |
|---|---|---|---|
| Execution | T1059.001 | PowerShell | PowerShell launched nslookup.exe to initiate the suspicious DNS queries. |
| Collection | T1039 | Data from Network Shared Drive | The preceding activity involved collecting information from the mapped financial records share. |
| Collection | T1074.001 | Local Data Staging | Robocopy targeted the local downloads\exfiltration directory before the DNS activity. |
| Exfiltration | T1048.003 | Exfiltration Over Unencrypted Non-C2 Protocol | Potentially applicable if the DNS queries are confirmed to have carried collected information through a non-C2 protocol. |
| Exfiltration | T1041 | Exfiltration Over C2 Channel | Potentially applicable if the DNS communication is confirmed to have used an established command-and-control channel. |
| Command and Control | T1071.004 | Application Layer Protocol: DNS | DNS was used to query an external domain with changing encoded-looking subdomains. |
| Command and Control | T1572 | Protocol Tunneling | Potentially applicable if DNS tunneling is confirmed through analysis of the query structure and traffic. |

*The DNS-based communication is strongly suspicious, but the exact exfiltration technique should be finalized after confirming the query contents and network behavior.*

### 12. Final Case Report

**Time of Activity:**

`12/03/2026 06:55:39.923`

Related activity:
- Alert 1020 – PowerView-associated file creation at `06:51:59.923`.
- Alert 1022 – Financial records network-share mapping at `06:53:54.923`.
- Alert 1023 – Robocopy process creation at `06:54:41.923`.
- Alert 1024 – Network-drive disconnection at `06:54:52.923`.
- Alert 1025 – Suspicious nslookup execution at `06:55:39.923`.
- Additional DNS queries – Exact timestamps not provided.

**List of Affected Entities:**

- User: `michael.ascot`
- Host: `win-3450`
- Parent Process: `powershell.exe` (PID 3728)
- Process: `nslookup.exe` (PID 5520)
- Related Process: `Robocopy.exe` (PID 8356)
- Related Processes: `net.exe` (PIDs 5784 and 8004)
- Network Share: `\\FILESRV-01\SSF-FinancialRecords`
- File Server: `FILESRV-01`
- Mapped Drive: `Z:`
- Staging Directory: `C:\Users\michael.ascot\downloads\exfiltration\`
- Related Domain: `haz4rdw4re.io`
- Related File: `PowerView.ps1`
- Related Alerts: 1020, 1022, 1023, and 1024

**Reason for Classification:**

The activity is classified as a True Positive because PowerShell launched repeated DNS lookup operations using encoded-looking subdomains of `haz4rdw4re.io`.

The process executed from the local exfiltration directory after a suspicious sequence involving PowerView-associated file creation, financial-share mapping, and Robocopy-based file staging.

The DNS query pattern is consistent with possible DNS-based data exfiltration.

**Reason for Escalation:**

The activity indicates a likely attempt to transfer sensitive organizational information outside the environment through DNS queries.

The preceding collection and staging activity suggests that the information may have originated from the financial records network share. Immediate incident response is required to establish whether data was successfully transmitted and determine the scope of the potential breach.

**Recommended Remediation Actions:**

- Isolate `win-3450` immediately.
- Block and sinkhole `haz4rdw4re.io` and related indicators after validation.
- Preserve endpoint, PowerShell, Sysmon, and DNS logs.
- Analyze the local exfiltration directory.
- Identify files copied from the financial records share.
- Decode and investigate the suspicious DNS labels.
- Review DNS resolver logs and packet captures for successful external communication.
- Search other systems for related DNS activity.
- Review and reset potentially compromised credentials.
- Investigate persistence, privilege escalation, and lateral movement.
- Escalate confirmed data exposure to the appropriate response and data protection teams.

**List of Attack Indicators:**

- IP Addresses: Not available.
- Domains: `haz4rdw4re.io`
- URLs: Not available.
- File Names: `PowerView.ps1` (related indicator; exact filename requires verification).
- File Paths: `C:\Users\michael.ascot\downloads\exfiltration\`
- Network Share: `\\FILESRV-01\SSF-FinancialRecords`
- Process: `nslookup.exe` (PID 5520).
- Parent Process: `powershell.exe` (PID 3728).
- Related Process: `Robocopy.exe` (PID 8356).
- User Account: `michael.ascot`.
- Host: `win-3450`.
- DNS Labels:
  - `UEsDBBQAAAAIANigLlfVU3cDIgAAAI...`
  - `8AAAAbAAAAQ2xpZW50UG9ydGZvbGlv...`
  - `U3VtbWFyeS54bHN4c87JTM0rCcgvKk...`
  - `AFBLAwQUAAAACAC9oC5XHhlO5R8AAA...`
  - `AdAAAAHQAAAEludmVzdG9yUHJlc2Vu...`
  - `VEhNezE0OTczMjFmNGY2ZjA1OWE1Mm...`
  - `RmYjEyNGZiMTY1NjZlfQ==...`
- File Hashes: Not available.

### 13. Alert Resolution

| Field | Result |
|---|---|
| Final Classification | TRUE POSITIVE |
| Escalation | Yes – High Priority |
| Case Report Submitted | Yes |
| Alert Closed | No – Incident containment and forensic investigation are pending |

**Investigation Conclusion:**

The investigation identified highly suspicious DNS activity on host `win-3450`, involving user `michael.ascot`.

Sysmon Event ID 1 confirmed that PowerShell launched `nslookup.exe` to query an encoded-looking subdomain of `haz4rdw4re.io`. The supplied investigation findings also identified multiple additional DNS queries containing different encoded-looking labels, some of which resemble Base64-encoded ZIP data or filenames.

This activity is strongly correlated with the preceding alerts:

- PowerView-associated file creation.
- Mapping of the `SSF-FinancialRecords` network share.
- Robocopy execution targeting the local exfiltration directory.
- Disconnection of the mapped network drive.
- Subsequent DNS queries involving encoded-looking subdomains.

The overall sequence is consistent with a potential data-theft operation involving network-share access, local data staging, and DNS-based exfiltration.

The alert is classified as a **True Positive** with **High severity**, and immediate escalation is required. The affected endpoint should be isolated, the suspicious domain blocked after validation, and the staged files and DNS activity preserved for forensic analysis.

The investigation must establish what information was encoded, whether the DNS requests successfully transmitted the data, and whether any other systems or accounts were affected.

The incident should remain open until containment is complete and the extent of the suspected data exfiltration has been determined.

---

<!-- End of reusable alert template -->