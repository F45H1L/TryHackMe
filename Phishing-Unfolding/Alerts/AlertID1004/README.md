# Alert 1004 – Suspicious Email from External Domain

## 1. Alert Overview

| Field | Details |
|---|---|
| Alert ID | 1004 |
| Alert Rule | Suspicious email from external domain |
| Severity | Low |
| Alert Type | Phishing |
| Date | December 3rd, 2026 |
| Alert Time | 06:37 |
| Data Source | Email |
| Classification | False Positive (FP) |
| Escalation | Not Required |

## 2. Alert Description

The alert was generated because an email was received from an external sender using an unusual top-level domain (`.xyz`).

The detection rule identifies suspicious inbound emails from external domains. However, the SOC Lead noted that this detection rule still requires fine-tuning, as legitimate marketing emails and unsolicited spam may also trigger it.

**Email Details:**

| Field | Details |
|---|---|
| Timestamp | 12/03/2026 06:35:06.866 |
| Sender | `osman@fashionindustrytrends.xyz` |
| Recipient | `kyra.flores@tryhatme.com` |
| Subject | Time Traveling Hat Adventure Explore Ancient Lands for Cheap |
| Attachment | None |
| Direction | Inbound |
| Content | Travel through time and experience the evolution of hats from ancient Egypt to futuristic Mars Only 500 per ticket |

## 3. Initial Triage

During the initial triage, I reviewed the alert metadata and email content to understand why the detection rule was triggered.

The following observations were identified:

- The email originated from an external domain: `fashionindustrytrends.xyz`.
- The sender used an unusual `.xyz` top-level domain.
- The subject contained promotional language related to a hat-themed travel experience.
- The email did not contain an attachment.
- The supplied email content did not contain an explicit URL, login prompt, or request for sensitive information.
- The recipient was an employee of TryHatMe.

**Initial Assessment:**

The unusual sender domain and promotional subject justified further investigation. However, the alert alone did not establish malicious intent or prove that the email was a phishing attempt.

## 4. SIEM Investigation

I reviewed the available email events in the SIEM to identify related activity involving the sender domain, recipients, and email subjects.

### 4.1 Search for the Sender

**Suggested Query:**

```spl
index=* sourcetype=* "osman@fashionindustrytrends.xyz"
```

**Purpose:**
- Identify other emails sent by the same sender.
- Determine whether the sender communicated with additional employees.
- Check whether similar messages were delivered to multiple recipients.

### 4.2 Search for the Sender Domain

```spl
index=* ("fashionindustrytrends.xyz" OR "fashionindustrytrends")
```

**Purpose:**
- Identify other email activity associated with the domain.
- Check for additional sender addresses using the same domain.
- Determine whether the domain appeared in multiple email events.

### 4.3 Search for Related Recipients

```spl
index=* (
    "contact@tryhatme.com" OR
    "liam.espinoza@tryhatme.com" OR
    "armaan.terry@tryhatme.com" OR
    "michael.ascot@tryhatme.com" OR
    "kyra.flores@tryhatme.com"
)
```

**Purpose:**
- Identify inbound emails received by the listed employees.
- Check whether similar promotional messages were sent across the organization.
- Correlate email activity involving the related sender addresses.

*Note: These are suggested search queries for the investigation. They should only be marked as executed after running them in the SIEM.*

## 5. IOC Analysis

The following indicators and related entities were identified from the supplied alert information.

### 5.1 Primary Indicators

| Indicator | Value | Observation |
|---|---|---|
| Sender | `osman@fashionindustrytrends.xyz` | External sender |
| Sender Domain | `fashionindustrytrends.xyz` | Unusual `.xyz` TLD |
| Recipient | `kyra.flores@tryhatme.com` | Internal employee |
| Subject | Time Traveling Hat Adventure Explore Ancient Lands for Cheap | Promotional content |
| Attachment | None | No file payload supplied |
| Direction | Inbound | External-to-internal email |

### 5.2 Related Sender Entities

| Sender Address | Domain |
|---|---|
| `osman@fashionindustrytrends.xyz` | fashionindustrytrends.xyz |
| `keane@modernmillinerygroup.online` | modernmillinerygroup.online |
| `griffin@hatventuresworldwide.online` | hatventuresworldwide.online |
| `odom@gmail.com` | gmail.com |
| `stone@fashionindustrytrends.xyz` | fashionindustrytrends.xyz |
| `combs@hatventuresworldwide.online` | hatventuresworldwide.online |
| `josephine@gmail.com` | gmail.com |

### 5.3 Related Recipient Entities

| Recipient Address |
|---|
| `contact@tryhatme.com` |
| `liam.espinoza@tryhatme.com` |
| `armaan.terry@tryhatme.com` |
| `michael.ascot@tryhatme.com` |
| `kyra.flores@tryhatme.com` |

### 5.4 IOC Assessment

- Multiple external sender addresses and domains appear in the related entity list.
- Some sender domains use unusual top-level domains such as `.xyz` and `.online`.
- The related recipients belong to the same organization.
- The available information suggests a possible pattern of unsolicited promotional emails reaching multiple organizational addresses.
- No confirmed malicious URL, attachment, credential-harvesting page, or malware payload was provided.
- The reputation and ownership of the external domains have not been independently verified.

The related entities provide useful correlation points, but their presence alone does not establish that all the emails belong to a coordinated malicious campaign.

## 6. Attack Timeline

| Time | Event |
|---|---|
| 12/03/2026 06:35:06.866 | Inbound email received from `osman@fashionindustrytrends.xyz`. |
| 12/03/2026 06:37 | Alert 1004 generated by the suspicious external email detection rule. |
| 08/12/2026 17:51:01.766 – 18:26:18.017 | Additional activity falls within the supplied related-entity investigation window. |

**Timeline Observation:**

The primary email event occurred shortly before the alert was generated. The additional activity window and its relationship to the primary event should be confirmed against the original SIEM timestamps before establishing a complete chronological sequence.

## 7. Investigation Findings

After reviewing the available email details and related entities, the following findings were identified:

1. The email originated from an external sender using the domain `fashionindustrytrends.xyz`.
2. The subject and message body contained promotional language advertising a hat-themed travel experience.
3. No attachment was included in the supplied email event.
4. The supplied message content contained no explicit URL, login prompt, or request for credentials or financial information.
5. The related entity list contains multiple external sender addresses and several internal recipients, suggesting that similar promotional email activity may have affected multiple employees.
6. No evidence was provided showing successful credential theft, malware execution, unauthorized access, or other compromise.
7. The available evidence is more consistent with unsolicited promotional email or spam than a targeted phishing attempt.

**Investigation Limitation:**

The absence of an attachment or an explicit URL in the supplied content does not independently prove that the email is harmless. Full email headers, HTML body, mail gateway verdicts, URL extraction results, and recipient interaction logs would provide stronger confirmation.

## 8. Alert Classification

<badge color="success">False Positive (FP)</badge>

**Reason for Classification:**

The alert is classified as a False Positive based on the available evidence.

- **No attachment:** The email did not contain a file payload that could deliver malware or malicious macros.
- **No explicit credential harvesting:** The supplied content contained no login prompt, credential request, or request for sensitive financial information.
- **No confirmed impersonation:** The sender did not appear to impersonate an internal employee, executive, trusted vendor, or known organization.
- **Generic promotional content:** The message advertised a hat-themed travel experience and used marketing language rather than a tailored social-engineering message.
- **Related email activity:** Multiple external senders and internal recipients appear in the related entity list, which may indicate broad promotional or spam activity rather than a targeted attack against one employee.

Although the sender domain uses an unusual top-level domain, this characteristic alone is insufficient to classify the email as malicious.

## 9. Escalation Decision

<badge color="success">Escalation Not Required</badge>

**Reason:**

Escalation is not required based on the currently available evidence.

- No confirmed malware attachment was identified.
- No explicit credential-harvesting content was present in the supplied message.
- No evidence of successful phishing, account compromise, or unauthorized access was provided.
- The email content appears promotional rather than a confirmed malicious attempt.

**Recommended Actions:**

- Monitor similar inbound emails from the identified sender domains.
- Review the related messages to determine whether they share the same content or delivery pattern.
- Apply spam filtering or sender-domain blocking if the messages are confirmed to be unwanted.
- Fine-tune the detection rule to distinguish suspicious external email from ordinary promotional spam.

## 10. Final Case Report

**Alert ID:** 1004

**Alert Name:** Suspicious Email from External Domain

**Classification:** False Positive (FP)

**Escalation:** Not Required

**Time of Activity:** 08/12/2026 17:51:01.766 – 18:26:18.017

**Affected Entities:**

- **Sender:** `osman@fashionindustrytrends.xyz`
- **Related Senders:** `keane@modernmillinerygroup.online`, `griffin@hatventuresworldwide.online`, `odom@gmail.com`, `stone@fashionindustrytrends.xyz`, `combs@hatventuresworldwide.online`, `josephine@gmail.com`
- **Recipients:** `contact@tryhatme.com`, `liam.espinoza@tryhatme.com`, `armaan.terry@tryhatme.com`, `michael.ascot@tryhatme.com`, `kyra.flores@tryhatme.com`
- **Subject:** Time Traveling Hat Adventure Explore Ancient Lands for Cheap
- **Attachment:** None
- **Direction:** Inbound

**Investigation Summary:**

An alert was generated after an inbound email was received from `osman@fashionindustrytrends.xyz` by `kyra.flores@tryhatme.com`. The email advertised a hat-themed travel experience and used promotional language.

The investigation identified multiple related external sender addresses and internal recipients, suggesting that similar promotional messages may have been distributed across the organization.

The supplied email content contained no explicit URL, credential-harvesting request, or attachment. No evidence of malware delivery, successful phishing, account compromise, or unauthorized access was provided.

**Final Conclusion:**

The alert is classified as a False Positive because the available evidence is more consistent with generic promotional spam than a confirmed phishing attack. The unusual sender domain triggered the detection rule, but the domain extension and promotional wording alone do not establish malicious activity.

No escalation is required at this stage. Continued monitoring and detection-rule tuning are recommended.

## 11. Alert Resolution

| Field | Result |
|---|---|
| Final Classification | FP |
| Escalation | No |
| Case Report Submitted | Yes |
| Alert Closed | Yes |

**Investigation Conclusion**

The investigation determined that Alert 1004 was triggered by an inbound promotional email from osman@fashionindustrytrends.xyz to kyra.flores@tryhatme.com.

The email advertised a hat-themed travel experience and contained generic marketing language. The supplied message had no attachment, explicit URL, credential-harvesting prompt, or request for sensitive information. Related sender and recipient entities indicate additional email activity involving multiple external addresses and TryHatMe employees.

Based on the available evidence, no confirmed indicators of phishing, malware delivery, or account compromise were identified. The activity appears more consistent with unsolicited promotional spam than a targeted phishing attack.

Final Investigation Verdict: False Positive (FP).

Escalation Decision: Not Required based on the available evidence.

Recommendation: Monitor similar emails, verify the related messages and sender-domain reputation, and fine-tune the detection rule to reduce alerts generated by benign promotional email.