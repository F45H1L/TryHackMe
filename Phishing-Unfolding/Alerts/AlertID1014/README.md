# Alert 1014 – Suspicious Email from External Domain

## 1. Alert Overview

| Field | Details |
|---|---|
| Alert ID | 1014 |
| Alert Name | Suspicious email from external domain |
| Severity | Low |
| Alert Type | Phishing |
| Alert Time | December 3, 2026 – 06:50 |
| Event Time | 12/03/2026 06:48:24.923 |
| Status | Awaiting action |
| Classification | False Positive (FP) |
| Escalation Required | No |

## 2. Alert Description

A suspicious inbound email was received from an external sender using a Gmail address. The detection rule flagged the email because it originated from an external sender with an unusual top-level domain.

The SOC Lead noted that the detection rule still requires fine-tuning.

The email promotes a bulk purchasing offer involving hats. Based on the supplied email content, it appears to be generic promotional spam rather than a targeted phishing attempt.

## 3. Initial Triage

During initial triage, the following details were identified:

- The email originated from an external sender.
- The sender used a public Gmail address.
- The email was received by an employee of TryHatMe.
- No attachment was included.
- The supplied message content contained no URLs, login prompts, or requests for sensitive information.
- The subject and body used promotional language to advertise a bulk purchasing offer.

**Initial Assessment:** The email appears to be unsolicited marketing or promotional spam. No clear indicators of credential harvesting, malware delivery, or targeted social engineering were identified in the supplied content.

## 4. SIEM Investigation

### 4.1 Email Event Details

| Field | Value |
|---|---|
| Datasource | email |
| Timestamp | 12/03/2026 06:48:24.923 |
| Direction | Inbound |
| Sender | odom@gmail.com |
| Recipient | liam.espinoza@tryhatme.com |
| Subject | Exclusive Offer: Buy 100 Hats Get 99 Free Limited Time Only |
| Attachment | None |

### 4.2 Email Content Analysis

**Subject:**
`Exclusive Offer: Buy 100 Hats Get 99 Free Limited Time Only`

**Email Content:**
> Stock up now with this once in a lifetime deal Buy 100 hats and get 99 more free because we definitely did the math right

**Observations:**

- The message advertises a bulk purchasing promotion.
- The wording is informal and promotional.
- The exaggerated offer resembles generic marketing or spam content.
- No explicit URL or suspicious login prompt is present in the supplied message.
- No request for credentials, financial information, or other sensitive data was identified.
- No attachment was included.

### 4.3 Related Entities

| Entity Type | Value |
|---|---|
| Sender | odom@gmail.com |
| Recipient | liam.espinoza@tryhatme.com |
| Subject | Exclusive Offer: Buy 100 Hats Get 99 Free Limited Time Only |
| Attachment | None |
| Direction | Inbound |

### 4.4 Suggested SIEM Queries

The following queries can be used to investigate the email and identify other related messages. These are suggested queries and have not been confirmed as executed.

**Search for the sender:**

```spl
index=* sourcetype=* "odom@gmail.com"
```

**Search for the recipient:**

```spl
index=* sourcetype=* "liam.espinoza@tryhatme.com"
```

**Search for the subject:**

```spl
index=* sourcetype=* "Exclusive Offer: Buy 100 Hats Get 99 Free Limited Time Only"
```

**Search for related email activity:**

```spl
index=* ("odom@gmail.com" OR "liam.espinoza@tryhatme.com")
```

**Investigation Objective:**

- Identify whether the sender contacted other employees.
- Determine whether similar promotional emails were received.
- Check whether any URLs or attachments were present in the original email data.
- Verify whether the recipient interacted with the message.

## 5. IOC Analysis

| Indicator | Value | Assessment |
|---|---|---|
| Sender Email | odom@gmail.com | External sender; reputation not independently verified |
| Recipient Email | liam.espinoza@tryhatme.com | Internal recipient |
| Subject | Exclusive Offer: Buy 100 Hats Get 99 Free Limited Time Only | Promotional/spam-style subject |
| Attachment | None | No attachment-based payload identified |
| URL | None in supplied content | No visible link identified |
| Email Direction | Inbound | External-to-internal communication |

**IOC Assessment:**

No confirmed malicious indicators were identified from the supplied email details. The sender's Gmail address alone does not establish malicious activity.

The available evidence is more consistent with generic promotional spam than a phishing attack.

## 6. Attack Timeline

| Time | Event |
|---|---|
| 12/03/2026 06:48:24.923 | Inbound promotional email received from odom@gmail.com |
| Dec 3, 2026 – 06:50 | SIEM generated Alert 1014 |
| During investigation | Email content and available indicators reviewed |
| Final assessment | Alert classified as False Positive |

**Timeline Observation:**

The supplied Time of Activity matches the email event timestamp. No timestamp discrepancy was identified.

## 7. Investigation Findings

The investigation identified the following findings:

1. The email originated from an external Gmail address.
2. The message promoted a bulk purchasing offer involving hats.
3. No attachment was included in the email.
4. No explicit URLs, login prompts, or credential-harvesting requests were present in the supplied content.
5. No impersonation of an internal employee, executive, vendor, or trusted brand was identified.
6. The email content resembles generic promotional marketing or unsolicited bulk spam.
7. The recipient's organization appears thematically related to the advertised product, but this does not independently establish that the sender or offer is legitimate.
8. No evidence of malware delivery, credential theft, or account compromise was provided.

### 7.1 Investigation Conclusion

The investigation found that the email was a generic promotional message advertising a bulk hat purchasing offer. The supplied content did not contain an attachment, visible URL, credential-harvesting prompt, or request for sensitive information.

Although the message was unsolicited and promotional in nature, there were no clear indicators of a targeted phishing attempt or malicious payload delivery.

The alert was therefore classified as a **False Positive (FP)** based on the available evidence.

**Note:** The original email headers and HTML were not provided for inspection. Hidden links, redirects, and sender authentication results have therefore not been independently verified.

## 8. Alert Classification

<PRIVATE_PERSON>

**Classification: False Positive (FP)**

**Reason:**

- No attachment or malware payload was identified.
- No visible malicious URL or credential-harvesting content was present in the supplied message.
- No trusted-entity impersonation was identified.
- The email contained generic promotional language.
- No evidence of malicious activity or compromise was provided.

The alert appears to have been triggered by the external sender detection logic rather than confirmed phishing activity.

## 9. Escalation Decision

**Escalation Required: No**

**Reason:**

- No confirmed malicious attachment or URL was identified.
- No credential theft or account compromise was observed.
- No evidence of endpoint infection or unauthorized access was provided.
- The message appears consistent with unsolicited promotional spam.

The alert does not currently meet the criteria for escalation to incident response.

## 10. Recommended Remediation Actions

Although the alert is classified as a False Positive, the following actions are recommended:

1. **Email Monitoring:** Monitor for additional promotional emails from the same sender.
2. **Spam Filtering:** Consider applying appropriate spam-filtering rules if similar unsolicited messages continue.
3. **Rule Fine-Tuning:** Review the external-domain detection rule to reduce false positives involving ordinary promotional emails.
4. **Email Verification:** Inspect the original email headers and HTML if additional assurance is required.
5. **User Awareness:** Remind employees to avoid interacting with unexpected links or providing sensitive information in unsolicited emails.

No endpoint isolation, credential reset, or malware-removal action is justified by the evidence currently available.

## 11. MITRE ATT&CK Mapping

**No confirmed MITRE ATT&CK technique identified.**

The available evidence does not establish a phishing attempt, malicious attachment delivery, credential harvesting, or execution activity.

Therefore, no ATT&CK technique is assigned to this alert.

## 12. Final Case Report

Time of Activity:  08/12/2026 17:51:01.766 - 18:26:18.017

List of Related Entities: 
- **Sender**: odom@gmail.com
- **Recipient**: liam.espinoza@tryhatme.com
- **Subject**: Exclusive Offer: Buy 100 Hats Get 99 Free Limited Time Only
- **Attachment**: None
- **Direction**: Inbound


Reason for Classifying as False Positive: 
- **No attachment** — There is no file payload for malware/macro-based delivery.
- **No embedded links or credential-harvesting content** — The provided content contains no URLs, login prompts, or requests for sensitive information (credentials, financial data, wire transfers, gift cards, etc.).
- **No impersonation of a trusted entity** — The sender does not spoof an internal employee, executive, vendor, or known brand; it's an external, unrelated marketing domain.
- **Content is generic bulk marketing/spam** — "Exclusive Offer", "Buy 100 Hats Get 99 Free" and "Limited Time Only" are classic mass-marketing/spam phrasing (commonly seen in affiliate marketing or MLM-style spam campaigns), not tailored social engineering directed at the recipient or organization.
- **Thematically plausible for the recipient** — The recipient domain (tryhatme.com) suggests a hat-related business, making this appear to be untargeted spam that was likely sent to many similar small-business addresses, rather than a deliberate attack against this specific organization.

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

Alert 1014 was investigated and classified as a **False Positive**.

The email was an unsolicited promotional message advertising a bulk hat purchasing offer. No attachment, visible malicious URL, credential-harvesting request, or confirmed malicious activity was identified in the supplied evidence.

The alert was triggered by the external sender detection rule, which requires further fine-tuning to distinguish suspicious phishing emails from ordinary promotional messages.

**Final Status:** False Positive – No Escalation Required.