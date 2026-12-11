---
doc_type: playbook
topic: port_scanning
log_source: suricata_eve
event_type: alert
alert_signature: "DEMO Possible port scanning"
category: "Network scanning"
mitre_id: "T1046"
---

# Port Scanning and Network Service Discovery

## 1. Purpose and Trigger Conditions

**Project trigger.** Use this playbook for a Suricata EVE `alert` event with signature `DEMO Possible port scanning` and category `Network scanning`. For another ruleset, retrieve this article when the signature or rule description indicates possible port scanning or service discovery. A single destination port is insufficient to establish the pattern.

**Core questions**

1. Which hosts and services did the source contact during the observation window?
2. Do the source, timing, and destinations match an authorized activity?
3. Did any destination record unexpected access or subsequent endpoint activity?

## 2. Technical Background and False Positive Context

Network service discovery can appear as one source contacting many ports on one host or the same port on many hosts. MITRE ATT&CK describes adversary discovery of network services under T1046 [1]. An IDS signature provides a reason to investigate. The scope, authorization, and outcome determine the incident assessment.

Inventory agents, vulnerability scanners, and monitoring systems can legitimately contact many services. Application retries can also produce a high event count for a single destination and port. A destination port suggests a service; application metadata or server records can verify which service actually handled the traffic.

## 3. Evidence and Interpretation

| Observation                                     | Possible interpretation                                  | Evidence to check next                                                  |
| ----------------------------------------------- | -------------------------------------------------------- | ----------------------------------------------------------------------- |
| One source contacts many ports on one host      | Discovery across services on that host                   | Distinct ports, connection times, outcomes, and source process          |
| One source contacts the same port on many hosts | Service discovery across hosts, inventory, or monitoring | Destination list, asset roles, and approved scanner scope               |
| Many events refer to one host and port          | Retries, health checks, or multiple logs for one flow    | Flow identifiers, outage records, and client retry logs                 |
| Firewall permits traffic                        | Traffic passed that enforcement point                    | Server response, authentication records, and application activity       |
| An endpoint alert follows the network activity  | Possible follow-on access                                | Matching source attribution, affected host, account, and event timeline |

**Preserve from raw EVE when available:** `timestamp` with offset, `event_type`, `src_ip`, `src_port`, `dest_ip`, `dest_port`, `proto`, `flow_id`, `app_proto`, `alert.signature`, `alert.signature_id`, `alert.rev`, `alert.category`, `alert.severity`, and `alert.action`. Record the sensor and export name. One flow can produce several EVE records [2]. Preserve missing fields as unknown.

## 4. Investigation Workflow

1. Locate the original alert. Start with a bounded interval around it, such as five minutes on either side. Expand the interval if related activity reaches either boundary. Record the final window and sensor coverage.
2. Resolve the source and destination addresses to assets at the incident time. For a VPN, NAT gateway, or shared scanner, obtain the records needed to attribute the traffic.
3. Count distinct destinations and distinct ports per destination. Count records and identifiable flows separately. Repeated records for one port do not establish a multi-port pattern.
4. Compare the source, schedule, and exact target list with the approved job or change record. Check exceptions individually.
5. Review firewall, service, authentication, and endpoint records for subsequent activity. Give additional attention to sensitive services and unexplained activity from internal workstations [3].
6. Assign a provisional priority using Section 6. Record the observed scope, confidence, owner, unresolved questions, and next evidence source. Rule severity is a separate field from incident priority.

## 5. Worked Examples

- **A. Authorized scanner exceeds scope.** A job is approved for 12 servers. The firewall records a thirteenth destination in finance. Confirm the 12 authorized targets, ask the scanner owner to explain the exception, and check the finance host for service activity.
- **B. Application retries during an outage.** A workstation generates 40 events to one server on TCP 443. The application reports retries during the same interval. Group by destination and flow, then compare with the service outage timeline.
- **C. Discovery followed by unexpected access.** A workstation contacts administrative services across several servers. One server then records an unexplained successful login. Correlate the account and endpoint activity, preserve the timeline, and escalate if the access remains unexplained.

These examples are hypothetical. Use only the evidence supplied for the incident being assessed.

## 6. Response and Remediation

| Finding                                     | Suggested incident priority                         | Recommended response and change impact                                                             | Verification                                                                          |
| ------------------------------------------- | --------------------------------------------------- | -------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------- |
| Approved activity within scope              | Low                                                 | Document the job and close. No service change is required.                                         | Match the source, targets, and times to the job record.                               |
| Misconfigured scanner                       | Medium if it reaches sensitive assets               | Correct the verified job scope with its owner. The change affects future scan coverage.            | Confirm the next run still covers approved assets and excludes unintended targets.    |
| Unexplained probing                         | Medium, adjusted for exposure and asset criticality | Preserve evidence and review access paths. Use scoped containment only under Section 7.2.          | Confirm the affected service, source attribution, and legitimate access requirements. |
| Corroborated unexpected access or execution | High                                                | Escalate under the incident-response process and coordinate containment with the system owner [5]. | Review host evidence, business impact, and continued activity.                        |
| Single alert with limited context           | Pending evidence                                    | Request surrounding flow or firewall records.                                                      | Establish scope and outcome before selecting containment.                             |

## 7. CLI Verification and Response Commands

### 7.1. Read-only investigation commands

**Environment.** Run in PowerShell on the analyst workstation. Copy the
`$logPath` and `$sourceIp` assignments printed by `triage.py` before running
this block. The first query shows matching port-scanning alerts for the
selected source. The second summarizes records for that source across the file.

```powershell
$events = Get-Content -LiteralPath $logPath | ConvertFrom-Json

$events |
    Where-Object {
        $_.event_type -eq 'alert' -and
        $_.src_ip -eq $sourceIp
    } |
    Select-Object timestamp, src_ip, dest_ip,
        dest_port, proto,
        @{Name='signature';Expression={$_.alert.signature}}

$events |
    Where-Object {
        $_.src_ip -eq $sourceIp -and $null -ne $_.dest_port
    } |
    Group-Object event_type, dest_ip, dest_port |
    Select-Object Name, Count
```

**Interpretation.** `Count` is the number of records in each group across the
selected file. For incident correlation, narrow the review to the alert time
window and use flow identifiers where available to identify distinct flows.

### 7.2. Controlled containment / remediation guidance (only after verification)

**When and where.** Use elevated PowerShell on the destination Windows host after corroborating unauthorized probing, confirming the remote IP and local TCP port, and obtaining the service owner's approval. Check whether the IP is shared. Record a removal time because the rule has no automatic expiry.

**Impact and recovery.** The rule blocks access from the selected IP to one local service. Other users behind the same IP may lose access. Use a unique rule name so the administrator can remove this exact change.

```powershell
# Lab example. Confirm the values and use an unused rule name.
$rule = @{
    Name          = 'CyberCopilot-Lab-PortScan-Case001'
    DisplayName   = 'Cyber Copilot lab - Case 001'
    Direction     = 'Inbound'
    Action        = 'Block'
    Protocol      = 'TCP'
    LocalPort     = 443
    RemoteAddress = '192.0.2.10'
}
New-NetFirewallRule @rule -WhatIf

# After reviewing the preview, run the next line manually to apply.
# New-NetFirewallRule @rule -ErrorAction Stop

# After applying, verify the effective rule and its scope.
$active = Get-NetFirewallRule -PolicyStore ActiveStore -Name $rule.Name
$active | Select-Object Name, Enabled, Direction, Action
$active | Get-NetFirewallAddressFilter | Select-Object RemoteAddress
$active | Get-NetFirewallPortFilter | Select-Object Protocol, LocalPort

# Rollback at the review time or if legitimate access is affected.
# Remove-NetFirewallRule -Name 'CyberCopilot-Lab-PortScan-Case001'
```

**Verify the outcome.** Confirm that an approved client can still reach the service. The bundled alert shows one destination port and provides insufficient evidence to apply a block.

## 8. Project Example and Expected Copilot Output

> **Demo fixture.** The timestamps, IP addresses, and conclusions below apply only to the bundled `data/eve.json` example. Use the current input log as the evidence for each incident.

- **Observed evidence:** At `2026-12-08T09:00:00+07:00`, Suricata recorded TCP traffic from `192.0.2.10` to `198.51.100.10:443` with signature `DEMO Possible port scanning`, category `Network scanning`, and rule severity `2`.
- **Assessment:** Possible service discovery. The supplied export shows one destination and one port. The wider pattern, authorization, and access outcome remain unknown. Incident priority is pending corroboration.
- **Recommended next action:** Obtain surrounding flow records for the source and compare the target list with the approved scanner schedule.
- **Suggested commands:** Run the read-only PowerShell queries in Section 7.1. The sample does not establish the prerequisites for Section 7.2.

## 9. References

1. MITRE ATT&CK. [Network Service Discovery, T1046](https://attack.mitre.org/techniques/T1046/).
2. Open Information Security Foundation. [Suricata User Guide — EVE JSON Format](https://docs.suricata.io/en/latest/output/eve/eve-json-format.html).
3. MITRE ATT&CK. [Behavioral Detection Strategy for Network Service Discovery Across Platforms, DET0376](https://attack.mitre.org/detectionstrategies/DET0376/).
4. Microsoft Learn. [PowerShell Group-Object](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.utility/group-object).
5. NIST. [SP 800-61 Rev. 3 — Incident Response Recommendations and Considerations for Cybersecurity Risk Management](https://doi.org/10.6028/NIST.SP.800-61r3).
6. Microsoft Learn. [New-NetFirewallRule](https://learn.microsoft.com/en-us/powershell/module/netsecurity/new-netfirewallrule), [Get-NetFirewallAddressFilter](https://learn.microsoft.com/en-us/powershell/module/netsecurity/get-netfirewalladdressfilter), and [Get-NetFirewallPortFilter](https://learn.microsoft.com/en-us/powershell/module/netsecurity/get-netfirewallportfilter).
7. Microsoft Learn. [Remove-NetFirewallRule](https://learn.microsoft.com/en-us/powershell/module/netsecurity/remove-netfirewallrule).
8. IETF. [RFC 5737 — IPv4 Address Blocks Reserved for Documentation](https://www.rfc-editor.org/rfc/rfc5737.html).
