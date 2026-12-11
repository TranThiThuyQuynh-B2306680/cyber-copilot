---
doc_type: playbook
topic: ip_reputation
log_source: suricata_eve
event_type: alert
alert_signature: "IP Reputation Alert"
category: "Threat Intelligence"
mitre_id: "Not determined"
---

# IP Reputation and Threat Intelligence Triage

## 1. Purpose and Trigger Conditions

Use this playbook when an IDS alert indicates that
a network address matches a threat intelligence list,
a poor reputation indicator, or a known hostile host rule.

Supported alert families include:

- ET CINS Active Threat Intelligence Poor Reputation IP
- ET DROP Dshield Block Listed Source
- ET COMPROMISED Known Compromised or Hostile Host Traffic

A reputation match is an investigative indicator.
It does not confirm successful exploitation,
malware infection, or unauthorized access.

## 2. Technical Background and False Positive Context

IP reputation systems identify addresses associated
with previously observed suspicious network activity.

CINS uses threat intelligence collected from network
security sensors. DShield aggregates observations
of suspicious Internet activity.

Reputation information may become outdated.
IP addresses may also be shared or reassigned.

Possible false positive conditions include:

- Shared hosting infrastructure
- NAT gateways
- VPN and proxy services
- Reassigned public IP addresses
- Outdated threat intelligence
- Authorized security testing

Historical alerts must not be interpreted as proof
that an address remains malicious today.

## 3. Evidence and Interpretation

Preserve the original alert signature, timestamp,
source IP, destination IP, destination port,
transport protocol, rule severity, and rule action.

Determine which endpoint matched the intelligence
indicator by reviewing the rule definition.

Do not assume the source IP is always the listed IP.

An allowed action does not establish successful access.
A blocked action does not establish that the entire
incident was prevented.

One alert does not establish repeated activity
or successful compromise.

## 4. Investigation Workflow

1. Identify the original IDS alert and rule signature.
2. Determine the endpoint associated with the indicator.
3. Review related network events around the alert time.
4. Check the affected asset and expected services.
5. Compare the activity with firewall and endpoint logs.
6. Review threat intelligence using its observation date.
7. Identify legitimate explanations and missing evidence.
8. Document the findings and assign provisional priority.

## 5. False Positive Assessment

Check whether the connection is associated with
approved business applications, authorized scanners,
shared infrastructure, or known external services.

Do not classify an incident as confirmed solely
because an IP address appears on a reputation list.

## 6. Incident Priority and Remediation

Low priority:
An isolated reputation alert with no additional
evidence of unauthorized activity.

Medium priority:
Unexpected communication involving a sensitive
service or repeated suspicious network activity.

High priority:
Corroborating evidence of unauthorized access,
malicious endpoint activity, or confirmed compromise.

Recommended actions:

- Preserve relevant network and endpoint logs.
- Review affected assets and active connections.
- Verify the freshness and relevance of the indicator.
- Escalate corroborated suspicious activity.
- Review firewall policy with the administrator.
- Consider temporary containment when justified
  and explicitly authorized.

Keep incident priority separate from IDS rule severity.

Do not automatically block an IP address based only
on a reputation alert.

## 7. Verification and Response Procedures

### 7.1. Read-only CLI Verification

The administrator should replace the example IP
with the endpoint identified during investigation.

The following PowerShell commands inspect saved
Suricata alert records without modifying the system.

```powershell
$logPath = "data/eve_real.json"
$indicatorIp = "192.0.2.10"

$events = Get-Content -LiteralPath $logPath |
    ForEach-Object { $_ | ConvertFrom-Json }

$events |
    Where-Object {
        $_.event_type -eq 'alert' -and
        (
            $_.src_ip -eq $indicatorIp -or
            $_.dest_ip -eq $indicatorIp
        )
    } |
    Select-Object timestamp, src_ip, dest_ip,
        dest_port, proto,
        @{Name='signature';Expression={$_.alert.signature}}
```

Inspect local TCP connections on the affected Windows
host when authorized.

```powershell
Get-NetTCPConnection |
    Select-Object LocalAddress, LocalPort,
        RemoteAddress, RemotePort, State
```

Current connections cannot independently verify
historical network activity.

### 7.2. Response Considerations

Any containment or firewall modification requires
administrator approval and sufficient evidence.

Document the affected asset, indicator, supporting
evidence, response decision, and investigation outcome.

## 9. References

- CINS Active Threat Intelligence:
  https://cinsarmy.com/active-threat-intelligence/

- SANS Internet Storm Center:
  https://isc.sans.edu/

- Suricata Documentation:
  https://docs.suricata.io/
