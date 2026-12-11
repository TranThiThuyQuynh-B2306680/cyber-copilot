---
doc_type: playbook
topic: suspicious_dns
log_source: suricata_eve
event_type: alert
alert_signature: "DEMO Suspicious DNS query"
category: "Suspicious DNS"
mitre_id: "T1071.004"
---

# Suspicious DNS Query and DNS Activity Triage

## 1. Purpose and Trigger Conditions

**Project trigger.** Use this playbook for a Suricata EVE `alert` event with signature `DEMO Suspicious DNS query` and category `Suspicious DNS`. Related `dns` events and resolver logs supply transaction evidence. An ordinary DNS request alone is insufficient to classify the activity as suspicious.

**Core questions**

1. Which endpoint and application issued the query?
2. Which name and record type were requested, and what response was observed?
3. Do the DNS pattern and subsequent endpoint or network activity support a legitimate explanation or escalation?

## 2. Technical Background and False Positive Context

A client commonly sends a DNS question to a recursive resolver. The resolver may answer from cache or consult other servers [1]. Preserve four facts separately: the resolver contacted, the name queried, the data returned, and any address the client subsequently contacted.

Updates, telemetry, monitoring, misconfigured applications, and retired service names can generate repeated requests or changing subdomains. MITRE ATT&CK T1071.004 describes adversary use of DNS for command and control [2]. Establishing that interpretation requires corroboration such as a suspicious requesting process and related network activity.

## 3. Evidence and Interpretation

| Observation                        | Possible interpretation                                                                   | Evidence to check next                                                  |
| ---------------------------------- | ----------------------------------------------------------------------------------------- | ----------------------------------------------------------------------- |
| A or AAAA query                    | The client requested IPv4 or IPv6 address data.                                           | Query name, answer, and subsequent client flows.                        |
| TXT query or varying subdomains    | Ordinary application activity or an unusual automated pattern.                            | Application identity, baseline, affected clients, and time window.      |
| NXDOMAIN                           | The responding server reports that the queried name does not exist.                       | Stale names, typos, deployment changes, and distinct failing names [3]. |
| NOERROR without the requested data | The response can indicate that the name exists while the requested record type is absent. | Answer and authority sections, aliases, and response context [3].       |
| SERVFAIL                           | The server could not complete the request.                                                | Resolver health and failures on comparable clients.                     |
| Address returned in a DNS answer   | The resolver returned that address to the client.                                         | Endpoint or flow evidence of a subsequent connection.                   |

**Preserve from raw EVE when available:** `timestamp`, `event_type`, `src_ip`, `src_port`, `dest_ip`, `dest_port`, `proto`, `flow_id`, and `alert.signature`, `alert.category`, and `alert.severity`. For decoded transactions, retain the sensor's DNS schema version, transaction ID, request/response direction, query name and type, response code, answers, and TTL when recorded. Suricata EVE DNS version 3 examples use `dns.queries[].rrname`, `dns.queries[].rrtype`, and `dns.rcode` on responses [4].

## 4. Investigation Workflow

1. Record the alert time, offset, source, destination, and observation point. Start with a bounded interval and document any gaps in coverage.
2. Identify the resolver and the original client. If the sensor observes a shared forwarding resolver upstream, request client-facing resolver records.
3. Find the matching question and response. Use `flow_id` where available, then compare transaction ID, direction, time, and question. A flow can carry several DNS transactions.
4. Count requests, responses, distinct names, and affected clients separately. Compare the pattern with the endpoint's history and peers that perform the same role. Account for caching when comparing client and upstream logs.
5. Identify the process and check deployments, application dependencies, and the asset owner's explanation. Correlate any returned addresses with later connections and endpoint detections.
6. Assign a provisional priority using Section 6. Record missing transaction or process evidence explicitly. An empty export search leaves those facts unknown.

## 5. Worked Examples

- **A. Authorized updater runs outside its deployment window.** Managed laptops request changing vendor subdomains overnight. Endpoint logs identify the approved updater, but its schedule differs from the change record. Verify the deployment configuration, correct the schedule if needed, and check the next run.
- **B. Application repeatedly requests a retired name.** A resolver returns NXDOMAIN after a service migration. The application owner finds an obsolete configuration entry. Correct the entry and verify service recovery and the decline in failed queries after relevant cache intervals.
- **C. Unexplained process and related outbound traffic.** One workstation repeatedly queries a rare name. Endpoint records identify an unexpected process, and flow logs show a subsequent connection to an address returned in the response. Preserve the DNS, endpoint, and flow timeline and escalate the combined evidence.

These examples illustrate possible outcomes. The bundled alert supplies no queried name or process.

## 6. Response and Remediation

| Finding                              | Suggested incident priority                   | Recommended response and change impact                                                                                           | Verification                                                                             |
| ------------------------------------ | --------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------- |
| Expected application activity        | Low                                           | Document the application owner, domain, and baseline.                                                                            | Confirm process, timing, and dependency.                                                 |
| Configuration fault                  | Low to Medium according to service disruption | Correct the verified application or deployment configuration. A change can affect name resolution for that application.          | Confirm service recovery and reduced failures.                                           |
| Unexplained behavior on one endpoint | Medium                                        | Preserve transactions and request process telemetry.                                                                             | Establish which application issued the queries and whether related connections occurred. |
| Corroborated malicious activity      | High                                          | Escalate. Coordinate endpoint response or a scoped DNS policy with the owners. A shared domain may support several applications. | Check endpoint activity, policy effect, and legitimate dependencies.                     |
| Alert metadata only                  | Pending evidence                              | Obtain the matching DNS transaction.                                                                                             | Identify the query and response before proposing a domain restriction.                   |

## 7. CLI Verification and Response Commands

### 7.1. Read-only investigation commands

**Environment.** Run in PowerShell on the analyst workstation. Set `$logPath`
and `$sourceIp` using the assignments printed by `triage.py`. The first query
shows DNS alerts for the selected source. The second searches for decoded DNS
events involving that IP in either direction [4, 5].

```powershell
$events = Get-Content -LiteralPath $logPath | ConvertFrom-Json

$events |
    Where-Object {
        $_.event_type -eq 'alert' -and
        $_.src_ip -eq $sourceIp -and
        $_.alert.signature -eq 'DEMO Suspicious DNS query'
    } |
    Select-Object timestamp, src_ip, dest_ip, dest_port, proto

$events |
    Where-Object {
        $_.event_type -eq 'dns' -and
        ($_.src_ip -eq $sourceIp -or $_.dest_ip -eq $sourceIp)
    } |
    Select-Object timestamp, flow_id, src_ip, dest_ip, dns |
    ConvertTo-Json -Depth 8
```

**Interpretation.** Use the alert timestamp and, when available, the flow
identifier or DNS transaction details to correlate candidate records. An empty
second result means the selected file contains no matching decoded DNS events.
Check the resolver logs for the queried name and response.

### 7.2. Controlled containment / remediation guidance (only after verification)

**When and where.** Use PowerShell on the affected Windows client after identifying the exact DNS name from resolver logs. If the application owner has corrected a DNS configuration problem, check whether a stale local entry is still affecting the application.

```powershell
$name = (Read-Host 'Verified DNS name').Trim().TrimEnd('.')
Get-DnsClientCache |
    Where-Object { $_.Entry -and $_.Entry.TrimEnd('.') -eq $name } |
    Select-Object Entry, RecordType, Status, TimeToLive, Data

# Optional remediation after preserving evidence and verifying the upstream fix.
# Clear-DnsClientCache
```

**Impact and recovery.** Clearing the cache removes all local DNS cache entries. They repopulate through subsequent lookups, and previous entries cannot be restored with an undo command. Preserve the relevant result first. If the application can wait, allow the entry's TTL to expire.

**Verify the outcome.** Test the approved application and check its resolver logs. For suspected malicious activity, preserve the DNS and endpoint evidence. The bundled alert contains no queried name and does not justify flushing the cache or blocking the resolver.

## 8. Project Example and Expected Copilot Output

> **Demo fixture.** The timestamps, IP addresses, and conclusions below apply only to the bundled `data/eve.json` example. Use the current input log as the evidence for each incident.

- **Observed evidence:** At `2026-12-08T09:05:00+07:00`, Suricata recorded UDP traffic from `192.0.2.20` to `198.51.100.53:53`, with signature `DEMO Suspicious DNS query`, category `Suspicious DNS`, and rule severity `2`.
- **Assessment:** A DNS-related rule matched. The queried name, response, requesting application, and subsequent activity remain unknown. Incident priority is pending transaction evidence.
- **Recommended next action:** Obtain client-facing resolver or decoded EVE DNS records for the source and time window. Correlate the question and response before evaluating the domain.
- **Suggested commands:** Run both read-only queries in Section 7.1. Preserve the empty DNS-event result as a limitation of the supplied export.

## 9. References

1. P. Mockapetris. [RFC 1035 — Domain Names: Implementation and Specification](https://www.rfc-editor.org/rfc/rfc1035.html), section 4.
2. MITRE ATT&CK. [Application Layer Protocol: DNS, T1071.004](https://attack.mitre.org/techniques/T1071/004/).
3. M. Andrews. [RFC 2308 — Negative Caching of DNS Queries](https://www.rfc-editor.org/rfc/rfc2308.html), sections 2.1 and 2.2.
4. Open Information Security Foundation. [Suricata User Guide — EVE JSON Format](https://docs.suricata.io/en/latest/output/eve/eve-json-format.html), DNS events and examples.
5. Microsoft Learn. [PowerShell ConvertFrom-Json](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.utility/convertfrom-json).
