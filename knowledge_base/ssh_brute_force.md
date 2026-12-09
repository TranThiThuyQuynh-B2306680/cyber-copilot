---
doc_type: playbook
topic: ssh_brute_force
log_source: suricata_eve
event_type: alert
alert_signature: "DEMO Possible SSH brute force"
category: "Suspicious authentication activity"
mitre_id: "T1110.001"
---

# SSH Brute Force and Possible Password Guessing

## 1. Purpose and Trigger Conditions

**Project trigger.** Use this playbook for a Suricata EVE `alert` event with signature `DEMO Possible SSH brute force` and category `Suspicious authentication activity`. A comparable signature involving repeated SSH access attempts can retrieve the same guidance. Confirm the service and authentication method from host records.

**Core questions**

1. Did the target SSH server record authentication failures, and for which accounts and methods?
2. Did authentication subsequently succeed, and was that access expected?
3. Do host, gateway, and session records justify escalation or account protection?

## 2. Technical Background and False Positive Context

An SSH network connection, an authentication attempt, accepted credentials, and activity inside a session are different events. One connection may carry several authentication attempts. OpenSSH authenticates the user before starting a requested shell, command, or other permitted service [2].

MITRE ATT&CK T1110.001 describes password guessing [1]. Repeated rejected passwords may support that hypothesis. Rejected public keys may indicate stale automation credentials. Additional benign explanations include typing errors, scheduled jobs after credential rotation, and unrelated users behind one shared gateway. Use the destination server's records to establish the account, method, and outcome.

## 3. Evidence and Interpretation

| Observation                                               | Possible interpretation                                 | Evidence to check next                                                   |
| --------------------------------------------------------- | ------------------------------------------------------- | ------------------------------------------------------------------------ |
| Network alert to TCP port 22                              | Possible SSH-related activity                           | Asset inventory, actual service, and target-host records                 |
| Connection ends before authentication                     | Health check, interrupted connection, or probing        | Surrounding events and expected monitoring activity                      |
| Repeated failed password records                          | The server rejected password attempts                   | Source, account, time window, and any later acceptance                   |
| Invalid-user or rejected-key messages                     | Retired account, obsolete key, or unauthorized attempts | Account lifecycle, job configuration, and authentication method          |
| Accepted login after several failures                     | Legitimate retry or potentially unauthorized access     | Account, method, gateway session, owner, and timing                      |
| Unexpected accepted login followed by privileged activity | Potentially significant business impact                 | Session records, audit events, affected resources, and account privilege |

**Preserve from raw EVE when available:** `timestamp`, `event_type`, `src_ip`, `src_port`, `dest_ip`, `dest_port`, `proto`, `flow_id`, and `alert.signature`, `alert.category`, and `alert.severity` [3]. From host and gateway records, preserve hostname, original time and offset, account, source address, authentication method, outcome, service unit, and process or session identifier. Preserve an available logged key fingerprint when relevant. Keep secrets and private keys out of tickets.

## 4. Investigation Workflow

1. Locate the original alert, identify the destination host at that time, and verify that it provides SSH.
2. Convert the sensor timestamp to the journal or logging system's time zone. Select a bounded interval, document clock differences, and verify log coverage.
3. Read authentication events in order. Count rejected and accepted authentications separately by account, source, and method. Several lines can describe one exchange.
4. Resolve shared VPN, NAT, or bastion addresses through gateway session records. A shared IP alone cannot establish that two events came from the same person.
5. Compare the sequence with maintenance tickets, scheduled jobs, credential changes, and owner confirmation. If access was accepted, review authorized automation and available session or audit records.
6. Assign a provisional priority using Section 6. Record affected accounts, privilege, verified outcomes, missing records, and who can provide them. Claims about commands executed or data accessed require session or audit evidence.

## 5. Worked Examples

- **A. Approved backup job uses a stale credential.** Failures begin after credential rotation and match the scheduler, account, and job interval. Confirm the change, update the job through the credential owner, and verify the next scheduled run.
- **B. Health checks generate repeated short connections.** A monitoring service repeatedly connects to TCP 22 and disconnects before authentication. Confirm its source and schedule and inspect the SSH journal for the same interval. Record any separate authentication events independently.
- **C. Account owner disputes an accepted login.** A privileged account authenticates outside the expected access window. The owner and automation team identify no expected session. Preserve authentication and audit records, escalate promptly, and coordinate account and session protection.

These examples require host evidence. The project dataset contains a network alert only for this case.

## 6. Response and Remediation

| Finding                                | Suggested incident priority                 | Recommended response and change impact                                                                   | Verification                                                                              |
| -------------------------------------- | ------------------------------------------- | -------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------- |
| Expected monitoring or user activity   | Low                                         | Document the owner, timing, and explanation.                                                             | Confirm the relevant host events match the expected behavior.                             |
| Stale automation credential            | Low to Medium according to job criticality  | Correct the identified job through its owner. Changing a shared credential may interrupt dependent jobs. | Confirm the next authorized run succeeds and repeated failures decline.                   |
| Unexplained rejected password attempts | Medium, adjusted for exposure and privilege | Preserve logs and review approved SSH access paths.                                                      | Check for accepted authentication over the reviewed interval and other affected accounts. |
| Unexplained successful login           | High, especially for a privileged account   | Escalate, preserve session evidence, and coordinate narrowly scoped protection.                          | Review active sessions, subsequent activity, and restored legitimate access.              |
| Network alert without host records     | Pending evidence                            | Request the SSH journal or centralized authentication logs.                                              | Check the correct host, interval, service unit, permissions, and retention.               |

## 7. CLI Verification and Response Commands

### 7.1. Read-only investigation commands

#### Inspect the network alert on the analyst workstation

**Environment:** PowerShell on Windows, from the repository root [6]. Use this query to identify the destination and the time window for the host-log request.

```powershell
Get-Content -LiteralPath .\data\eve.json |
    ConvertFrom-Json |
    Where-Object { $_.alert.signature -eq 'DEMO Possible SSH brute force' } |
    Select-Object timestamp, src_ip, dest_ip, dest_port, proto
```

**Expected result:** One TCP alert identifies the source and destination. It supplies no username, authentication method, or login outcome.

#### Inspect authentication records on the destination Ubuntu server

**Environment:** Bash on the destination Ubuntu server, using an account permitted to read the systemd journal. This example assumes OpenSSH logs under `ssh.service`. The demo time `09:10 +07:00` is `02:10 UTC`. The query covers five minutes on either side [4, 5].

```bash
journalctl -u ssh.service \
  --since '2026-12-08 02:05:00 UTC' \
  --until '2026-12-08 02:15:00 UTC' \
  --utc --no-pager
```

**Interpretation:** Review source, account, method, and result in chronological order. If the query returns no rows, check the server, unit, interval, permissions, retention, and centralized logging. The bundled repository contains no target-host journal.

### 7.2. Controlled containment / remediation guidance (only after verification)

**When and where.** Use the destination Ubuntu server when an administrator has prepared an approved OpenSSH policy change and confirmed the service unit is `ssh.service`. Retain known-good copies of the changed files, keep an administrative session open, and confirm independent recovery access.

**Impact.** A valid policy can still prevent new administrator logins or interrupt scheduled jobs. Check the authentication method required by both before reloading.

```bash
# Read-only checks before applying the change.
sudo /usr/sbin/sshd -t
sudo /usr/sbin/sshd -T |
  grep -E '^(passwordauthentication|pubkeyauthentication|permitrootlogin) '

# After approval, validate again and reload only if validation succeeds.
# sudo /usr/sbin/sshd -t && sudo systemctl reload ssh.service

# After reloading, check service state and recent messages.
systemctl is-active ssh.service
sudo journalctl -u ssh.service --since '5 minutes ago' --no-pager
```

**Verify and roll back.** Test a second authorized login before closing the original session. If access fails, restore the known-good files through the retained session or recovery console, validate them, reload, and repeat the login test. If `Match` rules apply, check the relevant connection-specific settings with `sshd -T -C`.

**Choose the action from the evidence.** A stale job credential calls for correcting the job and checking its next run. An unexplained successful login calls for account and active-session review. The bundled network alert calls for the authentication-log query in Section 7.1.

## 8. Project Example and Expected Copilot Output

- **Observed evidence:** At `2026-12-08T09:10:00+07:00`, Suricata recorded TCP traffic from `192.0.2.30` to `198.51.100.22:22`, with signature `DEMO Possible SSH brute force`, category `Suspicious authentication activity`, and rule severity `2`.
- **Assessment:** Possible SSH password guessing. The usernames, methods, number of failures, and login outcomes are unknown. Incident priority is pending host evidence.
- **Recommended next action:** Obtain the destination server's SSH authentication records around `02:10 UTC`. Verify any successful login against the account owner, method, and expected access path.
- **Suggested commands:** Use the Windows query in Section 7.1 to locate the alert. Use the `journalctl` query on the destination Ubuntu server if its service unit and logging configuration match the example.

## 9. References

1. MITRE ATT&CK. [Brute Force: Password Guessing, T1110.001](https://attack.mitre.org/techniques/T1110/001/).
2. OpenBSD Project. [sshd(8) — OpenSSH daemon](https://man.openbsd.org/sshd.8).
3. Open Information Security Foundation. [Suricata User Guide — EVE JSON Format](https://docs.suricata.io/en/latest/output/eve/eve-json-format.html).
4. Canonical. [Ubuntu Server Documentation — OpenSSH Server](https://ubuntu.com/server/docs/how-to/security/openssh-server/).
5. systemd. [journalctl manual](https://www.freedesktop.org/software/systemd/man/latest/journalctl.html).
6. Microsoft Learn. [PowerShell ConvertFrom-Json](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.utility/convertfrom-json).
