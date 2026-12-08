# Example investigation: password spray with one successful guess

**Lab exercise, not a real incident.** All accounts, hosts and addresses are fictional; `203.0.113.0/24` and `198.51.100.0/24` are documentation ranges. This write-up shows the triage method, not professional SOC experience.

Input: `samples/windows-security.jsonl` → `python3 triage.py --format windows samples/windows-security.jsonl`

## 1. Triage the alerts

| Time (AEST) | Signal | Entity | First assessment |
| --- | --- | --- | --- |
| 08:30:40 | RepeatedFailure | m.lee from 10.20.0.31 | Probably benign: see below |
| 08:31:02 | SuccessAfterFailures | m.lee, logon type 2 | Probably benign |
| 09:04:10 | PasswordSpray | source 203.0.113.50, 5 accounts within 10 min, 1 unknown account at crossing | **Investigate** |
| 09:07:30 | AccountLockout | b.smith, caller LAB-RDGW-01 | Side effect of the spray |
| 09:09:20 | SuccessAfterFailures | j.citizen from 203.0.113.50, logon type 3 | **Likely compromise. Escalate now.** |

## 2. Separate the false positive

m.lee failed three times and then succeeded:

- from the same internal workstation (`10.20.0.31`, `LAB-WS-031`)
- with logon type **2** (interactive, at the keyboard)
- with only `bad-password` failures, within about a minute, during business hours.

This matches a user mistyping a recently changed password. **Verify, don't assume:** confirm with the help desk whether a password reset happened that morning. If so, close with that evidence. Tuning idea: down-rank SuccessAfterFailures for interactive logons from the user's assigned device. Don't suppress it entirely.

## 3. Investigate the spray

- **One external source, many accounts, few attempts each** is the spray pattern (MITRE T1110.003). It stays under per-account lockout thresholds on purpose, which is why the per-pair `RepeatedFailure` rule never fired for it.
- `unknown-user` failures (`test`, `scanner`) suggest the attacker is guessing usernames as well as passwords.
- Logon type **3** is a network logon. Together with the lockout recorded on `LAB-RDGW-01`, it *suggests* the attempts came through the remote desktop gateway. The 4625 records alone don't prove which service was used (see assumptions).

## 4. The successful guess

`j.citizen` failed once during the spray, twice more, then **succeeded from the same external address**. A success following failures from an attacker's source is the highest-priority finding here.

Indicators of compromise to record: source `203.0.113.50`, account `j.citizen`, success time 09:09:20 AEST, gateway `LAB-RDGW-01`.

**Why the original per-pair rule stayed silent for j.citizen.** The three failures from `203.0.113.50` were at 09:03:10, 09:08:15 and 09:08:50. That spans 5 minutes 40 seconds, so no three fall inside the five-minute `RepeatedFailure` window. Only the version 2 detector, which looks back 15 minutes for the account, links the failures to the success.

## 5. Recommended containment (for the incident owner to approve)

1. Disable `j.citizen` or reset the password **and revoke sessions**. A password reset alone leaves existing sessions alive.
2. Block `203.0.113.50` at the gateway or firewall, and record that the attacker can change addresses.
3. Review what `j.citizen` accessed after 09:09:20 (logon events 4624 with the same logon ID, file and mail access).
4. Check whether other sprayed accounts (`a.nguyen`, `b.smith`, `c.jones`, `d.brown`) succeeded later from any source.
5. Longer term: require MFA on the gateway, and consider smart lockout or IP reputation controls.

## Assumptions in this write-up

- All events come from one account domain and are complete for the period. Missing records would change the counts.
- Times are the event times in the export, converted from AEST (+10:00) to UTC by the tool.
- The link to the RD gateway is inferred from the 4740 caller and logon type 3, not proven by the 4625 records.
- m.lee's password change is a hypothesis to confirm with the help desk, not a fact in the logs.
- `203.0.113.50` is treated as external and unauthorised. In reality, check change records for a planned test and asset records for company VPN egress first.

## 6. What this lab does not show

The tool can't tell whether 203.0.113.50 is a VPN egress the organisation uses, a known penetration test, or a cloud host. An analyst confirms that from asset and change records. It doesn't follow the session after logon. That needs process, file and network telemetry the sample doesn't contain.

## Incident note (ticket format)

```text
Summary:     Password spray, likely via the RD gateway; one account (j.citizen) authenticated from the spraying source.
Severity:    High - valid credentials likely obtained by an external party.
Evidence:    triage.py findings PasswordSpray 09:04:10, SuccessAfterFailures 09:09:20 (logon type 3, 203.0.113.50).
Ruled out:   m.lee findings - interactive logon from assigned workstation after password change (to confirm with help desk).
Actions:     Escalated to incident owner for account disable + session revocation + source block (pending approval).
Next:        Post-logon activity review for j.citizen; check other sprayed accounts for later success.
```
