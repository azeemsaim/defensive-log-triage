# Defensive Log Triage

[![Tests on main](https://github.com/azeemsaim/defensive-log-triage/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/azeemsaim/defensive-log-triage/actions/workflows/tests.yml?query=branch%3Amain)

Analyses Windows and Linux sign-in logs to find password spraying, distributed guessing and successful logins after repeated failures, then walks through an investigation that separates a false positive from a compromise. It's an offline learning lab built on synthetic logs from a fictional organisation, not SOC work.

## Architecture

```mermaid
flowchart LR
    L[Sorted synthetic JSONL events] --> V[Validate event and timestamp]
    V --> W[Five-minute rolling window per user and source]
    W --> A[Threshold alert for analyst review]
```

## Version 2: broader detections and real log formats

The original rule counts failures for one user from one source. Real attacks are designed to avoid exactly that. Version 2 adds:

| Detection | Pattern | Why the per-pair rule misses it |
| --- | --- | --- |
| `PasswordSpray` (T1110.003) | One source, five or more accounts in 10 minutes | Each account sees only one or two failures |
| `DistributedGuessing` (T1110.001) | One account, four or more sources in 15 minutes | Each source stays under the threshold |
| `SuccessAfterFailures` (possible T1078) | A success after three or more failures for the account within 15 minutes | It only counts failures, never reports that a login then succeeded, and needs three failures within 5 minutes. In the sample, j.citizen's three failures span 5 minutes 40 seconds. |
| `AccountLockout` | Windows event 4740 with the caller computer | Context for the analyst, not a detection |

`normalise.py` reads two formats into one event shape:

- **Windows Security events 4624, 4625 and 4740** as JSON Lines, mapping `SubStatus` codes such as `0xC000006A` (bad password) and `0xC0000064` (unknown user), and logon types (2 interactive, 3 network, 10 remote desktop).
- **Linux `sshd`** lines from `auth.log` or the journal, including `invalid user`. Legacy syslog timestamps have no year or time zone, so the tool refuses to guess and requires `--year` and `--assume-utc`.

```sh
python3 triage.py --format windows samples/windows-security.jsonl
python3 triage.py --format linux samples/linux-auth.log
```

Findings carry context to rule out false positives (logon type, whether the success came from a failing source, unknown-account names).

**Input rules.** Records with no usable source (Windows `IpAddress` and `WorkstationName` both `-` or missing) keep `source: null` and are left out of every source-based correlation rather than grouped under a placeholder. Accounts are keyed by user name, so one run must cover a single account namespace: one Windows account domain (`TargetDomainName`) or one Linux host. Mixed input is refused, including logon records with no domain or host mixed with records that have one; split it and triage each part. Lockout (4740) callers are reported as `caller`, never used as a logon source. The [worked investigation](investigation-example.md) separates a user mistyping a new password from a spray that guessed a real password, and ends with containment recommendations and a ticket note.

Export command for a lab machine (written from Microsoft's event schema; **not yet run against a real Security log in this portfolio**):

```powershell
Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4624, 4625, 4740; StartTime = (Get-Date).AddHours(-24) } |
  ForEach-Object {
    $d = @{}; ([xml]$_.ToXml()).Event.EventData.Data | ForEach-Object { $d[$_.Name] = $_.'#text' }
    [pscustomobject]@{ TimeCreated = $_.TimeCreated.ToUniversalTime().ToString('o'); Id = $_.Id
      TargetUserName = $d.TargetUserName; IpAddress = $d.IpAddress; WorkstationName = $d.WorkstationName
      LogonType = $d.LogonType -as [int]; Status = $d.Status; SubStatus = $d.SubStatus
      TargetDomainName = if ($_.Id -ne 4740) { $d.TargetDomainName }
      CallerComputerName = if ($_.Id -eq 4740) { $d.TargetDomainName } } | ConvertTo-Json -Compress
  }
```

For 4624 and 4625, `TargetDomainName` is the account's domain and is kept for the namespace check. For 4740, Windows stores the caller computer name in that field, so it is exported as `CallerComputerName` instead and kept separate from the logon source.

## Implementation and demonstration

Requires Python 3.11+. The detector counts failures for each user and source pair and reports at the third failure within five minutes, including the window boundary. A successful login for the same pair clears that window. The CLI validates the trace before emitting findings.

```sh
python3 detect.py events.jsonl
python3 -m unittest discover -v
```

The example emits one `RepeatedFailure` finding for fictional `lab-user` and the reserved documentation address `192.0.2.10`.

## Testing and security

The original five tests cover time-window boundaries, source isolation, successful sign-in resets, sorting and invalid outcomes. Version 2 adds 22 tests for parsing, unknown-source and namespace handling, each detector's window and reset behaviour, false-positive context, and both end-to-end scenarios. Run them all with `python3 -m unittest discover -v`. The program reads the file locally. Real authentication logs may expose identities and internal addresses. Keep real data within the approved incident-handling environment.

## Limits and lessons

An alert marks a threshold crossing. Its count describes the rule at the crossing. It does not count every attempt in the broader incident, and a subsequent successful event clears that pair’s window without an additional alert. Check account activity, authentication context, known service accounts and the user's report before escalating. The demo requires chronological input and keeps per-pair state in memory. Many distinct identities, out-of-order data and long-running streams would require additional bounds, eviction and event-time processing. The original rule can miss low-rate or distributed activity. Version 2 adds spray and distributed detection, but a slow attacker spacing attempts beyond the windows will still pass. All thresholds are illustrative, not tuned against real traffic.

## Implementation note

AI engineering agents wrote and tested the code: Codex built version 1, and Claude Code built version 2, which Codex reviewed independently. I set the requirements and boundaries, reviewed the evidence and findings, and approved the release. The included events are fictional.

[MIT licence](LICENSE)
