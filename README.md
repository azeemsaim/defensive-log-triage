# Defensive Log Triage

An offline learning exercise for deciding when repeated authentication failures warrant investigation. The sample data represents a fictional organisation.

## Architecture

```mermaid
flowchart LR
    L[Sorted synthetic JSONL events] --> V[Validate event and timestamp]
    V --> W[Five-minute rolling window per user and source]
    W --> A[Threshold alert for analyst review]
```

## Implementation and demonstration

Requires Python 3.11+. The detector counts failures for each user and source pair and reports at the third failure within five minutes, including the window boundary. A successful login for the same pair clears that window. The CLI validates the trace before emitting findings.

```sh
python3 detect.py events.jsonl
python3 -m unittest discover -v
```

The example emits one `RepeatedFailure` finding for fictional `lab-user` and the reserved documentation address `192.0.2.10`.

## Testing and security

Five local tests cover time-window boundaries, source isolation, successful sign-in resets, sorting and invalid outcomes. The program reads the file locally. Real authentication logs may expose identities and internal addresses. Keep real data within the approved incident-handling environment.

## Limits and lessons

An alert marks a threshold crossing. Its count describes the rule at the crossing. It does not count every attempt in the broader incident, and a subsequent successful event clears that pair’s window without an additional alert. Check account activity, authentication context, known service accounts and the user's report before escalating. The demo requires chronological input and keeps per-pair state in memory. Many distinct identities, out-of-order data and long-running streams would require additional bounds, eviction and event-time processing. The rule can miss low-rate or distributed activity.

## Implementation note

The detector and tests were prepared with AI assistance for this portfolio lab. The included events are fictional.
