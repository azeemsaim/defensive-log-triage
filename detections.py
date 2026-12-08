"""Authentication detections beyond the per-pair threshold in detect.py.

Each finding is a lead for an analyst, not a verdict. Findings carry the context an
analyst needs to rule out the common false positives.
"""
from collections import defaultdict, deque
from datetime import datetime, timedelta

MITRE = {
    'PasswordSpray': 'T1110.003 Password Spraying',
    'DistributedGuessing': 'T1110.001 Password Guessing',
    'SuccessAfterFailures': 'T1078 Valid Accounts (possible)',
}


def _time(event):
    return datetime.fromisoformat(event['time'])


def _check_sorted(events):
    previous = None
    for event in events:
        stamp = _time(event)
        if previous is not None and stamp < previous:
            raise ValueError('Events must be sorted oldest to newest')
        previous = stamp
        yield stamp, event


def password_spray(events, *, min_accounts=5, window_seconds=600):
    """One source failing against many distinct accounts in a short window."""
    window = timedelta(seconds=window_seconds)
    history = defaultdict(deque)  # source -> deque[(time, actor, reason)]
    reported = set()
    for stamp, event in _check_sorted(events):
        if event['outcome'] != 'failure' or event['source'] is None:
            continue  # an unknown source cannot be correlated with anything
        recent = history[event['source']]
        recent.append((stamp, event['actor'], event.get('reason')))
        while stamp - recent[0][0] > window:
            recent.popleft()
        accounts = {actor for _, actor, _ in recent}
        if len(accounts) >= min_accounts and event['source'] not in reported:
            reported.add(event['source'])
            unknown = sorted({a for _, a, r in recent if r == 'unknown-user'})
            yield {'signal': 'PasswordSpray', 'source': event['source'], 'accounts': len(accounts),
                   'unknown_accounts': unknown, 'first': recent[0][0].isoformat(), 'at': stamp.isoformat(),
                   'technique': MITRE['PasswordSpray']}


def distributed_guessing(events, *, min_sources=4, window_seconds=900):
    """One account failing from many distinct sources: misses the per-source threshold by design."""
    window = timedelta(seconds=window_seconds)
    history = defaultdict(deque)  # actor -> deque[(time, source)]
    reported = set()
    for stamp, event in _check_sorted(events):
        if event['outcome'] != 'failure' or event['source'] is None:
            continue
        recent = history[event['actor']]
        recent.append((stamp, event['source']))
        while stamp - recent[0][0] > window:
            recent.popleft()
        sources = {source for _, source in recent}
        if len(sources) >= min_sources and event['actor'] not in reported:
            reported.add(event['actor'])
            yield {'signal': 'DistributedGuessing', 'actor': event['actor'], 'sources': sorted(sources),
                   'at': stamp.isoformat(), 'technique': MITRE['DistributedGuessing']}


def success_after_failures(events, *, min_failures=3, window_seconds=900):
    """A success for an account shortly after repeated failures for that account.

    Reports whether the success came from a source that was failing, and the logon type,
    so the analyst can separate "user mistyped after a password change" from "an
    attacker's guess worked".
    """
    window = timedelta(seconds=window_seconds)
    failures = defaultdict(deque)  # actor -> deque[(time, source)]
    for stamp, event in _check_sorted(events):
        recent = failures[event['actor']]
        while recent and stamp - recent[0][0] > window:
            recent.popleft()
        if event['outcome'] == 'failure':
            recent.append((stamp, event['source']))
        elif event['outcome'] == 'success':
            if len(recent) >= min_failures:
                failing_sources = {source for _, source in recent if source is not None}
                yield {'signal': 'SuccessAfterFailures', 'actor': event['actor'], 'source': event['source'],
                       'prior_failures': len(recent), 'failing_sources': len(failing_sources),
                       # None means the success's source is unknown, so the question cannot be answered.
                       'success_from_failing_source': (event['source'] in failing_sources
                                                       if event['source'] is not None else None),
                       'logon_type': event.get('logon_type'), 'at': stamp.isoformat(),
                       'technique': MITRE['SuccessAfterFailures']}
            recent.clear()


def lockouts(events):
    """Pass through Windows 4740 lockout records as context."""
    for stamp, event in _check_sorted(events):
        if event['outcome'] == 'lockout':
            yield {'signal': 'AccountLockout', 'actor': event['actor'], 'caller': event.get('caller'),
                   'at': stamp.isoformat()}


def run_all(events):
    events = list(events)
    findings = []
    for detector in (password_spray, distributed_guessing, success_after_failures, lockouts):
        findings.extend(detector(events))
    return sorted(findings, key=lambda f: (f['at'], f['signal']))
