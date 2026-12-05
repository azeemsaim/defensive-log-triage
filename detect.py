"""Summarise repeated failed authentications in sorted synthetic JSON Lines events."""
import argparse
import json
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from pathlib import Path


def alerts(events, *, threshold=3, window_seconds=300):
    if threshold < 2 or window_seconds < 1:
        raise ValueError('Threshold must be at least 2 and window must be positive')
    window = timedelta(seconds=window_seconds)
    failures = defaultdict(deque)
    previous = None
    for event in events:
        stamp = datetime.fromisoformat(event['time'])
        if stamp.utcoffset() is None:
            raise ValueError('Events must use timezone-aware timestamps')
        stamp = stamp.astimezone(timezone.utc)
        if previous is not None and stamp < previous:
            raise ValueError('Events must be sorted oldest to newest')
        previous = stamp

        actor = event['actor']
        source = event['source']
        outcome = event['outcome']
        if (not isinstance(actor, str) or not actor or not isinstance(source, str) or not source
                or outcome not in ('success', 'failure')):
            raise ValueError('Invalid authentication event')
        key = (actor, source)
        if outcome == 'success':
            failures.pop(key, None)
            continue
        history = failures[key]
        while history and stamp - history[0] > window:
            history.popleft()
        history.append(stamp)
        if len(history) == threshold:
            yield {'signal': 'RepeatedFailure', 'actor': actor, 'source': source,
                   'count': threshold, 'at': stamp.isoformat()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('events', type=Path)
    args = parser.parse_args()
    try:
        with args.events.open(encoding='utf-8-sig') as handle:
            findings = list(alerts(json.loads(line) for line in handle if line.strip()))
    except (OSError, ValueError, KeyError, TypeError) as error:
        parser.exit(2, f'Invalid event input ({type(error).__name__}).\n')
    for finding in findings:
        print(json.dumps(finding))


if __name__ == '__main__':
    main()
