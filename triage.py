"""Triage authentication logs: normalise, run all detections, print findings and a summary."""
import argparse
import json
import sys
from collections import Counter
from pathlib import Path

import detections
import normalise
from detect import alerts as repeated_failures


def check_single_namespace(events):
    """Refuse input that mixes account domains or hosts.

    Accounts are keyed by user name, so 'admin' on two hosts or in two domains would be
    merged into one account. Split such input and triage each namespace separately.
    """
    # 4740 lockouts carry no account domain by design, so only logon outcomes are checked.
    logons = [e for e in events if e['outcome'] in ('success', 'failure')]
    namespaces = {e.get('namespace') for e in logons}
    known = sorted(namespaces - {None})
    if len(known) > 1:
        raise ValueError(f"input mixes account namespaces {known}; triage each separately")
    if known and None in namespaces:
        raise ValueError(f"input mixes namespace {known[0]} with records of unknown account namespace; "
                         "triage them separately")


def triage(events):
    events = sorted(events, key=lambda e: e['time'])
    check_single_namespace(events)
    # The original per-pair rule needs a known source; unknown sources are excluded, not merged.
    auth = [e for e in events if e['outcome'] in ('success', 'failure') and e['source'] is not None]
    findings = list(repeated_failures(auth)) + detections.run_all(events)
    findings.sort(key=lambda f: (f['at'], f['signal']))
    summary = {
        'events': len(events),
        'failures': sum(e['outcome'] == 'failure' for e in events),
        'unknown_source_events': sum(e['source'] is None for e in events if e['outcome'] in ('success', 'failure')),
        'successes': sum(e['outcome'] == 'success' for e in events),
        'failure_reasons': dict(Counter(e['reason'] for e in events if e['outcome'] == 'failure')),
        'findings': dict(Counter(f['signal'] for f in findings)),
    }
    return findings, summary


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('log', type=Path)
    parser.add_argument('--format', choices=('windows', 'linux'), required=True)
    parser.add_argument('--year', type=int, help='year for legacy syslog timestamps')
    parser.add_argument('--assume-utc', action='store_true', help='treat legacy syslog timestamps as UTC')
    args = parser.parse_args(argv)
    try:
        with args.log.open(encoding='utf-8-sig') as handle:
            lines = handle.read().splitlines()
        if args.format == 'windows':
            events = list(normalise.windows_events(lines))
        else:
            events = list(normalise.linux_auth(lines, year=args.year, assume_utc=args.assume_utc))
        findings, summary = triage(events)
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f'error: {error}', file=sys.stderr)
        return 2
    for finding in findings:
        print(json.dumps(finding))
    print(json.dumps({'summary': summary}))
    return 1 if findings else 0


if __name__ == '__main__':
    sys.exit(main())
