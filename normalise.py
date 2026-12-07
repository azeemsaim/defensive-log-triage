"""Normalise Windows Security and Linux sshd authentication records.

Every parser yields the same event shape used by the detectors:

    {"time": aware ISO-8601, "actor": str, "source": str, "outcome": "success"|"failure",
     "origin": "windows"|"linux", "reason": str|None, "logon_type": int|None}

Unparseable lines raise ValueError with the line number instead of being skipped silently,
because a quietly ignored record is a gap in an investigation.
"""
import json
import re
from datetime import datetime, timezone

# Microsoft documents these NTSTATUS sub-status codes for event 4625.
FAILURE_REASONS = {
    '0xc000006a': 'bad-password',
    '0xc0000064': 'unknown-user',
    '0xc0000234': 'locked-out',
    '0xc0000072': 'disabled',
    '0xc000006f': 'outside-logon-hours',
    '0xc0000071': 'password-expired',
    '0xc0000193': 'account-expired',
}
WINDOWS_IDS = {4624: 'success', 4625: 'failure'}


def _aware(value, line_no):
    try:
        stamp = datetime.fromisoformat(str(value).replace('Z', '+00:00'))
    except ValueError:
        raise ValueError(f'line {line_no}: invalid timestamp') from None
    if stamp.utcoffset() is None:
        raise ValueError(f'line {line_no}: timestamp has no time zone')
    return stamp.astimezone(timezone.utc).isoformat()


def windows_events(lines):
    """Parse JSON Lines exported from the Security log (see README for the export command).

    Event 4740 (account locked out) is returned with outcome 'lockout' so it can be reported
    as context; detectors only count success and failure.
    """
    for line_no, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            raise ValueError(f'line {line_no}: not valid JSON') from None
        event_id = record.get('Id')
        if event_id not in (4624, 4625, 4740):
            continue  # other Security events are out of scope, not errors
        actor = record.get('TargetUserName')
        if not isinstance(actor, str) or not actor:
            raise ValueError(f'line {line_no}: missing TargetUserName')
        # Windows writes '-' for IpAddress on local logons; fall back to the workstation name.
        ip = record.get('IpAddress')
        source = (ip if ip not in (None, '', '-', '::1', '127.0.0.1') else None) \
            or record.get('WorkstationName') or ip or '-'
        if event_id == 4740:
            yield {'time': _aware(record.get('TimeCreated'), line_no), 'actor': actor.lower(),
                   'source': record.get('CallerComputerName') or source, 'outcome': 'lockout',
                   'origin': 'windows', 'reason': None, 'logon_type': None}
            continue
        status = str(record.get('SubStatus') or record.get('Status') or '').lower()
        yield {
            'time': _aware(record.get('TimeCreated'), line_no),
            'actor': actor.lower(),
            'source': source,
            'outcome': WINDOWS_IDS[event_id],
            'origin': 'windows',
            'reason': FAILURE_REASONS.get(status, status or None) if event_id == 4625 else None,
            'logon_type': record.get('LogonType'),
        }


_SSHD = re.compile(
    r'sshd\[\d+\]: (?P<result>Failed|Accepted) (?P<method>password|publickey|keyboard-interactive/pam) '
    r'for (?P<invalid>invalid user )?(?P<user>\S+) from (?P<ip>[0-9a-fA-F.:]+) port \d+')
_ISO_PREFIX = re.compile(r'^(?P<ts>\d{4}-\d{2}-\d{2}T\S+)\s')
_SYSLOG_PREFIX = re.compile(r'^(?P<ts>[A-Z][a-z]{2} [ \d]\d \d{2}:\d{2}:\d{2})\s')


def linux_auth(lines, *, year=None, assume_utc=False):
    """Parse sshd lines from /var/log/auth.log or journalctl output.

    Modern rsyslog writes RFC 3339 timestamps with an offset. The traditional
    'Jan  1 00:00:01' format has no year or zone, so the caller must supply both
    explicitly rather than have the parser guess.
    """
    for line_no, line in enumerate(lines, start=1):
        if 'sshd[' not in line:
            continue
        match = _SSHD.search(line)
        if not match:
            continue  # session open/close and other sshd messages are not authentication outcomes
        iso = _ISO_PREFIX.match(line)
        if iso:
            stamp = _aware(iso.group('ts'), line_no)
        else:
            legacy = _SYSLOG_PREFIX.match(line)
            if not legacy:
                raise ValueError(f'line {line_no}: unrecognised timestamp')
            if year is None or not assume_utc:
                raise ValueError(f'line {line_no}: legacy syslog time needs --year and --assume-utc')
            stamp = datetime.strptime(f"{year} {legacy.group('ts')}", '%Y %b %d %H:%M:%S').replace(
                tzinfo=timezone.utc).isoformat()
        failed = match.group('result') == 'Failed'
        yield {
            'time': stamp,
            'actor': match.group('user').lower(),
            'source': match.group('ip'),
            'outcome': 'failure' if failed else 'success',
            'origin': 'linux',
            'reason': ('unknown-user' if match.group('invalid') else 'bad-password') if failed
            else match.group('method'),
            'logon_type': None,
        }
