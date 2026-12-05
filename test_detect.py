import unittest

from detect import alerts


def event(minute, *, actor='lab-user', source='192.0.2.10', outcome='failure'):
    return {'time': f'2026-01-01T00:{minute:02d}:00+00:00', 'actor': actor,
            'source': source, 'outcome': outcome}


class DetectionTests(unittest.TestCase):
    def test_inclusive_window_and_single_threshold_crossing(self):
        hits = list(alerts([event(0), event(1), event(5), event(5)]))
        self.assertEqual([3], [hit['count'] for hit in hits])

    def test_expired_events_and_separate_sources(self):
        self.assertEqual([], list(alerts([event(0), event(6), event(7, source='192.0.2.20'), event(8)])))

    def test_success_resets_only_matching_key(self):
        self.assertEqual(1, len(list(alerts([
            event(0), event(1), event(1, source='192.0.2.20', outcome='success'), event(2)
        ]))))
        self.assertEqual([], list(alerts([event(0), event(1, outcome='success'), event(2), event(3)])))

    def test_unsorted_events_fail(self):
        with self.assertRaisesRegex(ValueError, 'sorted'):
            list(alerts([event(2), event(1)]))

    def test_invalid_outcome_fails(self):
        with self.assertRaisesRegex(ValueError, 'Invalid'):
            list(alerts([event(0, outcome='other')]))


if __name__ == '__main__':
    unittest.main()
