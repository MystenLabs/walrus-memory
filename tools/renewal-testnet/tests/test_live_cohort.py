import importlib.util
import unittest
from pathlib import Path


spec = importlib.util.spec_from_file_location(
    'live_cohort', Path(__file__).resolve().parents[1] / 'live_cohort.py')
cohort = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cohort)


class LiveCohortTests(unittest.TestCase):
    def test_classify_skip_reasons(self):
        entry = {'account_id': '0x1'}
        self.assertEqual(cohort.classify_skip(entry, tombstoned=True, delete_tracked=False,
                                               opted_out=False, object_resolved=True, expired=False), cohort.SKIP_TOMBSTONE)
        self.assertIsNone(cohort.classify_skip(entry, tombstoned=False, delete_tracked=False,
                                               opted_out=False, object_resolved=True, expired=False))

    def test_production_host_refused_without_flag(self):
        message = cohort.production_memwal_host_refused('ep-memwal-mainnet-123.neon.tech', False, 'mainnet')
        self.assertIn('allow-production', message)


if __name__ == '__main__':
    unittest.main()