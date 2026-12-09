import tempfile
import unittest
from pathlib import Path
from threading import Event
from unittest.mock import patch

from checker.__main__ import monitor
from checker.notifications import NotificationSettings, validate_notifications


class NotificationTests(unittest.TestCase):
    def test_invalid_file_is_not_silently_overwritten(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'notifications.json'
            path.write_text('{broken')
            with self.assertRaises(ValueError):
                NotificationSettings(path, {'enabled': True, 'reports': False, 'incidents_after': 1}, True)
            self.assertEqual(path.read_text(), '{broken')

    def test_threshold_boundaries(self):
        for threshold in (0, 21, True, 1.5, '2'):
            with self.subTest(threshold=threshold), self.assertRaises(ValueError):
                validate_notifications({'enabled': True, 'reports': False, 'incidents_after': threshold})
        for threshold in (1, 20):
            self.assertEqual(validate_notifications({'enabled': True, 'reports': False,
                                                    'incidents_after': threshold})['incidents_after'], threshold)

    def test_monitor_uses_saved_preferences_instead_of_environment(self):
        class Store:
            recorded = None
            def latest(self):
                return None
            def record_cycle(self, *args, **kwargs):
                self.recorded = kwargs
        class Job:
            def done(self):
                return True
            def result(self):
                return {}, []
        class Executor:
            def __init__(self, **kwargs):
                pass
            def __enter__(self):
                return self
            def __exit__(self, *args):
                pass
            def submit(self, *args):
                return Job()
        for enabled, threshold in ((False, 3), (True, 2)):
            with self.subTest(enabled=enabled), tempfile.TemporaryDirectory() as directory:
                preferences = NotificationSettings(Path(directory) / 'notifications.json', {
                    'enabled': enabled, 'reports': False, 'incidents_after': threshold,
                }, configured=True)
                store = Store()
                with patch.dict('os.environ', {'INCIDENT_AFTER_CYCLES': '1', 'TELEGRAM_REPORTS': 'true'}), \
                     patch('checker.__main__.ThreadPoolExecutor', Executor), \
                     patch('checker.__main__.read_settings', return_value=([], {})):
                    monitor(store, None, ([], {}), None, 'xray', object(),
                            {'notifications': preferences}, Event(), True)
                self.assertEqual(store.recorded['notify'], enabled)
                self.assertEqual(store.recorded['incidents_after'], threshold)


if __name__ == '__main__':
    unittest.main()
