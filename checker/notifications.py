"""Persist non-secret notification preferences independently of the scheduler."""
import json
from threading import Lock

from .collector import write_cache


def validate_notifications(value):
    if not isinstance(value, dict) or set(value) != {'enabled', 'reports', 'incidents_after'}:
        raise ValueError('Укажите enabled, reports и incidents_after')
    if type(value['enabled']) is not bool or type(value['reports']) is not bool:
        raise ValueError('Переключатели должны иметь значения true или false')
    if type(value['incidents_after']) is not int or not 1 <= value['incidents_after'] <= 20:
        raise ValueError('Порог инцидента должен быть целым числом от 1 до 20')
    return dict(value)


class NotificationSettings:
    def __init__(self, path, defaults, configured):
        self.path = path
        self.configured = configured
        self.lock = Lock()
        try:
            value = json.loads(path.read_text(encoding='utf-8'))
        except FileNotFoundError:
            value = defaults
        except (OSError, ValueError):
            raise ValueError('Не удалось прочитать notifications.json') from None
        self.value = validate_notifications(value)

    def snapshot(self):
        with self.lock:
            return {**self.value, 'configured': self.configured}

    def update(self, value):
        value = validate_notifications(value)
        with self.lock:
            write_cache(self.path, json.dumps(value).encode())
            self.value = value
            return {**value, 'configured': self.configured}
