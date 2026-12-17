import argparse
import logging
import os
import re
import shutil
import signal
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from threading import Event, Thread
from zoneinfo import ZoneInfo

from psycopg import Error as DatabaseError
from psycopg.conninfo import make_conninfo

from .collector import read_settings, run_cycle
from .control import Control
from .insights import insights
from .metrics import http_metrics, web_snapshot
from .notifications import NotificationSettings
from .store import Store
from .telegram import Telegram, TelegramError, command_reply, report, scheduled_report, speed_test

DEFAULT_INTERVAL = 3 * 60 * 60
LOG = logging.getLogger('vpn-checker')


def env_int(name, default, minimum, maximum):
    try:
        value = int(os.getenv(name, str(default)))
    except ValueError:
        value = minimum - 1
    if not minimum <= value <= maximum:
        raise ValueError(f'{name} должен быть целым числом от {minimum} до {maximum}')
    return value


def env_flag(name, default):
    value = os.getenv(name, str(default).lower()).lower()
    if value not in {'true', 'false'}:
        raise ValueError(f'{name} принимает true или false')
    return value == 'true'


def bot_from_env():
    token = os.getenv('TELEGRAM_BOT_TOKEN', '')
    chat_id = os.getenv('TELEGRAM_CHAT_ID', '')
    if not token and not chat_id:
        return None
    if not token or not re.fullmatch(r'-?[1-9][0-9]{0,18}', chat_id):
        raise ValueError('Укажите TELEGRAM_BOT_TOKEN и числовой TELEGRAM_CHAT_ID')
    admins = set()
    for entry in os.getenv('TELEGRAM_ADMIN_IDS', '').split(','):
        entry = entry.strip()
        if entry:
            if not re.fullmatch(r'[1-9][0-9]{0,18}', entry):
                raise ValueError('TELEGRAM_ADMIN_IDS должен содержать числовые ID через запятую')
            admins.add(int(entry))
    return Telegram(token, int(chat_id), admins, os.getenv('TELEGRAM_BOT_USERNAME', ''))


def _utcnow():
    return datetime.now(timezone.utc)


def _next_slot(anchor, now, period):
    return anchor + (max(0, (now - anchor) // period) + 1) * period


def monitor(store, config, settings, cache, xray, bot, state, stop, once):
    control = state.get('control')
    interval = control.interval if control else env_int('CHECK_INTERVAL_SECONDS', DEFAULT_INTERVAL, 30, 86400)
    state['interval'] = interval
    workers = env_int('CHECK_WORKERS', 6, 1, 32)
    incidents_after = env_int('INCIDENT_AFTER_CYCLES', 1, 1, 20)
    retention = env_int('HISTORY_RETENTION_DAYS', 90, 0, 3650)
    send_reports = env_flag('TELEGRAM_REPORTS', False)
    zone = ZoneInfo(os.getenv('REPORT_TIMEZONE', 'Europe/Moscow'))
    period = timedelta(seconds=interval)
    latest = store.latest()
    state['cycle'] = latest
    state['insights'] = insights(latest['results'] if latest else [])
    if control:
        state['history'] = store.history()
    now = _utcnow()
    scheduled = min(latest['next_at'], now + period) if latest and not once else now
    if control and latest and not once and 'interval' in control.data:
        scheduled = latest['started_at'] + period
    state['scan'] = dict(running=False, next_at=scheduled)
    # UTC epoch boundaries are independent of scan scheduling and /check.  A new
    # installation starts at the next boundary; a restart catches up once.
    report_cursor = None
    next_poll = next_send = 0.0
    job = speed = target = daily_date = None
    with ThreadPoolExecutor(max_workers=1) as executor:
        while not stop.is_set():
            preferences = state['notifications'].snapshot() if 'notifications' in state else {
                'enabled': True, 'reports': send_reports, 'incidents_after': incidents_after,
            }
            enabled = preferences['enabled']
            send_reports = preferences['reports']
            incidents_after = preferences['incidents_after']
            if control and interval != control.interval:
                interval = state['interval'] = control.interval
                period = timedelta(seconds=interval)
                scheduled = _utcnow() + period
                state['scan'] = dict(state['scan'], next_at=scheduled)
                report_cursor = None
            if bot and enabled and send_reports and not once:
                today = _utcnow()
                if control and today.astimezone(zone).date() != daily_date:
                    store.daily_report(today, True)
                    daily_date = today.astimezone(zone).date()
                if report_cursor is None:
                    now = _utcnow()
                    report_cursor = store.report_cursor(int(now.timestamp()) // interval * interval)
            else:
                report_cursor = None
            if speed is not None and speed.done():
                try:
                    message = speed.result()
                except Exception:
                    message = 'Не удалось измерить скорость.'
                store.enqueue_message(message)
                speed = None
            if job is not None and job.done() and target:
                try:
                    _, rows = job.result()
                except Exception as error:
                    LOG.warning('Проверка узла завершилась ошибкой: %s', type(error).__name__)
                    control.finish({'target': target, 'error': 'Не удалось проверить узел.'})
                    job = target = None
                    state['scan'] = dict(running=False, next_at=scheduled)
                    continue
                finished = _utcnow()
                # A spot check never replaces a complete cycle or advances incident counters.
                sample = dict(started_at=started_at, finished_at=finished, next_at=scheduled,
                              subscriptions={}, results=rows)
                public = web_snapshot({'cycle': sample}, interval)['cycle']['results']
                control.finish(dict(target=target, at=finished.isoformat(), row=public[0] if public else None))
                job = target = None
                state['scan'] = dict(running=False, next_at=scheduled)
            if job is not None and job.done():
                try:
                    refreshed, results = job.result()
                except Exception as error:
                    LOG.warning('Цикл завершился ошибкой: %s', type(error).__name__)
                    if control:
                        control.finish({'error': 'Цикл проверки завершился ошибкой.'})
                    job = None
                    if once:
                        raise RuntimeError('Цикл проверки завершился ошибкой.') from None
                    finished_at = _utcnow()
                    scheduled = _next_slot(anchor, finished_at, period) if finished_at >= scheduled else scheduled
                    state['scan'] = dict(running=False, next_at=scheduled)
                    continue
                if stop.is_set():
                    if control:
                        control.finish()
                    job = target = None
                    break
                finished_at = _utcnow()
                scheduled = _next_slot(anchor, finished_at, period) if finished_at >= scheduled else scheduled
                latest = dict(started_at=started_at, finished_at=finished_at, next_at=scheduled,
                              subscriptions=refreshed, results=results)
                summary = report(latest, zone) if bot and enabled and send_reports and once else None
                store.record_cycle(started_at, finished_at, scheduled, refreshed, results, summary,
                                   incidents_after=incidents_after, notify=bot is not None and enabled,
                                   retention_days=retention, fresh=True)
                if control:
                    state['history'] = store.history()
                    control.finish()
                state['cycle'] = latest
                state['insights'] = insights(results)
                state['scan'] = dict(running=False, next_at=scheduled)
                job = None
                LOG.info('Цикл завершён: %d узлов, %d/%d подписок обновлено, %.1f с', len(results),
                         sum(refreshed.values()), len(refreshed), (finished_at - started_at).total_seconds())
                if once:
                    return

            now = _utcnow()
            if job is None and speed is None:
                due = now >= scheduled
                target = control.take(due) if control else ('' if due else None)
                if target is not None:
                    try:
                        settings = control.settings() if control else read_settings(config)
                    except ValueError as error:
                        LOG.warning('Конфигурация: %s. Используется предыдущая версия', error)
                    started_at = now
                    anchor = scheduled if due else now
                    job = executor.submit(run_cycle, *settings, cache, workers, xray, stop, target or None)
                    state['scan'] = dict(running=True, started_at=started_at, next_at=scheduled)

            if report_cursor is not None:
                slot = int(now.timestamp()) // interval * interval
                if slot > report_cursor:
                    slot_at = datetime.fromtimestamp(slot, timezone.utc)
                    body = scheduled_report(latest, zone, slot_at,
                                            started_at=started_at if job is not None else None,
                                            next_at=scheduled)
                    store.enqueue_report(slot, body)
                    report_cursor = slot

            moment = time.monotonic()
            if bot and not once and moment >= next_poll:
                try:
                    for update in sorted(bot.updates(store.get_offset()), key=lambda item: item['update_id']):
                        response = None
                        command = bot.command(update)
                        if command:
                            verb, argument = command
                            if verb == '/speed':
                                if job is not None or speed is not None:
                                    response = 'Дождитесь окончания текущей проверки.'
                                else:
                                    try:
                                        current = control.settings() if control else settings
                                        speed = executor.submit(speed_test, argument, latest, current, cache, xray)
                                        response = 'Измеряю скорость загрузки…'
                                    except ValueError:
                                        response = 'Проверьте настройки подписок.'
                            elif verb == '/check':
                                if job is None and speed is None:
                                    scheduled = _utcnow()
                                    state['scan'] = dict(running=False, next_at=scheduled)
                                    response = 'Внеплановая проверка поставлена в очередь.'
                                else:
                                    response = 'Проверка уже выполняется.'
                            else:
                                response = command_reply(verb, argument, latest, store.open_incidents(), zone, history=state.get('history', []))
                        store.advance_offset(update['update_id'] + 1, response)
                    next_poll = time.monotonic() + 3
                except TelegramError as error:
                    LOG.warning('Telegram getUpdates недоступен (HTTP %s)', error.http_status or '—')
                    next_poll = time.monotonic() + max(error.retry_after, 15)
            if bot and enabled and not once and time.monotonic() >= next_send:
                pending = store.pending_alerts(limit=1)
                next_send = time.monotonic() + 3.2
                if pending:
                    alert_id, message = pending[0]
                    try:
                        bot.send(message)
                    except TelegramError as error:
                        LOG.warning('Telegram sendMessage недоступен (HTTP %s)', error.http_status or '—')
                        store.mark_failed(alert_id, max(error.retry_after, 60))
                        if error.retry_after:
                            next_send = time.monotonic() + error.retry_after
                    else:
                        store.mark_sent(alert_id)
            stop.wait(0.25)


def main():
    parser = argparse.ArgumentParser(description='VPN Subscription Checker')
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--validate', action='store_true', help='Validate configuration without network access')
    mode.add_argument('--once', action='store_true', help='Collect and persist a single cycle')
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format='%(asctime)s %(levelname)s %(message)s')
    server = None
    stop = Event()
    try:
        config = Path(os.getenv('CHECK_CONFIG_DIR', 'config'))
        bot = bot_from_env()
        interval = env_int('CHECK_INTERVAL_SECONDS', DEFAULT_INTERVAL, 30, 86400)
        port = env_int('METRICS_PORT', 9808, 1, 65535)
        cache = Path(os.getenv('CHECK_STATE_DIR', 'state'))
        control = Control(config, cache, interval)
        settings = control.settings()
        if args.validate:
            LOG.info('Проверено: %d подписок, %d сервисов', len(settings[0]), len(settings[1]['services']))
            return 0

        xray = shutil.which(os.getenv('XRAY_BINARY', 'xray'))
        if not xray or not shutil.which('curl'):
            raise ValueError('Требуются исполняемые файлы Xray и curl')
        version = subprocess.run([xray, 'version'], capture_output=True, timeout=5, check=True, text=True)
        LOG.info('%s', version.stdout.splitlines()[0][:120])
        cache.mkdir(mode=0o700, parents=True, exist_ok=True)
        password = os.getenv('POSTGRES_PASSWORD')
        if not password:
            raise ValueError('Укажите POSTGRES_PASSWORD')
        dsn = make_conninfo(
            host=os.getenv('POSTGRES_HOST', 'postgres'), port=env_int('POSTGRES_PORT', 5432, 1, 65535),
            dbname=os.getenv('POSTGRES_DB', 'vpn_checker'), user=os.getenv('POSTGRES_USER', 'vpn_checker'),
            password=password, connect_timeout=5,
        )
        for event in (signal.SIGINT, signal.SIGTERM):
            signal.signal(event, lambda *_: stop.set())
        state = {'started_at': time.time(), 'control': control}
        state['notifications'] = NotificationSettings(cache / 'notifications.json', {
            'enabled': True, 'reports': env_flag('TELEGRAM_REPORTS', False),
            'incidents_after': env_int('INCIDENT_AFTER_CYCLES', 1, 1, 20),
        }, configured=bot is not None)
        store = Store(dsn, timezone_name=os.getenv('REPORT_TIMEZONE', 'Europe/Moscow'))
        with store.leader():
            store.initialize()
            if not args.once:
                server = http_metrics(os.getenv('METRICS_ADDRESS', '127.0.0.1'), port, state, interval)
                Thread(target=server.serve_forever, daemon=True).start()
            monitor(store, config, settings, cache, xray, bot, state, stop, args.once)
        return 0
    except ValueError as error:
        LOG.error('%s', error)
    except (DatabaseError, OSError, RuntimeError, subprocess.SubprocessError, KeyError) as error:
        LOG.error('Сбой чекера (%s)', type(error).__name__)
    finally:
        if server is not None:
            server.shutdown()
            server.server_close()
    return 1


if __name__ == '__main__':
    raise SystemExit(main())
