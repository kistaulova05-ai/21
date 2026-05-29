"""
Команда: python manage.py import_from_json

Импортирует записи из 2.json (неудачные попытки WPS) в базу данных.
Создаёт/обновляет записи Device и WPSAttackEvent.
Повторный запуск безопасен — дубликаты не создаются.
"""

import json
import os
from datetime import datetime, timezone

from django.core.management.base import BaseCommand
from django.conf import settings

from wps_detector.models import Device, WPSAttackEvent
from wps_detector.wps_detection import get_vendor, BLOCK_THRESHOLD


JSON_PATH = os.path.join(settings.BASE_DIR, '2.json')


class Command(BaseCommand):
    help = 'Импортирует записи из 2.json в базу данных (Device + WPSAttackEvent)'

    def add_arguments(self, parser):
        parser.add_argument(
            '--clear',
            action='store_true',
            help='Очистить таблицы Device и WPSAttackEvent перед импортом',
        )
        parser.add_argument(
            '--file',
            default=JSON_PATH,
            help=f'Путь к JSON-файлу (по умолчанию: {JSON_PATH})',
        )

    def handle(self, *args, **options):
        path = options['file']

        if not os.path.exists(path):
            self.stderr.write(self.style.ERROR(f'Файл не найден: {path}'))
            return

        if options['clear']:
            WPSAttackEvent.objects.all().delete()
            Device.objects.all().delete()
            self.stdout.write(self.style.WARNING('Таблицы очищены.'))

        with open(path, encoding='utf-8') as f:
            records = json.load(f)

        if not records:
            self.stdout.write(self.style.WARNING('2.json пуст — нечего импортировать.'))
            return

        # ── 1. Подсчитать неудачные попытки по MAC ──────────────────
        fails_by_mac: dict[str, int] = {}
        for rec in records:
            mac = rec.get('mac', '').upper()
            if mac:
                fails_by_mac[mac] = fails_by_mac.get(mac, 0) + 1

        # ── 2. Создать/обновить Device для каждого MAC ───────────────
        device_map: dict[str, Device] = {}
        created_devices = 0
        updated_devices = 0

        for mac, fail_count in fails_by_mac.items():
            status = 'blocked' if fail_count >= BLOCK_THRESHOLD else 'suspicious'
            vendor = get_vendor(mac)

            device, created = Device.objects.get_or_create(
                mac_address=mac,
                defaults={
                    'vendor': vendor,
                    'status': status,
                    'failed_attempts': fail_count,
                },
            )

            if not created:
                device.failed_attempts = max(device.failed_attempts, fail_count)
                device.vendor = vendor or device.vendor
                if fail_count >= BLOCK_THRESHOLD:
                    device.status = 'blocked'
                device.save(update_fields=['failed_attempts', 'vendor', 'status'])
                updated_devices += 1
            else:
                created_devices += 1

            device_map[mac] = device

        # ── 3. Создать WPSAttackEvent для каждой записи ──────────────
        created_events = 0
        skipped_events = 0

        for rec in records:
            mac = rec.get('mac', '').upper()
            device = device_map.get(mac)
            if not device:
                continue

            raw_ts = rec.get('timestamp', '')
            try:
                ts = datetime.fromisoformat(raw_ts)
                if ts.tzinfo is None:
                    ts = ts.replace(tzinfo=timezone.utc)
            except (ValueError, TypeError):
                ts = datetime.now(tz=timezone.utc)

            pin = str(rec.get('pin_tried', ''))
            ssid = rec.get('ssid', '')

            # Не создаём дубликаты: уникальность по устройству + время + PIN
            exists = WPSAttackEvent.objects.filter(
                device=device,
                timestamp=ts,
                pin_tried=pin,
            ).exists()

            if exists:
                skipped_events += 1
                continue

            WPSAttackEvent.objects.create(
                device=device,
                event_type='pin_attempt',
                timestamp=ts,
                target_bssid=mac,
                target_essid=ssid,
                pin_tried=pin,
                success=False,
            )
            created_events += 1

        # ── Итог ─────────────────────────────────────────────────────
        self.stdout.write(self.style.SUCCESS(
            f'\nИмпорт завершён:'
            f'\n  Устройств создано:  {created_devices}'
            f'\n  Устройств обновлено: {updated_devices}'
            f'\n  Событий создано:    {created_events}'
            f'\n  Событий пропущено (дубликаты): {skipped_events}'
        ))
