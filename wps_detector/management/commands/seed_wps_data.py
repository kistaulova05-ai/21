"""
Команда управления Django для наполнения БД демонстрационными данными WPS-атак.
Использует алгоритмы из ЛР_2 (wps_detection.py).

Использование:
  python manage.py seed_wps_data
  python manage.py seed_wps_data --clear
"""

from django.core.management.base import BaseCommand
from wps_detector.models import Device, WPSAttackEvent
from wps_detector.wps_detection import generate_demo_data


class Command(BaseCommand):
    help = 'Заполняет базу данных демонстрационными данными WPS-атак (из ЛР_2)'

    def add_arguments(self, parser):
        parser.add_argument(
            '--clear',
            action='store_true',
            help='Очистить базу данных перед заполнением',
        )

    def handle(self, *args, **options):
        if options['clear']:
            WPSAttackEvent.objects.all().delete()
            Device.objects.all().delete()
            self.stdout.write(self.style.WARNING('База данных очищена.'))

        if Device.objects.exists():
            self.stdout.write(self.style.WARNING('Данные уже существуют. Используйте --clear для сброса.'))
            return

        demo = generate_demo_data()

        device_map = {}
        for dev_data in demo['devices']:
            device, created = Device.objects.get_or_create(
                mac_address=dev_data['mac_address'],
                defaults={
                    'ip_address': dev_data['ip_address'],
                    'vendor': dev_data['vendor'],
                    'status': dev_data['status'],
                    'failed_attempts': dev_data['failed_attempts'],
                    'successful_connections': dev_data['successful_connections'],
                }
            )
            device_map[dev_data['mac_address']] = device
            action = 'Создано' if created else 'Существует'
            self.stdout.write(f"  {action}: {device.mac_address} [{device.get_status_display()}]")

        for ev_data in demo['events']:
            mac = ev_data.pop('device_mac')
            device = device_map.get(mac)
            if not device:
                continue
            WPSAttackEvent.objects.create(device=device, **ev_data)

        self.stdout.write(self.style.SUCCESS(
            f'\nГотово! Создано {Device.objects.count()} устройств '
            f'и {WPSAttackEvent.objects.count()} событий.'
        ))
