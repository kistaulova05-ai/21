import json
from collections import defaultdict

from django.http import JsonResponse
from django.shortcuts import render
from django.utils import timezone

from .models import Device, WPSAttackEvent


def dashboard(request):
    """Главная страница дашборда WPS-атак."""
    devices = Device.objects.all().order_by('-failed_attempts')
    events = WPSAttackEvent.objects.select_related('device').order_by('-timestamp')[:50]

    total_devices = devices.count()
    total_events = WPSAttackEvent.objects.count()
    attacking_count = devices.filter(status='attacking').count()
    blocked_count = devices.filter(status='blocked').count()

    context = {
        'devices': devices,
        'events': events,
        'total_devices': total_devices,
        'total_events': total_events,
        'attacking_count': attacking_count,
        'blocked_count': blocked_count,
    }
    return render(request, 'wps_detector/index.html', context)


def chart_status_pie(request):
    """
    API: данные для круговой диаграммы статусов устройств.
    Возвращает количество устройств по каждому статусу.
    """
    status_map = {
        'safe': 'Безопасное',
        'suspicious': 'Подозрительное',
        'attacking': 'Атакующее',
        'blocked': 'Заблокированное',
    }
    counts = {}
    for code, label in status_map.items():
        counts[label] = Device.objects.filter(status=code).count()

    return JsonResponse({
        'labels': list(counts.keys()),
        'data': list(counts.values()),
        'colors': ['#28a745', '#ffc107', '#dc3545', '#6c757d'],
    })


def chart_failed_attempts(request):
    """
    API: данные для гистограммы неудачных попыток по устройствам.
    Возвращает MAC-адрес и число неудачных попыток.
    """
    devices = Device.objects.exclude(failed_attempts=0).order_by('-failed_attempts')[:10]
    return JsonResponse({
        'labels': [d.mac_address for d in devices],
        'data': [d.failed_attempts for d in devices],
        'vendors': [d.vendor for d in devices],
    })


def chart_timeline(request):
    """
    API: данные для временной шкалы атак.
    Возвращает количество событий по часам за последние 48 часов.
    """
    from datetime import timedelta
    now = timezone.now()
    window_start = now - timedelta(hours=48)

    events = WPSAttackEvent.objects.filter(
        timestamp__gte=window_start
    ).order_by('timestamp')

    hourly = defaultdict(lambda: defaultdict(int))
    event_type_labels = {
        'pin_attempt': 'Попытка PIN',
        'brute_force': 'Брутфорс',
        'pixie_dust': 'Pixie Dust',
        'null_pin': 'NULL PIN',
        'success': 'Успешная атака',
    }

    for ev in events:
        hour_key = ev.timestamp.strftime('%Y-%m-%d %H:00')
        hourly[hour_key][ev.event_type] += 1

    sorted_hours = sorted(hourly.keys())

    datasets = {}
    for hour in sorted_hours:
        for etype in hourly[hour]:
            if etype not in datasets:
                datasets[etype] = {'label': event_type_labels.get(etype, etype), 'data': {}}
            datasets[etype]['data'][hour] = hourly[hour][etype]

    colors = {
        'pin_attempt': '#007bff',
        'brute_force': '#dc3545',
        'pixie_dust': '#fd7e14',
        'null_pin': '#6f42c1',
        'success': '#28a745',
    }

    chart_datasets = []
    for etype, ds in datasets.items():
        chart_datasets.append({
            'label': ds['label'],
            'data': [ds['data'].get(h, 0) for h in sorted_hours],
            'borderColor': colors.get(etype, '#333'),
            'backgroundColor': colors.get(etype, '#333') + '33',
            'fill': True,
            'tension': 0.4,
        })

    return JsonResponse({
        'labels': sorted_hours,
        'datasets': chart_datasets,
    })


def chart_event_types(request):
    """
    API: данные о распределении типов событий.
    """
    from django.db.models import Count
    type_labels = {
        'pin_attempt': 'Попытка PIN',
        'brute_force': 'Брутфорс',
        'pixie_dust': 'Pixie Dust',
        'null_pin': 'NULL PIN',
        'success': 'Успешная атака',
    }
    qs = WPSAttackEvent.objects.values('event_type').annotate(cnt=Count('id'))
    labels = [type_labels.get(item['event_type'], item['event_type']) for item in qs]
    data = [item['cnt'] for item in qs]
    return JsonResponse({'labels': labels, 'data': data})


def run_scan(request):
    """
    Запускает симуляцию сканирования WPS (из ЛР_2).
    Генерирует новые демо-события и возвращает результат.
    """
    from .wps_detection import WPSAttackAnalyzer
    import random
    from datetime import timezone as tz

    if request.method != 'POST':
        return JsonResponse({'error': 'POST required'}, status=405)

    analyzer = WPSAttackAnalyzer()
    devices = list(Device.objects.all())

    if not devices:
        return JsonResponse({'error': 'Нет устройств в базе данных'}, status=400)

    device = random.choice(devices)
    pin = str(random.randint(10000000, 99999999))
    event_type = random.choice(['pin_attempt', 'brute_force', 'pixie_dust', 'null_pin'])
    success = random.random() < 0.05

    event = WPSAttackEvent.objects.create(
        device=device,
        event_type=event_type,
        timestamp=timezone.now(),
        target_bssid='FF:EE:DD:CC:BB:AA',
        target_essid='ScanTarget_WiFi',
        pin_tried=pin,
        success=success,
        signal_strength=random.randint(-90, -50),
        notes=f'Обнаружено сканером ЛР_2. Тип: {event_type}',
    )

    if not success:
        device.failed_attempts += 1
        detected_status = analyzer.classify_device_status(
            device.failed_attempts, []
        )
        device.status = detected_status
        device.save()

    return JsonResponse({
        'message': 'Сканирование выполнено',
        'device': device.mac_address,
        'event_type': event_type,
        'pin_tried': pin,
        'success': success,
        'new_status': device.status,
    })
