import json
import os
from datetime import datetime, timezone

from django.contrib.auth.decorators import login_required
from django.http import JsonResponse, HttpResponse
from django.shortcuts import render
from django.views.decorators.http import require_POST

from .wps_detection import (
    load_attempts, analyze, save_failed_attempts,
    get_summary_stats, get_fails_by_mac, get_timeline_data,
    plot_summary, get_vendor, BLOCK_THRESHOLD, run_full_analysis,
)
from .models import Device, WPSAttackEvent


def _sync_to_db(df, blocked: set):
    """
    Синхронизирует результаты анализа с базой данных.
    Вызывается автоматически при каждом обновлении кэша.
    Создаёт/обновляет Device и WPSAttackEvent без дубликатов.
    """
    if df is None or df.empty:
        return

    fails_by_mac: dict[str, int] = (
        df[df['success'] == False]
        .groupby('mac')
        .size()
        .to_dict()
    )

    device_map: dict[str, Device] = {}

    for mac, fail_count in fails_by_mac.items():
        mac_upper = mac.upper()
        status = 'blocked' if mac_upper in blocked else (
            'suspicious' if fail_count >= 2 else 'safe'
        )
        vendor = get_vendor(mac_upper)

        device, created = Device.objects.get_or_create(
            mac_address=mac_upper,
            defaults={
                'vendor': vendor,
                'status': status,
                'failed_attempts': fail_count,
            },
        )
        if not created:
            device.failed_attempts = max(device.failed_attempts, fail_count)
            device.vendor = vendor or device.vendor
            device.status = status
            device.save(update_fields=['failed_attempts', 'vendor', 'status'])

        device_map[mac_upper] = device

    for _, row in df[df['success'] == False].iterrows():
        mac_upper = row['mac'].upper()
        device = device_map.get(mac_upper)
        if not device:
            continue

        raw_ts = row.get('timestamp', '')
        try:
            ts = datetime.fromisoformat(str(raw_ts))
            if ts.tzinfo is None:
                ts = ts.replace(tzinfo=timezone.utc)
        except (ValueError, TypeError):
            ts = datetime.now(tz=timezone.utc)

        pin = str(row.get('pin_tried', ''))
        ssid = str(row.get('ssid', ''))

        WPSAttackEvent.objects.get_or_create(
            device=device,
            timestamp=ts,
            pin_tried=pin,
            defaults={
                'event_type': 'pin_attempt',
                'target_bssid': mac_upper,
                'target_essid': ssid,
                'success': False,
            },
        )


# ── Кэш результатов анализа (обновляется при каждом запуске сканирования) ──
_cache = {}


def _get_analysis():
    """Возвращает кэшированный результат анализа ЛР_2 или пересчитывает."""
    if not _cache:
        _refresh_cache()
    return _cache


def _refresh_cache():
    attempts    = load_attempts()
    df, fails, blocked = analyze(attempts)
    stats       = get_summary_stats(df, fails, blocked)
    fails_by_mac = get_fails_by_mac(df, fails, blocked)
    timeline    = get_timeline_data(df)

    # Автоматически сохраняем 2.json при каждом обновлении кэша (из ЛР_2)
    if not df.empty:
        save_failed_attempts(df)
        _sync_to_db(df, blocked)

    # Таблица для отображения
    table_rows = []
    if not df.empty:
        display = df[["mac", "ssid", "pin_tried", "timestamp", "Статус", "Блок"]].copy()
        for _, row in display.iterrows():
            table_rows.append({
                "mac":       row["mac"],
                "ssid":      row["ssid"],
                "pin":       row["pin_tried"],
                "timestamp": str(row["timestamp"]),
                "status":    row["Статус"],
                "block":     row["Блок"],
                "vendor":    get_vendor(row["mac"]),
            })

    _cache.clear()
    _cache.update({
        "stats":       stats,
        "fails_by_mac": fails_by_mac,
        "timeline":    timeline,
        "table_rows":  table_rows,
        "df":          df,
        "fails":       fails,
        "blocked":     blocked,
    })


# ════════════════════════════════════════════════════════════
# Страница дашборда
# ════════════════════════════════════════════════════════════

@login_required
def dashboard(request):
    data = _get_analysis()
    stats = data["stats"]

    context = {
        "stats":        stats,
        "table_rows":   data["table_rows"],
        "block_threshold": BLOCK_THRESHOLD,
    }
    return render(request, "wps_detector/index.html", context)


# ════════════════════════════════════════════════════════════
# API endpoints для Chart.js
# ════════════════════════════════════════════════════════════

@login_required
def chart_status_pie(request):
    """Данные для круговой диаграммы: Заблокировано vs Активен (из ЛР_2)."""
    data  = _get_analysis()
    stats = data["stats"]
    return JsonResponse({
        "labels": ["Заблокировано", "Активен"],
        "data":   [stats["blocked_count"], stats["active_count"]],
        "colors": ["#e74c3c", "#2ecc71"],
    })


@login_required
def chart_failed_attempts(request):
    """Данные для гистограммы неудачных попыток по MAC-адресам."""
    data = _get_analysis()
    rows = data["fails_by_mac"]
    return JsonResponse({
        "labels":  [r["mac"] for r in rows],
        "fails":   [r["fails"] for r in rows],
        "total":   [r["total"] for r in rows],
        "vendors": [get_vendor(r["mac"]) for r in rows],
        "statuses":[r["status"] for r in rows],
    })


@login_required
def chart_timeline(request):
    """Данные для временной шкалы атак (успешные / неудачные по часам)."""
    data     = _get_analysis()
    timeline = data["timeline"]
    datasets = [
        {
            "label":           "Неудачные попытки",
            "data":            timeline["failed"],
            "borderColor":     "#dc3545",
            "backgroundColor": "#dc354533",
            "fill":            True,
            "tension":         0.4,
        },
        {
            "label":           "Успешные подключения",
            "data":            timeline["success"],
            "borderColor":     "#28a745",
            "backgroundColor": "#28a74533",
            "fill":            True,
            "tension":         0.4,
        },
    ]
    return JsonResponse({"labels": timeline["labels"], "datasets": datasets})


@login_required
def chart_event_types(request):
    """Соотношение типов событий (для доп. графика)."""
    data  = _get_analysis()
    rows  = data["fails_by_mac"]
    blocked_count = sum(1 for r in rows if r["status"] == "Заблокирован")
    active_count  = sum(1 for r in rows if r["status"] == "Активен")
    return JsonResponse({
        "labels": ["Заблокированные MAC", "Активные MAC"],
        "data":   [blocked_count, active_count],
    })


# ════════════════════════════════════════════════════════════
# Запуск сканирования (вызов алгоритма ЛР_2)
# ════════════════════════════════════════════════════════════

@login_required
@require_POST
def run_scan(request):
    """
    Запускает полный анализ из ЛР_2:
    читает 1.json → analyze() → save_failed_attempts() → plot_summary()
    Обновляет кэш дашборда.
    """
    try:
        df, fails, blocked, stats = run_full_analysis()
        _refresh_cache()
        return JsonResponse({
            "message":       "Анализ ЛР_2 выполнен успешно",
            "total_attempts": stats["total_attempts"],
            "unique_macs":   stats["unique_macs"],
            "blocked_count": stats["blocked_count"],
            "active_count":  stats["active_count"],
            "mean_fails":    round(stats["mean_fails"], 1),
            "max_fails":     stats["max_fails"],
            "blocked_macs":  stats["blocked_macs"],
        })
    except Exception as e:
        return JsonResponse({"error": str(e)}, status=500)


@login_required
def report_image(request):
    """Отдаёт сгенерированный report.png (из ЛР_2, plot_summary)."""
    chart_path = os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        "report.png"
    )
    if not os.path.exists(chart_path):
        # Генерируем при первом обращении
        attempts = load_attempts()
        df, fails, blocked = analyze(attempts)
        if not df.empty:
            plot_summary(df, fails, blocked)
    if os.path.exists(chart_path):
        with open(chart_path, "rb") as f:
            return HttpResponse(f.read(), content_type="image/png")
    return HttpResponse("Отчёт не сгенерирован", status=404)
