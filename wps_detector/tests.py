"""
ЛР_7. Автоматизированное модульное тестирование WPS Attack Detector.

Используется встроенный в Django фреймворк тестирования (django.test.TestCase),
основанный на стандартной библиотеке unittest.

Запуск:
    python manage.py test wps_detector
"""

import json
import os
import tempfile

from django.test import TestCase, Client
from django.urls import reverse

from wps_detector.wps_detection import (
    load_attempts, analyze, _resettable_fails,
    save_failed_attempts, is_valid_mac, get_vendor,
    get_summary_stats, BLOCK_THRESHOLD,
)


# ──────────────────────────────────────────────────────────────────────
# Группа 1. Модульные тесты алгоритмов из ЛР_2 (wps_detection.py)
# ──────────────────────────────────────────────────────────────────────

class LoadAttemptsTests(TestCase):
    """Тестирование функции load_attempts()."""

    def test_load_existing_file(self):
        """Корректная загрузка существующего JSON-файла."""
        data = [{"mac": "AA:BB:CC:11:22:33", "ssid": "TEST",
                 "pin_tried": "12345670", "timestamp": "2025-01-01T10:00:00",
                 "success": False}]
        with tempfile.NamedTemporaryFile(
                mode='w', suffix='.json', delete=False, encoding='utf-8') as f:
            json.dump(data, f)
            tmp_path = f.name

        try:
            result = load_attempts(tmp_path)
            self.assertEqual(len(result), 1)
            self.assertEqual(result[0]["mac"], "AA:BB:CC:11:22:33")
        finally:
            os.unlink(tmp_path)

    def test_load_missing_file(self):
        """Возвращает [] при отсутствии файла (без исключения)."""
        result = load_attempts("/non/existent/path.json")
        self.assertEqual(result, [])

    def test_load_invalid_json(self):
        """Возвращает [] при невалидном JSON."""
        with tempfile.NamedTemporaryFile(
                mode='w', suffix='.json', delete=False) as f:
            f.write("{invalid json")
            tmp_path = f.name
        try:
            self.assertEqual(load_attempts(tmp_path), [])
        finally:
            os.unlink(tmp_path)


class ResettableFailsTests(TestCase):
    """Тестирование счётчика неудач с обнулением (_resettable_fails)."""

    def test_all_failed(self):
        """Все попытки неудачные — счётчик растёт."""
        result = _resettable_fails([False, False, False])
        self.assertEqual(result, [1, 2, 3])

    def test_reset_after_success(self):
        """После успеха счётчик обнуляется."""
        result = _resettable_fails([False, False, True, False])
        self.assertEqual(result, [1, 2, 0, 1])

    def test_empty_input(self):
        """Пустой вход даёт пустой результат."""
        self.assertEqual(_resettable_fails([]), [])


class AnalyzeTests(TestCase):
    """Тестирование основной функции анализа analyze()."""

    def test_empty_input(self):
        """Анализ пустого списка возвращает пустые объекты."""
        df, fails, blocked = analyze([])
        self.assertTrue(df.empty)
        self.assertTrue(fails.empty)
        self.assertEqual(blocked, set())

    def test_block_threshold(self):
        """Устройство блокируется после превышения BLOCK_THRESHOLD неудач."""
        attempts = [
            {"mac": "AA:BB:CC:11:22:33", "ssid": "X", "pin_tried": str(i),
             "timestamp": f"2025-01-01T10:00:{i:02d}", "success": False}
            for i in range(BLOCK_THRESHOLD + 1)
        ]
        # добавим второй MAC — иначе groupby в pandas даёт DataFrame
        attempts.append({"mac": "11:22:33:44:55:66", "ssid": "Y",
                         "pin_tried": "0", "timestamp": "2025-01-01T11:00:00",
                         "success": True})
        df, fails, blocked = analyze(attempts)
        self.assertIn("AA:BB:CC:11:22:33", blocked)
        self.assertEqual(fails["AA:BB:CC:11:22:33"], BLOCK_THRESHOLD + 1)

    def test_no_block_below_threshold(self):
        """Ниже порога устройство не блокируется."""
        attempts = [
            {"mac": "AA:BB:CC:11:22:33", "ssid": "X", "pin_tried": "1",
             "timestamp": "2025-01-01T10:00:00", "success": False},
        ]
        _, _, blocked = analyze(attempts)
        self.assertNotIn("AA:BB:CC:11:22:33", blocked)


class MacValidationTests(TestCase):
    """Тестирование валидатора MAC-адреса."""

    def test_valid_mac(self):
        self.assertTrue(is_valid_mac("AA:BB:CC:11:22:33"))
        self.assertTrue(is_valid_mac("a4:c3:f0:00:11:22"))

    def test_invalid_mac(self):
        self.assertFalse(is_valid_mac("not a mac"))
        self.assertFalse(is_valid_mac("AA:BB:CC:11:22"))
        self.assertFalse(is_valid_mac(""))


class VendorLookupTests(TestCase):
    """Тестирование функции определения производителя по MAC."""

    def test_known_vendor(self):
        self.assertEqual(get_vendor("B8:27:EB:DD:EE:FF"),
                         "Raspberry Pi Foundation")

    def test_unknown_vendor(self):
        self.assertEqual(get_vendor("00:00:00:00:00:00"),
                         "Неизвестный производитель")


# ──────────────────────────────────────────────────────────────────────
# Группа 2. Интеграционные тесты HTTP-эндпоинтов (Django views)
# ──────────────────────────────────────────────────────────────────────

class DashboardViewTests(TestCase):
    """Тестирование HTTP-представлений дашборда."""

    def setUp(self):
        self.client = Client()

    def test_dashboard_returns_200(self):
        """Главная страница отвечает HTTP 200 OK."""
        response = self.client.get(reverse('wps_detector:dashboard'))
        self.assertEqual(response.status_code, 200)

    def test_dashboard_contains_title(self):
        """Главная страница содержит ожидаемый заголовок."""
        response = self.client.get(reverse('wps_detector:dashboard'))
        self.assertContains(response, "WPS Attack Detector")


class ChartApiTests(TestCase):
    """Тестирование REST-API для графиков Chart.js."""

    def setUp(self):
        self.client = Client()

    def test_status_pie_returns_json(self):
        response = self.client.get(reverse('wps_detector:chart_status_pie'))
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertIn("labels", data)
        self.assertIn("data", data)

    def test_failed_attempts_returns_json(self):
        response = self.client.get(reverse('wps_detector:chart_failed_attempts'))
        self.assertEqual(response.status_code, 200)
        self.assertIn("labels", response.json())

    def test_timeline_returns_json(self):
        response = self.client.get(reverse('wps_detector:chart_timeline'))
        self.assertEqual(response.status_code, 200)
        self.assertIn("labels", response.json())
