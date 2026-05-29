"""
 Автоматизированное модульное тестирование WPS Attack Detector.

Запуск:
    python manage.py test wps_detector
"""

import json
import os
import tempfile

from django.contrib.auth.models import User
from django.test import TestCase, Client
from django.urls import reverse

from wps_detector.wps_detection import (
    load_attempts, analyze, _resettable_fails,
    save_failed_attempts, is_valid_mac, get_vendor,
    get_summary_stats, BLOCK_THRESHOLD, WINDOW_SECONDS,
)

# Группа 1. Модульные тесты алгоритмов (wps_detection.py)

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

    def test_block_threshold_within_window(self):
        """
        Устройство блокируется при >= BLOCK_THRESHOLD неудачах
        в рамках скользящего окна WINDOW_SECONDS секунд.
        Попытки через 1 сек — все укладываются в окно 10 сек.
        """
        attempts = [
            {"mac": "AA:BB:CC:11:22:33", "ssid": "X", "pin_tried": str(i),
             "timestamp": f"2025-01-01T10:00:{i:02d}", "success": False}
            for i in range(BLOCK_THRESHOLD + 1)
        ]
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

    def test_no_block_when_fails_spread_beyond_window(self):
        """
        Устройство НЕ блокируется, если >= BLOCK_THRESHOLD неудач
        есть суммарно, но никогда не укладываются в окно WINDOW_SECONDS сек.
        Попытки через (WINDOW_SECONDS + 5) сек — каждая в своём окне.
        """
        step = WINDOW_SECONDS + 5
        attempts = [
            {"mac": "AA:BB:CC:11:22:33", "ssid": "X", "pin_tried": str(i),
             "timestamp": f"2025-01-01T10:{i * step // 60:02d}:{i * step % 60:02d}",
             "success": False}
            for i in range(BLOCK_THRESHOLD + 1)
        ]
        attempts.append({"mac": "11:22:33:44:55:66", "ssid": "Y",
                         "pin_tried": "0", "timestamp": "2025-01-01T12:00:00",
                         "success": True})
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

# Группа 2. Интеграционные тесты HTTP-эндпоинтов (Django views)

class DashboardViewTests(TestCase):
    """Тестирование HTTP-представлений дашборда."""

    def setUp(self):
        self.client = Client()
        self.user = User.objects.create_user(username="testuser", password="testpass123")
        self.client.login(username="testuser", password="testpass123")

    def test_dashboard_redirects_anonymous(self):
        """Анонимный запрос перенаправляется на страницу входа."""
        anon = Client()
        response = anon.get(reverse('wps_detector:dashboard'))
        self.assertEqual(response.status_code, 302)
        self.assertIn('/accounts/login/', response['Location'])

    def test_dashboard_returns_200(self):
        """Авторизованный пользователь получает HTTP 200 OK."""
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
        self.user = User.objects.create_user(username="testuser2", password="testpass123")
        self.client.login(username="testuser2", password="testpass123")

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


# ──────────────────────────────────────────────────────────────────────
# Группа 3 (ЛР_8). Регрессионные тесты модификации HTTPS
# ──────────────────────────────────────────────────────────────────────

from django.conf import settings
from django.test import override_settings


class HttpsMigrationTests(TestCase):
    """
    Тесты подтверждают, что миграция приложения с HTTP на HTTPS
    (требование ЛР_8) не нарушает ранее работавших функций.
    """

    def setUp(self):
        self.user = User.objects.create_user(username="testuser3", password="testpass123")
        self.client.login(username="testuser3", password="testpass123")

    def test_secure_proxy_ssl_header_configured(self):
        """Заголовок X-Forwarded-Proto обрабатывается прокси."""
        self.assertEqual(settings.SECURE_PROXY_SSL_HEADER,
                         ('HTTP_X_FORWARDED_PROTO', 'https'))

    def test_csrf_trusted_origins_use_https(self):
        """Все доверенные источники CSRF используют HTTPS-схему."""
        public_origins = [o for o in settings.CSRF_TRUSTED_ORIGINS
                          if 'localhost' not in o]
        for origin in public_origins:
            self.assertTrue(origin.startswith('https://'),
                            f"Origin без HTTPS: {origin}")

    @override_settings(SECURE_SSL_REDIRECT=True,
                       SESSION_COOKIE_SECURE=True,
                       CSRF_COOKIE_SECURE=True)
    def test_http_request_redirects_to_https_in_production(self):
        """В режиме SECURE_SSL_REDIRECT запрос по HTTP перенаправляется на HTTPS."""
        response = self.client.get('/', secure=False)
        self.assertEqual(response.status_code, 301)
        self.assertTrue(response['Location'].startswith('https://'))

    def test_dashboard_still_works_after_migration(self):
        """Регрессия: основной функционал дашборда не нарушен."""
        response = self.client.get(reverse('wps_detector:dashboard'))
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "WPS Attack Detector")

    def test_api_endpoints_still_work_after_migration(self):
        """Регрессия: REST-API возвращает корректный JSON."""
        for url_name in ['wps_detector:chart_status_pie',
                         'wps_detector:chart_failed_attempts',
                         'wps_detector:chart_timeline']:
            response = self.client.get(reverse(url_name))
            self.assertEqual(response.status_code, 200,
                             f"Endpoint {url_name} сломан после миграции")
