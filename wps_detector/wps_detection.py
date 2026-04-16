"""
Модуль обнаружения WPS-атак (из ЛР_2).

Содержит алгоритмы обнаружения атак на WPS-протокол:
  - Брутфорс PIN-кодов
  - Pixie Dust атаки
  - NULL PIN атаки
  - Аномальная активность по порогам попыток
"""

import re
from datetime import datetime, timedelta
from typing import Optional


# ──────────────────────────────────────────────────────────────
# Константы порогов из ЛР_2
# ──────────────────────────────────────────────────────────────

BRUTE_FORCE_THRESHOLD = 10       # Количество неудачных попыток за TIME_WINDOW
TIME_WINDOW_MINUTES = 5          # Окно времени для анализа (минут)
SUSPICIOUS_THRESHOLD = 5         # Порог для «подозрительного» статуса
PIXIE_DUST_SIGNALS = [           # Сигнатуры Pixie Dust атаки
    'M3 timeout', 'nonce mismatch', 'PKE error',
]
NULL_PIN_PATTERN = r'^0{8}$'     # Шаблон NULL PIN


# ──────────────────────────────────────────────────────────────
# Класс анализатора WPS (из ЛР_2)
# ──────────────────────────────────────────────────────────────

class WPSAttackAnalyzer:
    """
    Анализатор трафика для обнаружения атак на WPS.

    Реализует методы из ЛР_2 для определения типа и статуса атаки
    на основе собранных событий.
    """

    def __init__(self):
        self.brute_force_threshold = BRUTE_FORCE_THRESHOLD
        self.time_window = TIME_WINDOW_MINUTES
        self.suspicious_threshold = SUSPICIOUS_THRESHOLD

    def detect_attack_type(self, event_data: dict) -> str:
        """
        Определяет тип WPS-атаки по данным события.

        Параметры:
          event_data – словарь с полями: pin_tried, notes, success

        Возвращает строку с типом атаки: 'pin_attempt', 'brute_force',
        'pixie_dust', 'null_pin', 'success'.
        """
        if event_data.get('success'):
            return 'success'

        pin = event_data.get('pin_tried', '')
        notes = event_data.get('notes', '')

        # Проверка NULL PIN (алгоритм из ЛР_2, раздел 3.1)
        if re.match(NULL_PIN_PATTERN, pin):
            return 'null_pin'

        # Проверка Pixie Dust по сигнатурам (раздел 3.2)
        for signal in PIXIE_DUST_SIGNALS:
            if signal.lower() in notes.lower():
                return 'pixie_dust'

        return 'pin_attempt'

    def classify_device_status(self, failed_attempts: int, recent_events: list) -> str:
        """
        Классифицирует статус устройства по числу неудачных попыток.

        Алгоритм из ЛР_2, раздел 4:
          0–4 попытки → safe
          5–9 попыток → suspicious
          ≥10 попыток за TIME_WINDOW_MINUTES → attacking
          Заблокировано администратором → blocked

        Возвращает: 'safe', 'suspicious', 'attacking', 'blocked'.
        """
        now = datetime.utcnow()
        window_start = now - timedelta(minutes=self.time_window)

        recent_failures = sum(
            1 for ev in recent_events
            if not ev.get('success', False)
            and ev.get('timestamp', now) >= window_start
        )

        if recent_failures >= self.brute_force_threshold:
            return 'attacking'
        if failed_attempts >= self.suspicious_threshold:
            return 'suspicious'
        if failed_attempts == 0:
            return 'safe'
        return 'suspicious'

    def analyze_pin_sequence(self, pins: list) -> dict:
        """
        Анализирует последовательность испытанных PIN-кодов.

        Из ЛР_2, раздел 5: определяет, является ли последовательность
        полным перебором (брутфорс) или целенаправленной атакой.

        Возвращает словарь:
          {
            'is_sequential': bool,   # Последовательный перебор
            'unique_count': int,     # Число уникальных PIN
            'total_count': int,      # Всего попыток
            'attack_type': str,      # Тип атаки
          }
        """
        unique_pins = list(set(pins))
        total = len(pins)
        unique = len(unique_pins)

        is_sequential = False
        if unique > 1:
            sorted_pins = sorted(int(p) for p in unique_pins if p.isdigit())
            diffs = [sorted_pins[i+1] - sorted_pins[i] for i in range(len(sorted_pins)-1)]
            is_sequential = all(d == 1 for d in diffs) if diffs else False

        attack_type = 'brute_force' if is_sequential else 'pin_attempt'
        if unique == 1 and re.match(NULL_PIN_PATTERN, unique_pins[0] if unique_pins else ''):
            attack_type = 'null_pin'

        return {
            'is_sequential': is_sequential,
            'unique_count': unique,
            'total_count': total,
            'attack_type': attack_type,
        }

    @staticmethod
    def is_valid_mac(mac: str) -> bool:
        """Проверяет формат MAC-адреса (из ЛР_2, раздел 2)."""
        pattern = r'^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$'
        return bool(re.match(pattern, mac))

    @staticmethod
    def extract_vendor(mac: str) -> str:
        """
        Определяет производителя по OUI-части MAC-адреса.
        Упрощённая таблица из ЛР_2.
        """
        oui_table = {
            'A4:C3:F0': 'Apple Inc.',
            'B8:27:EB': 'Raspberry Pi Foundation',
            'D8:BB:C1': 'ASUSTek Computer',
            'FC:FB:FB': 'Cisco Systems',
            '00:1A:2B': 'Generic Device',
            'AA:BB:CC': 'Unknown Vendor',
            '11:22:33': 'TP-Link Technologies',
            '44:55:66': 'D-Link Corporation',
        }
        prefix = mac[:8].upper()
        return oui_table.get(prefix, 'Неизвестный производитель')


# ──────────────────────────────────────────────────────────────
# Вспомогательные функции (из ЛР_2)
# ──────────────────────────────────────────────────────────────

def generate_demo_data():
    """
    Генерирует демонстрационные данные для заполнения БД.
    Используется при первом запуске приложения.
    """
    from datetime import timezone
    import random

    analyzer = WPSAttackAnalyzer()

    devices_data = [
        {
            'mac_address': 'AA:BB:CC:11:22:33',
            'ip_address': '192.168.1.101',
            'vendor': 'TP-Link Technologies',
            'status': 'attacking',
            'failed_attempts': 127,
            'successful_connections': 0,
        },
        {
            'mac_address': 'D8:BB:C1:44:55:66',
            'ip_address': '192.168.1.102',
            'vendor': 'ASUSTek Computer',
            'status': 'suspicious',
            'failed_attempts': 8,
            'successful_connections': 1,
        },
        {
            'mac_address': 'FC:FB:FB:77:88:99',
            'ip_address': '192.168.1.103',
            'vendor': 'Cisco Systems',
            'status': 'blocked',
            'failed_attempts': 250,
            'successful_connections': 0,
        },
        {
            'mac_address': 'A4:C3:F0:AA:BB:CC',
            'ip_address': '192.168.1.104',
            'vendor': 'Apple Inc.',
            'status': 'safe',
            'failed_attempts': 0,
            'successful_connections': 5,
        },
        {
            'mac_address': 'B8:27:EB:DD:EE:FF',
            'ip_address': '192.168.1.105',
            'vendor': 'Raspberry Pi Foundation',
            'status': 'suspicious',
            'failed_attempts': 6,
            'successful_connections': 0,
        },
        {
            'mac_address': '44:55:66:12:34:56',
            'ip_address': '192.168.1.106',
            'vendor': 'D-Link Corporation',
            'status': 'safe',
            'failed_attempts': 1,
            'successful_connections': 3,
        },
    ]

    now = datetime.now(tz=timezone.utc)

    events_templates = [
        {'event_type': 'pin_attempt', 'target_bssid': 'FF:EE:DD:CC:BB:AA',
         'target_essid': 'HomeNetwork_5G', 'pin_tried': '12345670', 'success': False,
         'signal_strength': -65, 'notes': 'Перебор PIN'},
        {'event_type': 'brute_force', 'target_bssid': 'FF:EE:DD:CC:BB:AA',
         'target_essid': 'HomeNetwork_5G', 'pin_tried': '12345678', 'success': False,
         'signal_strength': -68, 'notes': 'Последовательный перебор обнаружен'},
        {'event_type': 'pixie_dust', 'target_bssid': 'AA:BB:CC:DD:EE:FF',
         'target_essid': 'Office_WiFi', 'pin_tried': '', 'success': False,
         'signal_strength': -72, 'notes': 'PKE error detected'},
        {'event_type': 'null_pin', 'target_bssid': 'AA:BB:CC:DD:EE:FF',
         'target_essid': 'Office_WiFi', 'pin_tried': '00000000', 'success': False,
         'signal_strength': -60, 'notes': 'NULL PIN попытка'},
        {'event_type': 'success', 'target_bssid': 'BB:CC:DD:EE:FF:00',
         'target_essid': 'Guest_Network', 'pin_tried': '87654321', 'success': True,
         'signal_strength': -55, 'notes': 'Успешное подключение'},
    ]

    result = {'devices': devices_data, 'events': []}

    for i, dev in enumerate(devices_data):
        num_events = random.randint(2, 8)
        for j in range(num_events):
            ev = random.choice(events_templates).copy()
            ev['device_mac'] = dev['mac_address']
            ev['timestamp'] = now - timedelta(
                hours=random.randint(0, 48),
                minutes=random.randint(0, 59)
            )
            result['events'].append(ev)

    return result
