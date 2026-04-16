# WPS Attack Detector — Django Dashboard

**ЛР_4: Управление требованиями при развертывании приложений в SaaS Replit**

## Описание

Django-приложение для мониторинга и визуализации WPS-атак.
Интегрирует алгоритмы обнаружения из ЛР_2 с веб-интерфейсом на Django 5.

## Структура проекта

```
django_project/        # Конфигурация Django-проекта
  settings.py          # Настройки (ALLOWED_HOSTS, INSTALLED_APPS)
  urls.py              # Главная маршрутизация
wps_detector/          # Приложение обнаружения WPS-атак
  models.py            # Модели: Device, WPSAttackEvent
  views.py             # Представления дашборда и API графиков
  urls.py              # Маршруты приложения
  wps_detection.py     # Алгоритмы из ЛР_2 (WPSAttackAnalyzer, generate_demo_data)
  admin.py             # Регистрация моделей в Django Admin
  templates/
    wps_detector/
      index.html       # Главная страница дашборда с Chart.js графиками
  management/
    commands/
      seed_wps_data.py # Команда для наполнения БД демо-данными
```

## Функциональность дашборда

- **Карточки статистики**: общее число устройств, активные атаки, заблокированные, всего событий
- **Круговая диаграмма**: распределение устройств по статусам (safe / suspicious / attacking / blocked)
- **Гистограмма**: топ устройств по числу неудачных попыток WPS
- **Временная шкала**: количество событий по типам атак за последние 48 часов
- **Таблица MAC-адресов**: детальная информация по каждому устройству
- **Таблица событий**: последние 50 событий WPS-атак
- **Кнопка «Запустить сканирование»**: симулирует алгоритм из ЛР_2, добавляет новое событие

## Алгоритмы из ЛР_2 (wps_detection.py)

- `WPSAttackAnalyzer.detect_attack_type()` — определяет тип атаки (PIN, Pixie Dust, NULL PIN)
- `WPSAttackAnalyzer.classify_device_status()` — классифицирует статус устройства по порогам
- `WPSAttackAnalyzer.analyze_pin_sequence()` — анализирует последовательность PIN-кодов
- `generate_demo_data()` — генерирует демо-данные для первоначального наполнения БД

## Запуск

```bash
python manage.py runserver 0.0.0.0:5000
```

## Команды управления

```bash
# Наполнить БД демо-данными
python manage.py seed_wps_data

# Очистить и перезаполнить
python manage.py seed_wps_data --clear

# Применить миграции
python manage.py migrate
```

## Зависимости

- Django 5.0+ (Python 3.10+)
- Chart.js 4.4 (CDN)
- Bootstrap 5.3 (CDN)
- Bootstrap Icons (CDN)

## API endpoints

| URL | Описание |
|-----|----------|
| `/` | Главная страница дашборда |
| `/api/chart/status-pie/` | Данные для круговой диаграммы |
| `/api/chart/failed-attempts/` | Данные для гистограммы |
| `/api/chart/timeline/` | Данные для временной шкалы |
| `/api/chart/event-types/` | Данные о типах событий |
| `/api/scan/` | POST: запуск симуляции сканирования |
| `/admin/` | Django Admin панель |
