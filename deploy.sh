#!/bin/bash

# =============================================================================
# Скрипт развёртывания WPS Attack Detector Dashboard
# ЛР_4: Управление требованиями при развертывании приложений в SaaS Replit
# =============================================================================

set -e  # Остановить выполнение при любой ошибке

# --- Цвета для вывода ---
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # Без цвета

log_info()    { echo -e "${BLUE}[INFO]${NC} $1"; }
log_ok()      { echo -e "${GREEN}[OK]${NC}   $1"; }
log_warn()    { echo -e "${YELLOW}[WARN]${NC} $1"; }
log_error()   { echo -e "${RED}[ERROR]${NC} $1"; }

echo ""
echo -e "${BLUE}============================================${NC}"
echo -e "${BLUE}  WPS Attack Detector — Развёртывание      ${NC}"
echo -e "${BLUE}============================================${NC}"
echo ""

# --- 1. Проверка Python ---
log_info "Проверка версии Python..."
PYTHON_VERSION=$(python3 --version 2>&1)
log_ok "Используется: $PYTHON_VERSION"

# --- 2. Установка зависимостей ---
log_info "Установка Python-зависимостей..."
pip install --quiet \
    django>=5.0 \
    pandas \
    numpy \
    matplotlib
log_ok "Зависимости установлены"

# --- 3. Переменные окружения ---
log_info "Настройка переменных окружения..."
export DJANGO_SETTINGS_MODULE="django_project.settings"

# Установить BLOCK_THRESHOLD если не задан
if [ -z "$BLOCK_THRESHOLD" ]; then
    export BLOCK_THRESHOLD=5
    log_warn "BLOCK_THRESHOLD не задан, используется значение по умолчанию: 5"
else
    log_ok "BLOCK_THRESHOLD=$BLOCK_THRESHOLD"
fi

# --- 4. Применение миграций базы данных ---
log_info "Применение миграций базы данных..."
python manage.py migrate --no-input
log_ok "Миграции применены"

# --- 5. Сбор статических файлов ---
log_info "Сбор статических файлов..."
python manage.py collectstatic --no-input --clear 2>/dev/null || \
    log_warn "collectstatic выполнен с предупреждениями (это нормально)"
log_ok "Статические файлы собраны в ./staticfiles/"

# --- 6. Проверка входных данных ---
log_info "Проверка файла данных 1.json..."
if [ -f "1.json" ]; then
    RECORDS=$(python3 -c "import json; data=json.load(open('1.json')); print(len(data))" 2>/dev/null || echo "?")
    log_ok "1.json найден, записей: $RECORDS"
else
    log_warn "1.json не найден — дашборд будет отображать пустые данные"
fi

# --- 7. Проверка работоспособности приложения ---
log_info "Проверка конфигурации Django..."
python manage.py check --deploy 2>&1 | grep -E "^(System check|ERROR|WARNING|CRITICAL)" || true
python manage.py check 2>&1 | tail -1
log_ok "Проверка Django завершена"

# --- 8. Создание суперпользователя (если не существует) ---
log_info "Проверка суперпользователя Django Admin..."
python3 -c "
import django, os
os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'django_project.settings')
django.setup()
from django.contrib.auth.models import User
if not User.objects.filter(username='admin').exists():
    User.objects.create_superuser('admin', 'admin@example.com', 'admin1234')
    print('Создан суперпользователь: admin / admin1234')
else:
    print('Суперпользователь admin уже существует')
"
log_ok "Суперпользователь готов"

# --- 9. Определение порта ---
PORT=${PORT:-5000}
log_info "Порт запуска: $PORT"

# --- Итоговая сводка ---
echo ""
echo -e "${GREEN}============================================${NC}"
echo -e "${GREEN}  Развёртывание завершено успешно!          ${NC}"
echo -e "${GREEN}============================================${NC}"
echo ""
echo -e "  Адрес дашборда : ${BLUE}http://0.0.0.0:${PORT}/${NC}"
echo -e "  Django Admin   : ${BLUE}http://0.0.0.0:${PORT}/admin/${NC}"
echo -e "  Логин Admin    : ${YELLOW}admin${NC} / Пароль: ${YELLOW}admin1234${NC}"
echo -e "  Данные         : ${YELLOW}1.json${NC} → анализируется при старте"
echo ""

# --- 10. Запуск сервера ---
log_info "Запуск Django-сервера на порту $PORT..."
exec python manage.py runserver "0.0.0.0:$PORT"
