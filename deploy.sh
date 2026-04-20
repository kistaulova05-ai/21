#!/bin/bash
set -e

pip install --quiet django pandas numpy matplotlib
python manage.py migrate --no-input
python manage.py runserver 0.0.0.0:${PORT:-5000}
