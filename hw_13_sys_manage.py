"""
Скрипт для обращения к API VirusTotal и анализа файла по hash.

===================== Инструкция по запуску =====================

1. Установите Python (3.7+).

2. Установите зависимости:
   pip install -r requirements.txt
   Файл requirements.txt должен содержать:
       requests>=2.31.0
       python-dotenv>=1.1.1

3. Создайте файл .env рядом со скриптом и добавьте в него ваш API-ключ:
       VT_API_KEY=ваш_api_ключ
   Важно: без кавычек, без пробелов вокруг '='
   Не публикуйте .env в публичные репозитории добавив в (.gitignore).

4. Запустите скрипт:
       через IDLE или python3 vt_api_script.py
   Скрипт автоматически загрузит API-ключ из .env и выполнит запрос к VirusTotal.

5. Скрипт выводит:
   - полный JSON-ответ от API
   - статистику анализа файла (Malicious, Suspicious, Harmless, Undetected)
   - процент обнаружения
   - репутацию файла
   - автоматическую оценку риска ("Файл ОПАСЕН!", "Есть обнаружения.", "Файл не обнаружен как вредоносный")

==================================================================
"""

import os  # для работы с переменными окружения
import requests  # для HTTP-запросов к API
import json  # для обработки JSON-ответа
from dotenv import load_dotenv  # для загрузки ключа из .env

# Загружаем переменные окружения из .env
load_dotenv()

# Получаем API-ключ VirusTotal
API_KEY = os.getenv("VT_API_KEY")

# Если ключ не найден — выводим ошибку и завершаем
if not API_KEY:
    print("Ошибка: ключ API не обнаружен!")
    exit(1)

# Hash тестового файла (можно заменить на любой)
FILE_HASH = "44d88612fea8a8f36de82e1278abb02f"

# Формируем URL запроса к VirusTotal API v3
URL = f"https://www.virustotal.com/api/v3/files/{FILE_HASH}"

# Заголовки запроса с ключом API
headers = {
    "x-apikey": API_KEY
}

try:
    # Выполняем GET-запрос
    response = requests.get(URL, headers=headers)

    # Проверяем успешность запроса
    if response.status_code == 200:
        # Преобразуем JSON-ответ в словарь Python
        data = response.json()

        # Вывод полного JSON для изучения структуры
        print("=== JSON-ответ ===")
        print(json.dumps(data, indent=4, ensure_ascii=False))

        # Получаем статистику анализа файла
        stats = data["data"]["attributes"]["last_analysis_stats"]

        print("\n=== Статус сканирования ===")
        print("Malicious:", stats["malicious"])
        print("Suspicious:", stats["suspicious"])
        print("Harmless:", stats["harmless"])
        print("Undetected:", stats["undetected"])

        # Репутация файла
        reputation = data["data"]["attributes"]["reputation"]

        # Процент обнаружения угроз
        total = sum(stats.values())
        malicious = stats["malicious"]
        detection_rate = (malicious / total) * 100 if total else 0
        print(f"\nDetection rate: {detection_rate:.2f}%")
        print(f"Reputation: {reputation}")

        # Автоматическая оценка риска
        print(f"\n======Вывод======")
        if malicious > 5:
            print("Файл ОПАСЕН!")
        elif malicious > 0:
            print("Есть обнаружения.")
        else:
            print("Файл не обнаружен как вредоносный.")

    else:
        # Если код ответа не 200 — выводим ошибку
        print("Ошибка:", response.status_code)
        print(response.text)

except requests.exceptions.RequestException as e:
    # Ошибка соединения
    print("Ошибка соединения:", e)
