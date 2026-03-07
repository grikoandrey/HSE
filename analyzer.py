"""
Скрипт мониторинга безопасности

Описание:
1. Анализирует логи Windows событий, DNS и HTTP.
2. Определяет подозрительные IP (Brute Force, DNS tunneling, SQL Injection, сканирование сайтов).
3. Проверяет уязвимости популярных сервисов через Vulners API.
4. Формирует графики атак и уязвимостей.
5. Сохраняет отчет в JSON.
6. Отправляет отчет на email с графиками и JSON-отчетом.
"""

import json
import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns
import requests
import os
import time
import smtplib
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from email.mime.base import MIMEBase
from email import encoders

from dotenv import load_dotenv  # Для загрузки переменных из .env

# -------------------------------
# Инструкция по запуску скрипта
# -------------------------------
"""
1. Установите Python 3.10+.
1.1 лучше создать и активировать виртуальное окружение
2. Установите зависимости:
   pip install -r requirements.txt
3. Создайте структуру каталогов:
   project/
   ├─ logs/security_logs.json
   ├─ reports/
   ├─ .env
   └─ script.py
4. В файле .env укажите:
   VULNERS_API_KEY=<ваш_api_ключ_vulners> при регистрации
   EMAIL_SENDER=<почта_отправителя> любая действующая
   EMAIL_PASSWORD=<пароль_почты> создать в аккаунте для приложения
   EMAIL_RECEIVER=<почта_получателя> любая действующая
   SMTP_SERVER=<smtp_сервер> стандартно smtp.gmail.com
   SMTP_PORT=<порт_smtp> стандартно 587
5. Запустите скрипт:
   python script.py
6. После выполнения:
   - В консоли выведется анализ событий, DNS, HTTP, найденные уязвимости.
   - В папке reports будут сохранены:
       security_report.json
       attacks_by_ip.png
       vulnerabilities.png
   - Отчет будет отправлен на указанный Email.
"""


# -------------------------------
# 1. Загрузка переменных окружения
# -------------------------------
load_dotenv()  # Загружаем переменные из файла .env

VULNERS_API_KEY = os.getenv("VULNERS_API_KEY")  # API ключ Vulners
if not VULNERS_API_KEY:
    print("API ключ Vulners не найден!")
    exit()

# -------------------------------
# 2. Загрузка логов
# -------------------------------
with open("logs/security_logs.json", "r", encoding="utf-8") as f:
    logs = json.load(f)

winevents = pd.DataFrame(logs["winevent"])  # Windows события
dns_logs = pd.DataFrame(logs["dns"])       # DNS логи
http_logs = pd.DataFrame(logs["http"])     # HTTP логи

print("Логи успешно загружены\n")

# -------------------------------
# 3. Анализ Windows событий
# -------------------------------
print("=== Анализ Windows событий ===")

# Неудачные попытки входа
failed_logins = winevents[winevents["event_id"] == 4625]
bruteforce_ips = failed_logins.groupby("source_ip")["count"].sum()
suspicious_bruteforce = bruteforce_ips[bruteforce_ips > 5]

for ip, count in suspicious_bruteforce.items():
    print(f"⚠ Возможный Brute Force от IP {ip} ({count} попыток)")

# Очистка журналов
log_cleared = winevents[winevents["event_id"] == 1102]
if not log_cleared.empty:
    print("⚠ Обнаружена очистка журнала безопасности!")

# Создание новой учетной записи
account_created = winevents[winevents["event_id"] == 4720]
if not account_created.empty:
    print("⚠ Обнаружено создание новой учетной записи")

# -------------------------------
# 4. Анализ DNS
# -------------------------------
print("\n=== Анализ DNS ===")

suspicious_dns = []

for _, row in dns_logs.iterrows():
    if len(row["query"]) > 25:  # Длинные домены
        suspicious_dns.append(row["src_ip"])
        print(f"⚠ Возможный DNS tunneling от {row['src_ip']}")
    if "malicious" in row["query"] or "unknown" in row["query"]:  # Подозрительные домены
        suspicious_dns.append(row["src_ip"])
        print(f"⚠ Подозрительный домен: {row['query']}")

# -------------------------------
# 5. Анализ HTTP атак
# -------------------------------
print("\n=== Анализ HTTP ===")

attack_ips = []

for _, row in http_logs.iterrows():
    if "sqlmap" in row["user_agent"].lower():  # SQL Injection
        attack_ips.append(row["src_ip"])
        print(f"⚠ SQL Injection попытка от {row['src_ip']}")
    if "nikto" in row["user_agent"].lower():   # Сканер сайта
        attack_ips.append(row["src_ip"])
        print(f"⚠ Сканирование сайта от {row['src_ip']}")

# -------------------------------
# 6. Проверка уязвимостей через Vulners
# -------------------------------
print("\n=== Проверка уязвимостей (Vulners) ===")

software_list = ["nginx", "apache", "mysql"]
url = "https://vulners.com/api/v3/search/lucene/"
vulnerabilities = []

headers = {
    "X-Api-Key": VULNERS_API_KEY,
    "Content-Type": "application/json"
}

for software in software_list:
    params = {"query": software, "size": 5, "apiKey": VULNERS_API_KEY}
    try:
        response = requests.get(url, params=params, headers=headers, timeout=10)
        if response.status_code != 200:
            print(f"Ошибка запроса к Vulners для {software}: {response.status_code}")
            continue

        data = response.json()
        if "data" in data and "search" in data["data"]:
            for item in data["data"]["search"]:
                vuln_id = item.get("_id")
                score = item.get("_score", 0)
                vulnerabilities.append({"software": software, "id": vuln_id, "score": score})
                print(f"{software} → Найдена уязвимость: {vuln_id} | score: {score}")
        else:
            print(f"Не удалось получить данные об уязвимостях для {software}")
    except requests.exceptions.RequestException as e:
        print(f"Ошибка подключения к Vulners API для {software}:", e)

    time.sleep(1)  # Пауза между запросами
vuln_df = pd.DataFrame(vulnerabilities)

# -------------------------------
# 7. Реакция системы (имитация)
# -------------------------------
print("\n=== Реакция системы ===")
blocked_ips = set(list(suspicious_bruteforce.index) + suspicious_dns + attack_ips)
for ip in blocked_ips:
    print(f"🚫 Имитация блокировки IP: {ip}")

# -------------------------------
# 8. Сохранение отчета
# -------------------------------
report = {
    "bruteforce_ips": suspicious_bruteforce.to_dict(),
    "dns_suspicious": suspicious_dns,
    "http_attacks": attack_ips,
    "blocked_ips": list(blocked_ips),
    "vulnerabilities": vulnerabilities
}
with open("reports/security_report.json", "w") as f:
    json.dump(report, f, indent=4)
print("\nОтчет сохранен: reports/security_report.json")

# -------------------------------
# 9. График атак по IP
# -------------------------------
all_attack_ips = pd.Series(list(suspicious_bruteforce.index) + suspicious_dns + attack_ips)
ip_counts = all_attack_ips.value_counts()
plt.figure(figsize=(8, 5))
sns.barplot(x=ip_counts.index, y=ip_counts.values)
plt.title("Top атакующие IP")
plt.xlabel("IP")
plt.ylabel("Количество атак")
plt.tight_layout()
plt.savefig("reports/attacks_by_ip.png")
print("График атак сохранен")

# -------------------------------
# 10. График уязвимостей
# -------------------------------
if not vuln_df.empty:
    plt.figure(figsize=(8, 10))
    sns.barplot(x=vuln_df["id"], y=vuln_df["score"])
    plt.title("Найденные уязвимости Vulners")
    plt.xlabel("Vulnerability ID")
    plt.ylabel("Score")
    plt.xticks(rotation=90)
    plt.tight_layout()
    plt.savefig("reports/vulnerabilities.png")
    print("График уязвимостей сохранен")

# -------------------------------
# 11. Отправка отчета на Email
# -------------------------------
EMAIL_SENDER = os.getenv("EMAIL_SENDER")
EMAIL_PASSWORD = os.getenv("EMAIL_PASSWORD")
EMAIL_RECEIVER = os.getenv("EMAIL_RECEIVER")
SMTP_SERVER = os.getenv("SMTP_SERVER")
SMTP_PORT = int(os.getenv("SMTP_PORT"))

print("\n=== Отправка отчета на Email ===")

try:
    msg = MIMEMultipart()
    msg["From"] = EMAIL_SENDER
    msg["To"] = EMAIL_RECEIVER
    msg["Subject"] = "Security Monitoring Report"

    body = """Автоматический отчет системы мониторинга безопасности.

Обнаруженные угрозы:
- Brute Force атаки
- DNS tunneling
- SQL Injection
- Web scanning

Подробности смотрите в приложенных файлах.
"""
    msg.attach(MIMEText(body, "plain"))

    files = ["reports/security_report.json", "reports/attacks_by_ip.png", "reports/vulnerabilities.png"]

    for file_path in files:
        if os.path.exists(file_path):
            attachment = open(file_path, "rb")
            part = MIMEBase("application", "octet-stream")
            part.set_payload(attachment.read())
            encoders.encode_base64(part)
            part.add_header("Content-Disposition", f"attachment; filename={os.path.basename(file_path)}")
            msg.attach(part)
            attachment.close()

    server = smtplib.SMTP(SMTP_SERVER, SMTP_PORT)
    server.starttls()
    server.login(EMAIL_SENDER, EMAIL_PASSWORD)
    server.send_message(msg)
    server.quit()
    print("Отчет успешно отправлен на email")

except Exception as e:
    print("Ошибка отправки email:", e)
