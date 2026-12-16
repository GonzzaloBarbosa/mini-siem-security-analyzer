import csv
import json
from pathlib import Path
from collections import defaultdict, deque
from datetime import datetime, timedelta

WINDOW = timedelta(minutes=5)
FAILURE_THRESHOLD = 5


def brute_force_times(timestamps):
    """Emit the first threshold crossing per burst of failures from one IP."""
    recent = deque(maxlen=FAILURE_THRESHOLD)
    alerted = False
    for current in sorted(timestamps):
        # A gap longer than the window starts a new burst.
        if recent and current - recent[-1] > WINDOW:
            recent.clear()
            alerted = False
        recent.append(current)
        if alerted or len(recent) < FAILURE_THRESHOLD:
            continue
        if current - recent[0] <= WINDOW:
            alerted = True
            yield current


# 1. Ler os logs de autenticação
logs = []
alerts = []

with open("logs/auth_logs.csv", "r", encoding="utf-8-sig") as file:
    reader = csv.DictReader(file)

    for log in reader:
        # Converter o timestamp de texto para datetime
        log["timestamp"] = datetime.strptime(
            log["timestamp"], "%Y-%m-%d %H:%M:%S"
        )

        logs.append(log)

# 2. Agrupar tentativas de login falhadas por IP
failed_logins = defaultdict(list)

for log in logs:
    if log["status"] == "FAILED":
        ip = log["source_ip"]
        failed_logins[ip].append(log["timestamp"])


# 3. Detetar 5 falhas num intervalo de 5 minutos
for ip, timestamps in failed_logins.items():
    for alert_time in brute_force_times(timestamps):
        print("[ALERT] Possible brute-force attack detected!")
        print(f"Source IP: {ip}")
        print("Reason: 5 failed login attempts within 5 minutes")

        alerts.append({
            "rule": "BRUTE_FORCE",
            "severity": "MEDIUM",
            "source_ip": ip,
            "timestamp": alert_time.isoformat(),
            "description": "5 failed login attempts within 5 minutes"
        })

# 4. Detetar login bem-sucedido após várias falhas
for log in logs:
    if log["status"] != "SUCCESS":
        continue

    ip = log["source_ip"]
    username = log["username"]
    success_time = log["timestamp"]

    # Procurar falhas anteriores do mesmo IP
    recent_failures = [
        timestamp
        for timestamp in failed_logins[ip]
        if timedelta(0) < success_time - timestamp <= WINDOW
    ]

    if len(recent_failures) >= FAILURE_THRESHOLD:
        print("\n[ALERT] Suspicious successful login detected!")
        print(f"Source IP: {ip}")
        print(f"Username: {username}")
        print(f"Previous failed attempts: {len(recent_failures)}")
        print("Reason: Successful login after multiple failures")

        alerts.append({
            "rule": "SUSPICIOUS_SUCCESSFUL_LOGIN",
            "severity": "HIGH",
            "source_ip": ip,
            "username": username,
            "timestamp": success_time.isoformat(),
            "description": "Successful login after multiple failures"
        })

# 5. Exportar alertas para um relatório JSON

# Criar a pasta reports, caso não exista
Path("reports").mkdir(exist_ok=True)

# Guardar os alertas num ficheiro JSON
with open("reports/security_alerts.json", "w", encoding="utf-8") as file:
    json.dump(alerts, file, indent=4)

print("\nReport generated: reports/security_alerts.json")
print(f"Total alerts: {len(alerts)}")

