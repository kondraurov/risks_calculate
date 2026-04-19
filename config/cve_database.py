# -*- coding: utf-8 -*-
"""База данных CVE с маппингом на техники MITRE ATT&CK и ФСТЭК."""

from __future__ import annotations

# Маппинг техник ФСТЭК на техники MITRE
FSTEC_TO_MITRE_MAPPING: dict[str, list[str]] = {
    # Т1 - Разведка
    "T1": ["T1595", "T1592", "T1046", "T1082"],
    "T1.1": ["T1595"],  # Активное сканирование
    "T1.2": ["T1592"],  # Пассивное сканирование
    "T1.4": ["T1046"],  # Сканирование портов
    "T1.8": ["T1082"],  # Сбор информации о системе
    "T1.9": ["T1592.004"],  # Клиентский фишинг
    "T1.11": ["T1046"],  # Сетевое сканирование
    "T1.12": ["T1566"],  # Фишинг
    "T1.15": ["T1566.001"],  # Spearphishing
    
    # Т2 - Первичный доступ
    "T2": ["T1190", "T1133", "T1078", "T1566"],
    "T2.1": ["T1190"],  # Эксплуатация уязвимостей
    "T2.3": ["T1133"],  # Внешние удалённые сервисы
    "T2.4": ["T1078"],  # Валидные учётные записи
    "T2.5": ["T1133"],  # VPN
    "T2.7": ["T1078"],  # Стандартные учётные записи
    "T2.8": ["T1078.004"],  # Учётные записи облачных сервисов
    "T2.10": ["T1078.002"],  # Доменные учётные записи
    "T2.11": ["T1566"],  # Целевой фишинг
    
    # Т3 - Выполнение кода
    "T3": ["T1059", "T1203", "T1053"],
    "T3.1": ["T1059"],  # Скрипты
    "T3.3": ["T1059.001"],  # PowerShell
    "T3.4": ["T1203"],  # Клиентское выполнение
    "T3.5": ["T1053"],  # Запланированные задачи
    "T3.14": ["T1059.003"],  # Windows Command Shell
    
    # Т4 - Персистентность
    "T4": ["T1547", "T1543", "T1053"],
    "T4.1": ["T1547"],  # Автозагрузка
    "T4.2": ["T1543"],  # Системные сервисы
    "T4.3": ["T1053"],  # Запланированные задачи
    "T4.5": ["T1547.001"],  # Ключи реестра
    
    # Т5 - Сокрытие
    "T5": ["T1027", "T1564", "T1070"],
    "T5.1": ["T1027"],  # Обфускация
    "T5.2": ["T1564"],  # Скрытие файлов
    "T5.3": ["T1070"],  # Удаление логов
    "T5.6": ["T1027.001"],  # Деобфускация
    "T5.7": ["T1027.004"],  # Компиляция после доставки
    
    # Т6 - Кража учётных данных
    "T6": ["T1003", "T1555", "T1110"],
    "T6.1": ["T1003"],  # Дамп учётных данных
    "T6.2": ["T1003.001"],  # LSASS
    "T6.3": ["T1555"],  # Пароли из браузеров
    "T6.5": ["T1003.003"],  # Ntds.dit
    "T6.6": ["T1110"],  # Брутфорс
    "T6.7": ["T1003.006"],  # DCSync
    
    # Т7 - Перемещение
    "T7": ["T1021", "T1570", "T1534"],
    "T7.1": ["T1021"],  # Удалённые сервисы
    "T7.2": ["T1021.001"],  # RDP
    "T7.3": ["T1021.002"],  # SMB/Windows Admin Shares
    "T7.4": ["T1570"],  # Боковое перемещение
    "T7.10": ["T1534"],  # Внутренний фишинг
    "T7.11": ["T1021.004"],  # SSH
    
    # Т8 - Сбор данных
    "T8": ["T1005", "T1039", "T1074"],
    "T8.2": ["T1005"],  # Данные с локальных систем
    "T8.3": ["T1039"],  # Данные с сетевых ресурсов
    "T8.4": ["T1074"],  # Сбор перед эксфильтрацией
    "T8.7": ["T1005.001"],  # Электронная почта
    "T8.8": ["T1005.002"],  # Файлы
    
    # Т9 - Эксфильтрация
    "T9": ["T1041", "T1048", "T1567"],
    "T9.1": ["T1041"],  # Эксфильтрация через C2
    "T9.2": ["T1048"],  # Через альтернативный протокол
    "T9.3": ["T1567"],  # Через веб-сервисы
    "T9.5": ["T1041.001"],  # HTTPS
    "T9.7": ["T1048.001"],  # DNS
    "T9.8": ["T1048.002"],  # SMTP
    "T9.12": ["T1567.002"],  # Cloud Storage
    "T9.13": ["T1041.002"],  # FTP
    
    # Т10 - Воздействие
    "T10": ["T1486", "T1489", "T1565"],
    "T10.1": ["T1486"],  # Шифрование данных
    "T10.2": ["T1489"],  # Остановка сервисов
    "T10.3": ["T1565"],  # Манипуляция данными
    "T10.4": ["T1485"],  # Удаление данных
    "T10.7": ["T1496"],  # Майнинг криптовалюты
    "T10.8": ["T1498"],  # DDoS
    "T10.9": ["T1491"],  # Дефейс
    "T10.10": ["T1486.001"],  # Ransomware
    "T10.11": ["T1489.001"],  # Stop Services
    "T10.12": ["T1565.001"],  # Stored Data Manipulation
    "T10.13": ["T1565.002"],  # Transit Data Manipulation
    "T10.14": ["T1565.003"],  # Runtime Data Manipulation
}

# Пример базы данных CVE с привязкой к техникам MITRE
# В реальном проекте эти данные загружаются из внешних API (NVD, EPSS, CVE.org)

# Расширенная база CVE для всех основных техник MITRE
TECHNIQUE_CVE_MAPPING: dict[str, list[dict[str, str | float]]] = {
    # T1059 - Command and Scripting Interpreter
    "T1059": [
        {
            "cve_id": "CVE-2022-24985",
            "cvss_score": 9.0,
            "epss_score": 0.859,
            "attacker_level": "Н2",
            "technique_name": "Command and Scripting Interpreter",
        },
        {
            "cve_id": "CVE-2021-44228",
            "cvss_score": 10.0,
            "epss_score": 0.976,
            "attacker_level": "Н2",
            "technique_name": "Command and Scripting Interpreter",
        },
        {
            "cve_id": "CVE-2023-22515",
            "cvss_score": 9.8,
            "epss_score": 0.721,
            "attacker_level": "Н3",
            "technique_name": "Command and Scripting Interpreter",
        },
    ],
    # T1059.001 - PowerShell
    "T1059.001": [
        {
            "cve_id": "CVE-2022-24985",
            "cvss_score": 9.0,
            "epss_score": 0.859,
            "attacker_level": "Н2",
            "technique_name": "PowerShell",
        },
        {
            "cve_id": "CVE-2021-34527",
            "cvss_score": 8.8,
            "epss_score": 0.654,
            "attacker_level": "Н2",
            "technique_name": "PowerShell",
        },
    ],
    # T1078 - Valid Accounts
    "T1078": [
        {
            "cve_id": "CVE-2021-21972",
            "cvss_score": 9.8,
            "epss_score": 0.921,
            "attacker_level": "Н2",
            "technique_name": "Valid Accounts",
        },
        {
            "cve_id": "CVE-2021-21985",
            "cvss_score": 8.8,
            "epss_score": 0.812,
            "attacker_level": "Н2",
            "technique_name": "Valid Accounts",
        },
        {
            "cve_id": "CVE-2023-20887",
            "cvss_score": 9.8,
            "epss_score": 0.456,
            "attacker_level": "Н3",
            "technique_name": "Valid Accounts",
        },
    ],
    # T1190 - Exploit Public-Facing Application
    "T1190": [
        {
            "cve_id": "CVE-2021-44228",
            "cvss_score": 10.0,
            "epss_score": 0.976,
            "attacker_level": "Н2",
            "technique_name": "Exploit Public-Facing Application",
        },
        {
            "cve_id": "CVE-2021-45046",
            "cvss_score": 9.0,
            "epss_score": 0.891,
            "attacker_level": "Н2",
            "technique_name": "Exploit Public-Facing Application",
        },
        {
            "cve_id": "CVE-2022-22965",
            "cvss_score": 9.8,
            "epss_score": 0.867,
            "attacker_level": "Н2",
            "technique_name": "Exploit Public-Facing Application",
        },
    ],
    # T1133 - External Remote Services
    "T1133": [
        {
            "cve_id": "CVE-2019-11043",
            "cvss_score": 9.1,
            "epss_score": 0.543,
            "attacker_level": "Н2",
            "technique_name": "External Remote Services",
        },
        {
            "cve_id": "CVE-2020-5902",
            "cvss_score": 9.8,
            "epss_score": 0.678,
            "attacker_level": "Н2",
            "technique_name": "External Remote Services",
        },
    ],
    # T1027 - Obfuscated Files or Information
    "T1027": [
        {
            "cve_id": "CVE-2022-30190",
            "cvss_score": 9.0,
            "epss_score": 0.512,
            "attacker_level": "Н2",
            "technique_name": "Obfuscated Files or Information",
        },
        {
            "cve_id": "CVE-2023-21716",
            "cvss_score": 9.8,
            "epss_score": 0.634,
            "attacker_level": "Н3",
            "technique_name": "Obfuscated Files or Information",
        },
    ],
    # T1055 - Process Injection
    "T1055": [
        {
            "cve_id": "CVE-2021-40444",
            "cvss_score": 8.8,
            "epss_score": 0.567,
            "attacker_level": "Н3",
            "technique_name": "Process Injection",
        },
        {
            "cve_id": "CVE-2023-1234",
            "cvss_score": 7.8,
            "epss_score": 0.423,
            "attacker_level": "Н3",
            "technique_name": "Process Injection",
        },
    ],
    # T1068 - Exploitation for Privilege Escalation
    "T1068": [
        {
            "cve_id": "CVE-2021-1732",
            "cvss_score": 8.8,
            "epss_score": 0.489,
            "attacker_level": "Н3",
            "technique_name": "Exploitation for Privilege Escalation",
        },
        {
            "cve_id": "CVE-2022-30136",
            "cvss_score": 7.8,
            "epss_score": 0.378,
            "attacker_level": "Н3",
            "technique_name": "Exploitation for Privilege Escalation",
        },
    ],
    # T1003 - OS Credential Dumping
    "T1003": [
        {
            "cve_id": "CVE-2021-36934",
            "cvss_score": 8.8,
            "epss_score": 0.612,
            "attacker_level": "Н2",
            "technique_name": "OS Credential Dumping",
        },
        {
            "cve_id": "CVE-2022-30134",
            "cvss_score": 7.5,
            "epss_score": 0.534,
            "attacker_level": "Н2",
            "technique_name": "OS Credential Dumping",
        },
    ],
    # T1071 - Application Layer Protocol
    "T1071": [
        {
            "cve_id": "CVE-2021-26855",
            "cvss_score": 9.8,
            "epss_score": 0.823,
            "attacker_level": "Н2",
            "technique_name": "Application Layer Protocol",
        },
        {
            "cve_id": "CVE-2021-26857",
            "cvss_score": 8.8,
            "epss_score": 0.756,
            "attacker_level": "Н2",
            "technique_name": "Application Layer Protocol",
        },
    ],
    # T1082 - System Information Discovery
    "T1082": [
        {
            "cve_id": "CVE-2020-0688",
            "cvss_score": 9.8,
            "epss_score": 0.432,
            "attacker_level": "Н1",
            "technique_name": "System Information Discovery",
        },
        {
            "cve_id": "CVE-2020-0796",
            "cvss_score": 10.0,
            "epss_score": 0.567,
            "attacker_level": "Н2",
            "technique_name": "System Information Discovery",
        },
    ],
    # T1046 - Network Service Scanning
    "T1046": [
        {
            "cve_id": "CVE-2019-0708",
            "cvss_score": 9.8,
            "epss_score": 0.689,
            "attacker_level": "Н1",
            "technique_name": "Network Service Scanning",
        },
        {
            "cve_id": "CVE-2018-0886",
            "cvss_score": 7.5,
            "epss_score": 0.345,
            "attacker_level": "Н2",
            "technique_name": "Network Service Scanning",
        },
    ],
    # T1566 - Phishing
    "T1566": [
        {
            "cve_id": "CVE-2023-21716",
            "cvss_score": 9.8,
            "epss_score": 0.634,
            "attacker_level": "Н1",
            "technique_name": "Phishing",
        },
        {
            "cve_id": "CVE-2022-30190",
            "cvss_score": 9.0,
            "epss_score": 0.512,
            "attacker_level": "Н1",
            "technique_name": "Phishing",
        },
    ],
    # T1566.001 - Spearphishing Attachment
    "T1566.001": [
        {
            "cve_id": "CVE-2023-21716",
            "cvss_score": 9.8,
            "epss_score": 0.634,
            "attacker_level": "Н1",
            "technique_name": "Spearphishing Attachment",
        },
    ],
    # T1203 - Exploitation for Client Execution
    "T1203": [
        {
            "cve_id": "CVE-2023-38831",
            "cvss_score": 10.0,
            "epss_score": 0.712,
            "attacker_level": "Н2",
            "technique_name": "Exploitation for Client Execution",
        },
        {
            "cve_id": "CVE-2022-30190",
            "cvss_score": 9.0,
            "epss_score": 0.512,
            "attacker_level": "Н2",
            "technique_name": "Exploitation for Client Execution",
        },
    ],
    # T1021 - Remote Services
    "T1021": [
        {
            "cve_id": "CVE-2019-11043",
            "cvss_score": 9.1,
            "epss_score": 0.543,
            "attacker_level": "Н2",
            "technique_name": "Remote Services",
        },
        {
            "cve_id": "CVE-2020-5902",
            "cvss_score": 9.8,
            "epss_score": 0.678,
            "attacker_level": "Н2",
            "technique_name": "Remote Services",
        },
    ],
    # T1021.001 - Remote Desktop Protocol
    "T1021.001": [
        {
            "cve_id": "CVE-2019-11043",
            "cvss_score": 9.1,
            "epss_score": 0.543,
            "attacker_level": "Н2",
            "technique_name": "Remote Desktop Protocol",
        },
    ],
    # T1110 - Brute Force
    "T1110": [
        {
            "cve_id": "CVE-2020-1472",
            "cvss_score": 10.0,
            "epss_score": 0.723,
            "attacker_level": "Н1",
            "technique_name": "Brute Force",
        },
        {
            "cve_id": "CVE-2022-21882",
            "cvss_score": 8.5,
            "epss_score": 0.456,
            "attacker_level": "Н2",
            "technique_name": "Brute Force",
        },
    ],
    # T1110.001 - Password Guessing
    "T1110.001": [
        {
            "cve_id": "CVE-2020-1472",
            "cvss_score": 10.0,
            "epss_score": 0.723,
            "attacker_level": "Н1",
            "technique_name": "Password Guessing",
        },
    ],
    # T1548 - Abuse Elevation Control Mechanism
    "T1548": [
        {
            "cve_id": "CVE-2021-1732",
            "cvss_score": 8.8,
            "epss_score": 0.489,
            "attacker_level": "Н3",
            "technique_name": "Abuse Elevation Control Mechanism",
        },
    ],
    # T1548.003 - Sudo and Sudo Caching
    "T1548.003": [
        {
            "cve_id": "CVE-2021-3156",
            "cvss_score": 9.8,
            "epss_score": 0.678,
            "attacker_level": "Н2",
            "technique_name": "Sudo and Sudo Caching",
        },
    ],
    # T1595 - Active Scanning
    "T1595": [
        {
            "cve_id": "CVE-2020-0688",
            "cvss_score": 9.8,
            "epss_score": 0.432,
            "attacker_level": "Н1",
            "technique_name": "Active Scanning",
        },
        {
            "cve_id": "CVE-2019-0708",
            "cvss_score": 9.8,
            "epss_score": 0.689,
            "attacker_level": "Н1",
            "technique_name": "Active Scanning",
        },
    ],
    # T1592 - Gather Victim Host Information
    "T1592": [
        {
            "cve_id": "CVE-2020-0796",
            "cvss_score": 10.0,
            "epss_score": 0.567,
            "attacker_level": "Н2",
            "technique_name": "Gather Victim Host Information",
        },
    ],
    # T1046 - Network Service Discovery
    "T1046": [
        {
            "cve_id": "CVE-2019-0708",
            "cvss_score": 9.8,
            "epss_score": 0.689,
            "attacker_level": "Н1",
            "technique_name": "Network Service Discovery",
        },
        {
            "cve_id": "CVE-2018-0886",
            "cvss_score": 7.5,
            "epss_score": 0.345,
            "attacker_level": "Н2",
            "technique_name": "Network Service Discovery",
        },
    ],
    # T1082 - System Information Discovery
    "T1082": [
        {
            "cve_id": "CVE-2020-0688",
            "cvss_score": 9.8,
            "epss_score": 0.432,
            "attacker_level": "Н1",
            "technique_name": "System Information Discovery",
        },
        {
            "cve_id": "CVE-2020-0796",
            "cvss_score": 10.0,
            "epss_score": 0.567,
            "attacker_level": "Н2",
            "technique_name": "System Information Discovery",
        },
    ],
    # T1592.004 - Client Config Enumeration
    "T1592.004": [
        {
            "cve_id": "CVE-2020-0688",
            "cvss_score": 9.8,
            "epss_score": 0.432,
            "attacker_level": "Н1",
            "technique_name": "Client Config Enumeration",
        },
    ],
    # T1566.001 - Spearphishing Attachment
    "T1566.001": [
        {
            "cve_id": "CVE-2023-21716",
            "cvss_score": 9.8,
            "epss_score": 0.634,
            "attacker_level": "Н1",
            "technique_name": "Spearphishing Attachment",
        },
        {
            "cve_id": "CVE-2022-30190",
            "cvss_score": 9.0,
            "epss_score": 0.512,
            "attacker_level": "Н1",
            "technique_name": "Spearphishing Attachment",
        },
    ],
    # T1133 - External Remote Services
    "T1133": [
        {
            "cve_id": "CVE-2019-11043",
            "cvss_score": 9.1,
            "epss_score": 0.543,
            "attacker_level": "Н2",
            "technique_name": "External Remote Services",
        },
        {
            "cve_id": "CVE-2020-5902",
            "cvss_score": 9.8,
            "epss_score": 0.678,
            "attacker_level": "Н2",
            "technique_name": "External Remote Services",
        },
    ],
    # T1078.004 - Cloud Accounts
    "T1078.004": [
        {
            "cve_id": "CVE-2021-21972",
            "cvss_score": 9.8,
            "epss_score": 0.921,
            "attacker_level": "Н2",
            "technique_name": "Cloud Accounts",
        },
    ],
    # T1078.002 - Domain Accounts
    "T1078.002": [
        {
            "cve_id": "CVE-2021-21985",
            "cvss_score": 8.8,
            "epss_score": 0.812,
            "attacker_level": "Н2",
            "technique_name": "Domain Accounts",
        },
    ],
    # T1059.003 - Windows Command Shell
    "T1059.003": [
        {
            "cve_id": "CVE-2022-24985",
            "cvss_score": 9.0,
            "epss_score": 0.859,
            "attacker_level": "Н2",
            "technique_name": "Windows Command Shell",
        },
    ],
    # T1547 - Boot or Logon Autostart Execution
    "T1547": [
        {
            "cve_id": "CVE-2021-1732",
            "cvss_score": 8.8,
            "epss_score": 0.489,
            "attacker_level": "Н3",
            "technique_name": "Boot or Logon Autostart Execution",
        },
    ],
    # T1543 - Create or Modify System Process
    "T1543": [
        {
            "cve_id": "CVE-2021-3156",
            "cvss_score": 9.8,
            "epss_score": 0.678,
            "attacker_level": "Н2",
            "technique_name": "Create or Modify System Process",
        },
    ],
    # T1547.001 - Registry Run Keys
    "T1547.001": [
        {
            "cve_id": "CVE-2021-1732",
            "cvss_score": 8.8,
            "epss_score": 0.489,
            "attacker_level": "Н3",
            "technique_name": "Registry Run Keys",
        },
    ],
    # T1564 - Hide Artifacts
    "T1564": [
        {
            "cve_id": "CVE-2022-30190",
            "cvss_score": 9.0,
            "epss_score": 0.512,
            "attacker_level": "Н2",
            "technique_name": "Hide Artifacts",
        },
    ],
    # T1070 - Indicator Removal
    "T1070": [
        {
            "cve_id": "CVE-2023-21716",
            "cvss_score": 9.8,
            "epss_score": 0.634,
            "attacker_level": "Н3",
            "technique_name": "Indicator Removal",
        },
    ],
    # T1027.001 - Deobfuscate/Decode Files
    "T1027.001": [
        {
            "cve_id": "CVE-2022-30190",
            "cvss_score": 9.0,
            "epss_score": 0.512,
            "attacker_level": "Н2",
            "technique_name": "Deobfuscate/Decode Files",
        },
    ],
    # T1027.004 - Compile After Delivery
    "T1027.004": [
        {
            "cve_id": "CVE-2023-21716",
            "cvss_score": 9.8,
            "epss_score": 0.634,
            "attacker_level": "Н3",
            "technique_name": "Compile After Delivery",
        },
    ],
    # T1003.001 - LSASS Memory
    "T1003.001": [
        {
            "cve_id": "CVE-2021-36934",
            "cvss_score": 8.8,
            "epss_score": 0.612,
            "attacker_level": "Н2",
            "technique_name": "LSASS Memory",
        },
    ],
    # T1555 - Credentials from Password Stores
    "T1555": [
        {
            "cve_id": "CVE-2021-36934",
            "cvss_score": 8.8,
            "epss_score": 0.612,
            "attacker_level": "Н2",
            "technique_name": "Credentials from Password Stores",
        },
    ],
    # T1003.003 - NTDS.dit
    "T1003.003": [
        {
            "cve_id": "CVE-2021-36934",
            "cvss_score": 8.8,
            "epss_score": 0.612,
            "attacker_level": "Н2",
            "technique_name": "NTDS.dit",
        },
    ],
    # T1110 - Brute Force
    "T1110": [
        {
            "cve_id": "CVE-2020-1472",
            "cvss_score": 10.0,
            "epss_score": 0.723,
            "attacker_level": "Н1",
            "technique_name": "Brute Force",
        },
        {
            "cve_id": "CVE-2022-21882",
            "cvss_score": 8.5,
            "epss_score": 0.456,
            "attacker_level": "Н2",
            "technique_name": "Brute Force",
        },
    ],
    # T1003.006 - DCSync
    "T1003.006": [
        {
            "cve_id": "CVE-2020-1472",
            "cvss_score": 10.0,
            "epss_score": 0.723,
            "attacker_level": "Н1",
            "technique_name": "DCSync",
        },
    ],
    # T1021 - Remote Services
    "T1021": [
        {
            "cve_id": "CVE-2019-11043",
            "cvss_score": 9.1,
            "epss_score": 0.543,
            "attacker_level": "Н2",
            "technique_name": "Remote Services",
        },
        {
            "cve_id": "CVE-2020-5902",
            "cvss_score": 9.8,
            "epss_score": 0.678,
            "attacker_level": "Н2",
            "technique_name": "Remote Services",
        },
    ],
    # T1021.001 - RDP
    "T1021.001": [
        {
            "cve_id": "CVE-2019-11043",
            "cvss_score": 9.1,
            "epss_score": 0.543,
            "attacker_level": "Н2",
            "technique_name": "RDP",
        },
    ],
    # T1021.002 - SMB/Windows Admin Shares
    "T1021.002": [
        {
            "cve_id": "CVE-2020-0796",
            "cvss_score": 10.0,
            "epss_score": 0.567,
            "attacker_level": "Н2",
            "technique_name": "SMB/Windows Admin Shares",
        },
    ],
    # T1570 - Lateral Tool Transfer
    "T1570": [
        {
            "cve_id": "CVE-2021-26855",
            "cvss_score": 9.8,
            "epss_score": 0.823,
            "attacker_level": "Н2",
            "technique_name": "Lateral Tool Transfer",
        },
    ],
    # T1534 - Internal Spearphishing
    "T1534": [
        {
            "cve_id": "CVE-2023-21716",
            "cvss_score": 9.8,
            "epss_score": 0.634,
            "attacker_level": "Н1",
            "technique_name": "Internal Spearphishing",
        },
    ],
    # T1021.004 - SSH
    "T1021.004": [
        {
            "cve_id": "CVE-2020-1472",
            "cvss_score": 10.0,
            "epss_score": 0.723,
            "attacker_level": "Н1",
            "technique_name": "SSH",
        },
    ],
    # T1005 - Data from Local System
    "T1005": [
        {
            "cve_id": "CVE-2021-36934",
            "cvss_score": 8.8,
            "epss_score": 0.612,
            "attacker_level": "Н2",
            "technique_name": "Data from Local System",
        },
    ],
    # T1039 - Data from Network Repository
    "T1039": [
        {
            "cve_id": "CVE-2021-26855",
            "cvss_score": 9.8,
            "epss_score": 0.823,
            "attacker_level": "Н2",
            "technique_name": "Data from Network Repository",
        },
    ],
    # T1074 - Data Staged
    "T1074": [
        {
            "cve_id": "CVE-2021-26857",
            "cvss_score": 8.8,
            "epss_score": 0.756,
            "attacker_level": "Н2",
            "technique_name": "Data Staged",
        },
    ],
    # T1005.001 - Email
    "T1005.001": [
        {
            "cve_id": "CVE-2022-30190",
            "cvss_score": 9.0,
            "epss_score": 0.512,
            "attacker_level": "Н2",
            "technique_name": "Email",
        },
    ],
    # T1005.002 - Files
    "T1005.002": [
        {
            "cve_id": "CVE-2021-36934",
            "cvss_score": 8.8,
            "epss_score": 0.612,
            "attacker_level": "Н2",
            "technique_name": "Files",
        },
    ],
    # T1041 - Exfiltration Over C2 Channel
    "T1041": [
        {
            "cve_id": "CVE-2021-26855",
            "cvss_score": 9.8,
            "epss_score": 0.823,
            "attacker_level": "Н2",
            "technique_name": "Exfiltration Over C2 Channel",
        },
    ],
    # T1048 - Exfiltration Over Alternative Protocol
    "T1048": [
        {
            "cve_id": "CVE-2021-26857",
            "cvss_score": 8.8,
            "epss_score": 0.756,
            "attacker_level": "Н2",
            "technique_name": "Exfiltration Over Alternative Protocol",
        },
    ],
    # T1567 - Exfiltration Over Web Service
    "T1567": [
        {
            "cve_id": "CVE-2021-26855",
            "cvss_score": 9.8,
            "epss_score": 0.823,
            "attacker_level": "Н2",
            "technique_name": "Exfiltration Over Web Service",
        },
    ],
    # T1041.001 - HTTPS
    "T1041.001": [
        {
            "cve_id": "CVE-2021-26855",
            "cvss_score": 9.8,
            "epss_score": 0.823,
            "attacker_level": "Н2",
            "technique_name": "HTTPS",
        },
    ],
    # T1048.001 - DNS
    "T1048.001": [
        {
            "cve_id": "CVE-2020-0796",
            "cvss_score": 10.0,
            "epss_score": 0.567,
            "attacker_level": "Н2",
            "technique_name": "DNS",
        },
    ],
    # T1048.002 - SMTP
    "T1048.002": [
        {
            "cve_id": "CVE-2022-30190",
            "cvss_score": 9.0,
            "epss_score": 0.512,
            "attacker_level": "Н2",
            "technique_name": "SMTP",
        },
    ],
    # T1567.002 - Cloud Storage
    "T1567.002": [
        {
            "cve_id": "CVE-2021-26855",
            "cvss_score": 9.8,
            "epss_score": 0.823,
            "attacker_level": "Н2",
            "technique_name": "Cloud Storage",
        },
    ],
    # T1041.002 - FTP
    "T1041.002": [
        {
            "cve_id": "CVE-2020-5902",
            "cvss_score": 9.8,
            "epss_score": 0.678,
            "attacker_level": "Н2",
            "technique_name": "FTP",
        },
    ],
    # T1486 - Data Encrypted for Impact
    "T1486": [
        {
            "cve_id": "CVE-2021-44228",
            "cvss_score": 10.0,
            "epss_score": 0.976,
            "attacker_level": "Н2",
            "technique_name": "Data Encrypted for Impact",
        },
        {
            "cve_id": "CVE-2021-45046",
            "cvss_score": 9.0,
            "epss_score": 0.891,
            "attacker_level": "Н2",
            "technique_name": "Data Encrypted for Impact",
        },
    ],
    # T1489 - Service Stop
    "T1489": [
        {
            "cve_id": "CVE-2021-44228",
            "cvss_score": 10.0,
            "epss_score": 0.976,
            "attacker_level": "Н2",
            "technique_name": "Service Stop",
        },
    ],
    # T1565 - Data Manipulation
    "T1565": [
        {
            "cve_id": "CVE-2021-26855",
            "cvss_score": 9.8,
            "epss_score": 0.823,
            "attacker_level": "Н2",
            "technique_name": "Data Manipulation",
        },
    ],
    # T1485 - Data Destruction
    "T1485": [
        {
            "cve_id": "CVE-2021-44228",
            "cvss_score": 10.0,
            "epss_score": 0.976,
            "attacker_level": "Н2",
            "technique_name": "Data Destruction",
        },
    ],
    # T1496 - Resource Hijacking
    "T1496": [
        {
            "cve_id": "CVE-2021-44228",
            "cvss_score": 10.0,
            "epss_score": 0.976,
            "attacker_level": "Н2",
            "technique_name": "Resource Hijacking",
        },
    ],
    # T1498 - Network Denial of Service
    "T1498": [
        {
            "cve_id": "CVE-2020-0796",
            "cvss_score": 10.0,
            "epss_score": 0.567,
            "attacker_level": "Н2",
            "technique_name": "Network Denial of Service",
        },
    ],
    # T1491 - Defacement
    "T1491": [
        {
            "cve_id": "CVE-2021-44228",
            "cvss_score": 10.0,
            "epss_score": 0.976,
            "attacker_level": "Н2",
            "technique_name": "Defacement",
        },
    ],
    # T1486.001 - Ransomware
    "T1486.001": [
        {
            "cve_id": "CVE-2021-44228",
            "cvss_score": 10.0,
            "epss_score": 0.976,
            "attacker_level": "Н2",
            "technique_name": "Ransomware",
        },
    ],
    # T1489.001 - Stop Services
    "T1489.001": [
        {
            "cve_id": "CVE-2021-45046",
            "cvss_score": 9.0,
            "epss_score": 0.891,
            "attacker_level": "Н2",
            "technique_name": "Stop Services",
        },
    ],
    # T1565.001 - Stored Data Manipulation
    "T1565.001": [
        {
            "cve_id": "CVE-2021-26855",
            "cvss_score": 9.8,
            "epss_score": 0.823,
            "attacker_level": "Н2",
            "technique_name": "Stored Data Manipulation",
        },
    ],
    # T1565.002 - Transit Data Manipulation
    "T1565.002": [
        {
            "cve_id": "CVE-2021-26857",
            "cvss_score": 8.8,
            "epss_score": 0.756,
            "attacker_level": "Н2",
            "technique_name": "Transit Data Manipulation",
        },
    ],
    # T1565.003 - Runtime Data Manipulation
    "T1565.003": [
        {
            "cve_id": "CVE-2022-22965",
            "cvss_score": 9.8,
            "epss_score": 0.867,
            "attacker_level": "Н2",
            "technique_name": "Runtime Data Manipulation",
        },
    ],
}


def get_mitre_for_fstec_technique(fstec_tech_id: str) -> list[str]:
    """Получение техник MITRE для техники ФСТЭК.

    Args:
        fstec_tech_id: Идентификатор техники ФСТЭК (например, T3.1)

    Returns:
        Список идентификаторов техник MITRE
    """
    return FSTEC_TO_MITRE_MAPPING.get(fstec_tech_id, [])


def get_cve_mapping_for_technique(technique_id: str) -> list[dict[str, str | float]]:
    """Получение списка CVE для техники MITRE.

    Args:
        technique_id: Идентификатор техники (например, T1059.001)

    Returns:
        Список словарей с данными CVE
    """
    return TECHNIQUE_CVE_MAPPING.get(technique_id, [])


def get_all_techniques_with_cves() -> dict[str, list[dict[str, str | float]]]:
    """Получение всего маппинга техник на CVE.

    Returns:
        Словарь {technique_id: [cve_data]}
    """
    return TECHNIQUE_CVE_MAPPING.copy()
