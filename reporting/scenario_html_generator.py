# -*- coding: utf-8 -*-
"""Генератор HTML-отчётов сценариев угроз с мерами противодействия."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)


class ScenarioHTMLGenerator:
    """Генератор HTML-страниц для сценариев угроз.

    Создаёт детализированные HTML-страницы для каждого сценария с:
    - Расчитанным риском и визуализацией
    - Вероятностью реализации
    - Удельным ущербом
    - Таблицей техник с CVE
    - Мерами противодействия (превентивные, реактивные, ликвидация)
    - Организационными мерами
    - Техническими мерами
    """

    def __init__(self) -> None:
        self._counter_mitigations_db = self._load_countermeasures_db()

    def _load_countermeasures_db(self) -> dict[str, dict[str, list[str]]]:
        """Загрузка базы мер противодействия.

        Returns:
            Словарь {technique_id: {category: [measures]}}
        """
        return {
            "T1059": {
                "preventive": [
                    "Ограничение прав на выполнение скриптов",
                    "Whitelisting приложений (AppLocker, WDAC)",
                    "Отключение PowerShell для непривилегированных пользователей",
                    "Настройка UAC на максимальный уровень",
                    "Блокировка выполнения скриптов из временных папок",
                ],
                "detective": [
                    "Мониторинг запуска PowerShell через Event ID 4104",
                    "Анализ логов Script Block Logging",
                    "SIEM-корреляция событий выполнения скриптов",
                    "Обнаружение аномальных команд PowerShell",
                    "Контроль целостности системных файлов",
                ],
                "responsive": [
                    "Немедленное завершение подозрительных процессов",
                    "Изоляция скомпрометированной системы",
                    "Удаление вредоносных скриптов",
                    "Восстановление исходной конфигурации",
                    "Аудит всех выполненных команд",
                ],
            },
            "T1078": {
                "preventive": [
                    "Внедрение многофакторной аутентификации (MFA)",
                    "Политики сложных паролей",
                    "Регулярная смена паролей",
                    "Блокировка учётных записей после неудачных попыток",
                    "Принцип наименьших привилегий",
                ],
                "detective": [
                    "Мониторинг неудачных попыток входа",
                    "Обнаружение аномальных времён входа",
                    "SIEM-анализ событий аутентификации",
                    "Контроль использования привилегированных учётных записей",
                    "Выявление несанкционированного доступа",
                ],
                "responsive": [
                    "Блокировка скомпрометированных учётных записей",
                    "Сброс паролей",
                    "Изоляция скомпрометированной системы",
                    "Аудит всех действий от учётной записи",
                    "Пересмотр прав доступа",
                ],
            },
            "T1190": {
                "preventive": [
                    "Своевременное обновление ПО",
                    "Web Application Firewall (WAF)",
                    "Регулярное сканирование на уязвимости",
                    "Сегментация сети",
                    "Отключение ненужных сервисов",
                ],
                "detective": [
                    "Мониторинг веб-логов на аномалии",
                    "IDS/IPS для обнаружения эксплойтов",
                    "SIEM-корреляция событий безопасности",
                    "Анализ сетевого трафика",
                    "Обнаружение сканирования уязвимостей",
                ],
                "responsive": [
                    "Экстренное применение патчей",
                    "Изоляция скомпрометированной системы",
                    "Блокировка вредоносного трафика",
                    "Восстановление из резервной копии",
                    "Расследование инцидента",
                ],
            },
            "T1133": {
                "preventive": [
                    "Ограничение доступа к внешним сервисам",
                    "MFA для всех удалённых подключений",
                    "Сегментация сети (VLAN)",
                    "NGFW с контролем приложений",
                    "Отключение ненужных удалённых сервисов",
                ],
                "detective": [
                    "Мониторинг подключений к удалённым сервисам",
                    "Анализ логов RDP/SSH/VNC",
                    "Обнаружение аномальных подключений",
                    "SIEM-корреляция событий доступа",
                    "Контроль сессий удалённого доступа",
                ],
                "responsive": [
                    "Разрыв подозрительных сессий",
                    "Блокировка IP-адресов источника",
                    "Изоляция скомпрометированной системы",
                    "Сброс учётных данных",
                    "Аудит всех подключений",
                ],
            },
            "T1027": {
                "preventive": [
                    "Блокировка известных форматов упаковки",
                    "Контроль целостности файлов",
                    "Ограничение прав на создание исполняемых файлов",
                    "Антивирусная защита с эвристическим анализом",
                    "EDR-системы",
                ],
                "detective": [
                    "Анализ подозрительных файлов в песочнице",
                    "Мониторинг создания зашифрованных файлов",
                    "Обнаружение обфусцированных скриптов",
                    "SIEM-анализ событий создания файлов",
                    "Контроль изменений в реестре",
                ],
                "responsive": [
                    "Удаление вредоносных файлов",
                    "Изоляция скомпрометированной системы",
                    "Восстановление оригинальных файлов",
                    "Анализ артефактов",
                    "Документирование инцидента",
                ],
            },
            "T1055": {
                "preventive": [
                    "DEP (Data Execution Prevention)",
                    "ASLR (Address Space Layout Randomization)",
                    "Control Flow Guard (CFG)",
                    "Ограничение прав на инъекцию кода",
                    "AppContainer для приложений",
                ],
                "detective": [
                    "Мониторинг создания удалённых потоков",
                    "Обнаружение инъекций в процессы",
                    "EDR-анализ поведения процессов",
                    "Контроль целостности памяти",
                    "SIEM-корреляция событий",
                ],
                "responsive": [
                    "Завершение скомпрометированных процессов",
                    "Изоляция системы",
                    "Перезагрузка системы",
                    "Анализ дампов памяти",
                    "Восстановление системных файлов",
                ],
            },
            "T1068": {
                "preventive": [
                    "Своевременное обновление ОС",
                    "Ограничение прав пользователей",
                    "AppLocker для системных утилит",
                    "Конфигурация Security Baseline",
                    "Отключение уязвимых служб",
                ],
                "detective": [
                    "Мониторинг событий повышения привилегий",
                    "Обнаружение эксплуатации уязвимостей",
                    "SIEM-анализ событий безопасности",
                    "Контроль изменений в системе",
                    "Анализ логов ядра",
                ],
                "responsive": [
                    "Экстренное применение патчей",
                    "Изоляция системы",
                    "Откат изменений",
                    "Пересоздание учётных записей",
                    "Аудит привилегий",
                ],
            },
            "T1003": {
                "preventive": [
                    "Защита LSASS (Credential Guard)",
                    "Ограничение прав на доступ к памяти",
                    "Отключение ненужных протоколов аутентификации",
                    "Блокировка инструментов дампа",
                    "Регулярная смена паролей",
                ],
                "detective": [
                    "Мониторинг доступа к LSASS",
                    "Обнаружение инструментов дампа (Mimikatz и др.)",
                    "SIEM-анализ событий доступа",
                    "Контроль вызовов API",
                    "Анализ сетевых подключений",
                ],
                "responsive": [
                    "Блокировка учётных записей",
                    "Сброс всех паролей",
                    "Изоляция системы",
                    "Включение Credential Guard",
                    "Аудит всех доступов",
                ],
            },
            "T1071": {
                "preventive": [
                    "Контроль разрешённых протоколов",
                    "Proxy-серверы с фильтрацией",
                    "DLP-системы",
                    "Шифрование трафика",
                    "Сегментация сети",
                ],
                "detective": [
                    "Анализ сетевого трафика (DPI)",
                    "Мониторинг необычных портов",
                    "Обнаружение C2-трафика",
                    "SIEM-корреляция событий",
                    "Контроль DNS-запросов",
                ],
                "responsive": [
                    "Блокировка вредоносных соединений",
                    "Изоляция системы",
                    "Перехват и анализ трафика",
                    "Блокировка доменов C2",
                    "Расследование инцидента",
                ],
            },
            "T1082": {
                "preventive": [
                    "Ограничение прав на системную информацию",
                    "Отключение ненужных сервисов",
                    "Контроль доступа к WMI",
                    "Блокировка системных утилит",
                    "Принцип наименьших привилегий",
                ],
                "detective": [
                    "Мониторинг запросов системной информации",
                    "Обнаружение разведывательных команд",
                    "SIEM-анализ событий",
                    "Контроль вызовов API",
                    "Анализ логов процессов",
                ],
                "responsive": [
                    "Завершение подозрительных процессов",
                    "Изоляция системы",
                    "Блокировка учётной записи",
                    "Аудит собранной информации",
                    "Пересмотр прав доступа",
                ],
            },
            "T1046": {
                "preventive": [
                    "Сегментация сети",
                    "NGFW с контролем сканирования",
                    "Отключение ненужных сервисов",
                    "Сокрытие сетевой информации",
                    "Rate limiting",
                ],
                "detective": [
                    "Мониторинг сканирования портов",
                    "Обнаружение горизонтального перемещения",
                    "IDS/IPS сигнатуры",
                    "SIEM-анализ сетевого трафика",
                    "Контроль сетевых подключений",
                ],
                "responsive": [
                    "Блокировка IP-адресов источника",
                    "Изоляция сегментов сети",
                    "Отключение сканируемых сервисов",
                    "Анализ целей сканирования",
                    "Документирование инцидента",
                ],
            },
            "T1566": {
                "preventive": [
                    "Обучение персонала фишингу",
                    "Email-фильтрация (SPF, DKIM, DMARC)",
                    "Блокировка вложений",
                    "Антивирусная защита почты",
                    "Политики безопасной работы с почтой",
                ],
                "detective": [
                    "Анализ заголовков писем",
                    "Обнаружение фишинговых ссылок",
                    "SIEM-мониторинг почтовых событий",
                    "Песочницы для вложений",
                    "Отчёты пользователей о фишинге",
                ],
                "responsive": [
                    "Удаление фишинговых писем",
                    "Блокировка отправителя",
                    "Сброс скомпрометированных учётных данных",
                    "Изоляция заражённых систем",
                    "Информирование персонала",
                ],
            },
            "T1203": {
                "preventive": [
                    "Своевременное обновление клиентского ПО",
                    "Ограничение прав пользователей",
                    "AppLocker",
                    "Блокировка макросов",
                    "EDR-защита",
                ],
                "detective": [
                    "Мониторинг эксплуатации уязвимостей",
                    "Обнаружение аномального поведения приложений",
                    "SIEM-анализ событий",
                    "Контроль запуска процессов",
                    "Анализ логов приложений",
                ],
                "responsive": [
                    "Экстренное обновление ПО",
                    "Изоляция системы",
                    "Удаление вредоносных файлов",
                    "Восстановление настроек",
                    "Аудит инцидента",
                ],
            },
            "T1021": {
                "preventive": [
                    "MFA для удалённого доступа",
                    "Сегментация сети",
                    "NGFW с контролем доступа",
                    "Ограничение источников подключения",
                    "VPN с строгой аутентификацией",
                ],
                "detective": [
                    "Мониторинг удалённых подключений",
                    "Обнаружение аномальных подключений",
                    "SIEM-анализ событий доступа",
                    "Контроль сессий",
                    "Анализ геолокации подключений",
                ],
                "responsive": [
                    "Разрыв подозрительных сессий",
                    "Блокировка источников",
                    "Изоляция системы",
                    "Сброс учётных данных",
                    "Аудит подключений",
                ],
            },
            "T1110": {
                "preventive": [
                    "Политики сложных паролей",
                    "MFA",
                    "Блокировка после неудачных попыток",
                    "Запрет распространённых паролей",
                    "Регулярная смена паролей",
                ],
                "detective": [
                    "Мониторинг неудачных попыток входа",
                    "Обнаружение перебора паролей",
                    "SIEM-анализ событий аутентификации",
                    "Контроль блокировок учётных записей",
                    "Анализ паттернов атак",
                ],
                "responsive": [
                    "Блокировка атакуемых учётных записей",
                    "Сброс паролей",
                    "Блокировка IP-адресов",
                    "Включение MFA",
                    "Аудит инцидента",
                ],
            },
            "T1548": {
                "preventive": [
                    "Ограничение прав sudo",
                    "Контроль elevation control",
                    "AppLocker",
                    "UAC на максимальном уровне",
                    "Принцип наименьших привилегий",
                ],
                "detective": [
                    "Мониторинг использования sudo",
                    "Обнаружение злоупотреблений",
                    "SIEM-анализ событий",
                    "Контроль изменений привилегий",
                    "Анализ логов авторизации",
                ],
                "responsive": [
                    "Отзыв привилегий",
                    "Блокировка учётной записи",
                    "Изоляция системы",
                    "Пересмотр политик доступа",
                    "Аудит действий",
                ],
            },
        }

    def _get_risk_color_hex(self, risk_level: str) -> str:
        """Получение HEX-цвета для уровня риска.

        Args:
            risk_level: Уровень риска (low, medium, high, critical)

        Returns:
            HEX-код цвета
        """
        colors = {
            "critical": "#dc3545",
            "high": "#fd7e14",
            "medium": "#ffc107",
            "low": "#28a745",
        }
        return colors.get(risk_level, "#28a745")

    def _get_risk_label(self, risk_level: str) -> str:
        """Получение текстовой метки для уровня риска.

        Args:
            risk_level: Уровень риска

        Returns:
            Текстовая метка на русском
        """
        labels = {
            "critical": "Критический",
            "high": "Высокий",
            "medium": "Средний",
            "low": "Низкий",
        }
        return labels.get(risk_level, "Неизвестный")

    def generate_scenario_html(
        self,
        scenario: dict[str, Any],
        risk_data: dict[str, Any],
        output_path: Path,
    ) -> Path:
        """Генерация HTML-страницы сценария.

        Args:
            scenario: Данные сценария
            risk_data: Данные о риске сценария
            output_path: Путь для сохранения

        Returns:
            Путь к созданному файлу
        """
        output_path = Path(output_path)
        output_path.parent.mkdir(parents=True, exist_ok=True)

        risk_score = risk_data.get("risk_score", 0.0)
        risk_level = risk_data.get("risk_level", "low")
        risk_color = self._get_risk_color_hex(risk_level)
        risk_label = self._get_risk_label(risk_level)
        probability = risk_data.get("scenario_probability", 0.0)
        damage = risk_data.get("scenario_damage", 0.0)

        techniques_table = self._generate_techniques_table(
            scenario, risk_data
        )
        countermeasures_html = self._generate_countermeasures_html(
            scenario, risk_data
        )
        org_measures_html = self._generate_organizational_measures_html()
        tech_measures_html = self._generate_technical_measures_html()

        html_content = f"""<!DOCTYPE html>
<html lang="ru">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Сценарий угрозы: {scenario.get('scenario_id', 'Unknown')}</title>
    <style>
        body {{
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            margin: 0;
            padding: 20px;
            background-color: #f5f5f5;
        }}
        .container {{
            max-width: 1200px;
            margin: 0 auto;
            background-color: white;
            padding: 30px;
            border-radius: 8px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
        }}
        .header {{
            border-bottom: 3px solid {risk_color};
            padding-bottom: 20px;
            margin-bottom: 30px;
        }}
        .header h1 {{
            margin: 0;
            color: #333;
        }}
        .header .scenario-id {{
            color: #666;
            font-size: 14px;
            margin-top: 10px;
        }}
        .risk-indicator {{
            display: inline-block;
            padding: 8px 16px;
            border-radius: 4px;
            color: white;
            font-weight: bold;
            background-color: {risk_color};
            margin-top: 10px;
        }}
        .metrics {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 20px;
            margin-bottom: 30px;
        }}
        .metric-card {{
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white;
            padding: 20px;
            border-radius: 8px;
            text-align: center;
        }}
        .metric-card.risk {{
            background: linear-gradient(135deg, {risk_color} 0%, #c82333 100%);
        }}
        .metric-value {{
            font-size: 32px;
            font-weight: bold;
            margin: 10px 0;
        }}
        .metric-label {{
            font-size: 14px;
            opacity: 0.9;
        }}
        .section {{
            margin-bottom: 30px;
        }}
        .section h2 {{
            color: #333;
            border-left: 4px solid {risk_color};
            padding-left: 15px;
            margin-bottom: 20px;
        }}
        table {{
            width: 100%;
            border-collapse: collapse;
            margin-bottom: 20px;
        }}
        th, td {{
            padding: 12px;
            text-align: left;
            border-bottom: 1px solid #ddd;
        }}
        th {{
            background-color: #f8f9fa;
            font-weight: 600;
        }}
        tr:hover {{
            background-color: #f5f5f5;
        }}
        .measures-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(300px, 1fr));
            gap: 20px;
            margin-bottom: 20px;
        }}
        .measure-card {{
            background-color: #f8f9fa;
            border-radius: 8px;
            padding: 20px;
            border-left: 4px solid #667eea;
        }}
        .measure-card.preventive {{
            border-left-color: #28a745;
        }}
        .measure-card.detective {{
            border-left-color: #ffc107;
        }}
        .measure-card.responsive {{
            border-left-color: #dc3545;
        }}
        .measure-card h3 {{
            margin-top: 0;
            color: #333;
        }}
        .measure-card ul {{
            margin: 0;
            padding-left: 20px;
        }}
        .measure-card li {{
            margin-bottom: 8px;
            color: #555;
        }}
        .footer {{
            margin-top: 40px;
            padding-top: 20px;
            border-top: 1px solid #ddd;
            color: #666;
            font-size: 12px;
            text-align: center;
        }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>Сценарий угрозы: {scenario.get('ubi', 'Unknown')} - {scenario.get('ubi_description', '')[:50]}...</h1>
            <div class="scenario-id">ID: {scenario.get('scenario_id', 'Unknown')}</div>
            <div class="risk-indicator">
                Уровень риска: {risk_label} ({risk_score:.3f})
            </div>
        </div>

        <div class="metrics">
            <div class="metric-card risk">
                <div class="metric-label">Риск сценария</div>
                <div class="metric-value">{risk_score:.3f}</div>
                <div class="metric-label">{risk_label}</div>
            </div>
            <div class="metric-card">
                <div class="metric-label">Вероятность реализации</div>
                <div class="metric-value">{probability:.3f}</div>
            </div>
            <div class="metric-card">
                <div class="metric-label">Удельный ущерб</div>
                <div class="metric-value">{damage:.3f}</div>
            </div>
        </div>

        <div class="section">
            <h2>Техники и уязвимости</h2>
            {techniques_table}
        </div>

        <div class="section">
            <h2>Меры противодействия</h2>
            {countermeasures_html}
        </div>

        <div class="section">
            <h2>Организационные меры</h2>
            {org_measures_html}
        </div>

        <div class="section">
            <h2>Технические меры</h2>
            {tech_measures_html}
        </div>

        <div class="footer">
            <p>Сгенерировано системой анализа угроз безопасности информации</p>
            <p>Расчёт риска выполнен по методике ФСТЭК России</p>
        </div>
    </div>
</body>
</html>"""

        output_path.write_text(html_content, encoding="utf-8")
        logger.info(f"Сгенерирован HTML сценария: {output_path}")
        return output_path

    def _generate_techniques_table(
        self, scenario: dict[str, Any], risk_data: dict[str, Any]
    ) -> str:
        """Генерация таблицы техник с CVE.

        Args:
            scenario: Данные сценария
            risk_data: Данные о риске

        Returns:
            HTML-код таблицы
        """
        techniques = risk_data.get("techniques", [])

        if not techniques:
            return "<p>Нет данных о техниках</p>"

        rows = []
        for tech in techniques:
            tech_id = tech.get("technique_id", "")
            tech_name = tech.get("technique_name", "")
            cves = tech.get("cves", [])

            cve_list = ", ".join(
                [f"{cve.get('cve_id', '')} (CVSS: {cve.get('cvss_score', 0)})" for cve in cves[:5]]
            )
            if len(cves) > 5:
                cve_list += f" и ещё {len(cves) - 5}"

            rows.append(
                f"<tr><td>{tech_id}</td><td>{tech_name}</td><td>{cve_list}</td></tr>"
            )

        return f"""<table>
            <thead>
                <tr>
                    <th>ID техники</th>
                    <th>Название</th>
                    <th>Уязвимости CVE</th>
                </tr>
            </thead>
            <tbody>
                {''.join(rows)}
            </tbody>
        </table>"""

    def _generate_countermeasures_html(
        self, scenario: dict[str, Any], risk_data: dict[str, Any]
    ) -> str:
        """Генерация HTML мер противодействия.

        Args:
            scenario: Данные сценария
            risk_data: Данные о риске

        Returns:
            HTML-код мер
        """
        techniques = risk_data.get("techniques", [])

        all_preventive = set()
        all_detective = set()
        all_responsive = set()

        for tech in techniques:
            tech_id = tech.get("technique_id", "")
            
            # Пробуем разные варианты получения MITRE ID
            mitre_id = None
            
            # Вариант 1: Проверяем, является ли это ФСТЭК техникой (T1-T10 с точкой)
            # ФСТЭК техники имеют формат T{1-10}.{номер}, например T1.11, T2.1, T3.14
            if "." in tech_id and tech_id.startswith("T"):
                parts = tech_id.split(".")
                if len(parts) == 2 and parts[0][1:].isdigit():
                    tactic_num = int(parts[0][1:])  # Извлекаем число после T
                    # ФСТЭК тактики: T1-T10 (разведка, доступ, выполнение и т.д.)
                    # MITRE техники начинаются с T и имеют 4 цифры (T1059, T1190 и т.д.)
                    if 1 <= tactic_num <= 10:
                        # Это ФСТЭК техника - конвертируем в MITRE
                        from config.cve_database import get_mitre_for_fstec_technique
                        mitre_ids = get_mitre_for_fstec_technique(tech_id)
                        if mitre_ids:
                            # Берём первый MITRE ID и получаем базовую технику
                            mitre_id = mitre_ids[0].split(".")[0]
            
            # Вариант 2: Если не ФСТЭК, проверяем, является ли это MITRE техникой
            if not mitre_id and tech_id.startswith("T") and len(tech_id) >= 4:
                # MITRE техники имеют формат T#### или T####.### (4 цифры минимум)
                # Проверяем, что после T идут цифры
                rest = tech_id[1:].replace(".", "")
                if rest.isdigit() and len(rest) >= 4:
                    # Это MITRE техника - берём базовую (без подтехники)
                    mitre_id = tech_id.split(".")[0]
            
            # Получаем меры из базы
            if mitre_id:
                measures = self._counter_mitigations_db.get(mitre_id, {})
                all_preventive.update(measures.get("preventive", []))
                all_detective.update(measures.get("detective", []))
                all_responsive.update(measures.get("responsive", []))

        preventive_html = self._render_measure_list(
            "Превентивные меры (Предотвращение)",
            list(all_preventive)[:10] if all_preventive else ["Меры не определены"],
            "preventive",
        )
        detective_html = self._render_measure_list(
            "Реактивные меры (Обнаружение)",
            list(all_detective)[:10] if all_detective else ["Меры не определены"],
            "detective",
        )
        responsive_html = self._render_measure_list(
            "Меры ликвидации последствий (Реагирование)",
            list(all_responsive)[:10] if all_responsive else ["Меры не определены"],
            "responsive",
        )

        return f"""<div class="measures-grid">
            {preventive_html}
            {detective_html}
            {responsive_html}
        </div>"""

    def _render_measure_list(
        self, title: str, measures: list[str], card_class: str
    ) -> str:
        """Рендеринг списка мер.

        Args:
            title: Заголовок
            measures: Список мер
            card_class: CSS-класс карточки

        Returns:
            HTML-код карточки
        """
        if not measures:
            measures = ["Меры не определены"]

        items = "".join([f"<li>{m}</li>" for m in measures])
        return f"""<div class="measure-card {card_class}">
            <h3>{title}</h3>
            <ul>{items}</ul>
        </div>"""

    def _generate_organizational_measures_html(self) -> str:
        """Генерация раздела организационных мер.

        Returns:
            HTML-код раздела
        """
        measures = [
            "Разработка и внедрение политик информационной безопасности",
            "Регламенты управления доступом и парольной защиты",
            "Инструкции по безопасной конфигурации систем",
            "Процедуры реагирования на инциденты ИБ",
            "Обучение и повышение осведомленности персонала",
            "Разграничение обязанностей и принцип наименьших привилегий",
            "Процедуры управления изменениями конфигурации",
            "Регламенты резервного копирования и восстановления",
            "Политики использования съемных носителей",
            "Процедуры контроля физических точек доступа",
            "Регламенты управления уязвимостями и обновлениями",
            "Политики безопасной разработки (SDLC)",
            "Процедуры аудита и контроля эффективности мер защиты",
            "Регламенты взаимодействия с третьими сторонами",
            "Политики классификации и обработки информации",
        ]

        items = "".join([f"<li>{m}</li>" for m in measures])
        return f"""<div class="measure-card preventive">
            <ul>{items}</ul>
        </div>"""

    def _generate_technical_measures_html(self) -> str:
        """Генерация раздела технических мер.

        Returns:
            HTML-код раздела
        """
        measures = [
            "Межсетевое экранирование (NGFW)",
            "Системы обнаружения и предотвращения вторжений (IDS/IPS)",
            "Антивирусная защита и EDR-системы",
            "DLP-системы для предотвращения утечек",
            "SIEM-системы для корреляции событий",
            "Системы управления уязвимостями",
            "Средства криптографической защиты информации",
            "Системы аутентификации и управления доступом (IAM)",
            "Многофакторная аутентификация (MFA)",
            "Сегментация сети (VLAN, микросегментация)",
            "Системы контроля целостности файлов (FIM)",
            "Средства мониторинга и анализа сетевого трафика",
            "Системы управления привилегированным доступом (PAM)",
            "Песочницы (sandboxing) для анализа вредоносного ПО",
            "Системы управления конфигурациями",
            "Средства резервного копирования и аварийного восстановления",
            "Web Application Firewall (WAF)",
            "Proxy-серверы и фильтрация контента",
            "Системы контроля устройств (Device Control)",
            "Средства защиты виртуальной инфраструктуры",
            "Системы управления обновлениями (Patch Management)",
            "Средства защиты от целевых атак (APT protection)",
        ]

        items = "".join([f"<li>{m}</li>" for m in measures])
        return f"""<div class="measure-card detective">
            <ul>{items}</ul>
        </div>"""

    def generate_index_html(
        self,
        scenarios_with_risks: list[tuple[dict[str, Any], dict[str, Any]]],
        output_path: Path,
    ) -> Path:
        """Генерация индексной страницы со списком сценариев.

        Args:
            scenarios_with_risks: Список кортежей (scenario, risk_data)
            output_path: Путь для сохранения

        Returns:
            Путь к созданному файлу
        """
        output_path = Path(output_path)
        output_path.parent.mkdir(parents=True, exist_ok=True)

        rows = []
        for idx, (scenario, risk_data) in enumerate(scenarios_with_risks, 1):
            risk_score = risk_data.get("risk_score", 0.0)
            risk_level = risk_data.get("risk_level", "low")
            risk_color = self._get_risk_color_hex(risk_level)
            probability = risk_data.get("scenario_probability", 0.0)
            damage = risk_data.get("scenario_damage", 0.0)

            scenario_file = f"scenario_{idx}.html"
            ubi = scenario.get("ubi", "Unknown")
            ubi_desc = scenario.get("ubi_description", "")[:50]

            rows.append(
                f"""<tr>
                    <td>{idx}</td>
                    <td><a href="{scenario_file}">{ubi} - {ubi_desc}...</a></td>
                    <td style="color: {risk_color}; font-weight: bold;">{risk_score:.3f}</td>
                    <td>{probability:.3f}</td>
                    <td>{damage:.3f}</td>
                </tr>"""
            )

        html_content = f"""<!DOCTYPE html>
<html lang="ru">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Индекс сценариев угроз</title>
    <style>
        body {{
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            margin: 0;
            padding: 20px;
            background-color: #f5f5f5;
        }}
        .container {{
            max-width: 1200px;
            margin: 0 auto;
            background-color: white;
            padding: 30px;
            border-radius: 8px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
        }}
        h1 {{
            color: #333;
            border-bottom: 3px solid #667eea;
            padding-bottom: 20px;
        }}
        table {{
            width: 100%;
            border-collapse: collapse;
            margin-top: 20px;
        }}
        th, td {{
            padding: 12px;
            text-align: left;
            border-bottom: 1px solid #ddd;
        }}
        th {{
            background-color: #f8f9fa;
            font-weight: 600;
        }}
        tr:hover {{
            background-color: #f5f5f5;
        }}
        .legend {{
            margin: 20px 0;
            padding: 15px;
            background-color: #f8f9fa;
            border-radius: 8px;
        }}
        .legend-item {{
            display: inline-block;
            margin-right: 20px;
            padding: 5px 10px;
            border-radius: 4px;
            color: white;
        }}
        .footer {{
            margin-top: 30px;
            padding-top: 20px;
            border-top: 1px solid #ddd;
            color: #666;
            font-size: 12px;
            text-align: center;
        }}
    </style>
</head>
<body>
    <div class="container">
        <h1>Индекс сценариев угроз</h1>
        
        <div class="legend">
            <strong>Уровни риска:</strong><br>
            <span class="legend-item" style="background-color: #dc3545;">Критический (0.7-1.0)</span>
            <span class="legend-item" style="background-color: #fd7e14;">Высокий (0.4-0.7)</span>
            <span class="legend-item" style="background-color: #ffc107; color: black;">Средний (0.2-0.4)</span>
            <span class="legend-item" style="background-color: #28a745;">Низкий (0-0.2)</span>
        </div>

        <table>
            <thead>
                <tr>
                    <th>№</th>
                    <th>Название сценария</th>
                    <th>Risk Score</th>
                    <th>Вероятность</th>
                    <th>Ущерб</th>
                </tr>
            </thead>
            <tbody>
                {''.join(rows)}
            </tbody>
        </table>

        <div class="footer">
            <p>Всего сценариев: {len(scenarios_with_risks)}</p>
            <p>Сценарии отсортированы по убыванию риска</p>
        </div>
    </div>
</body>
</html>"""

        output_path.write_text(html_content, encoding="utf-8")
        logger.info(f"Сгенерирован индексный файл: {output_path}")
        return output_path
