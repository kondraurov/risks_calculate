# Threat Modeling Engine (ФСТЭК 2021, приложения 6–11)

Универсальный движок для автоматизированного построения сценариев угроз по методике ФСТЭК России (УБИ.1–УБИ.11), сопоставления тактик с MITRE ATT&CK, валидации, визуализации (pyvis) и отчётов. **Организационные данные не задаются в коде** — только во внешнем JSON (`input/company_data.json`) и YAML-конфигах.

## Требования

- Python 3.10+
- Зависимости из `requirements.txt`

## Самый простой способ (без командной строки)

Подходит, если не хочется писать команды в CMD.

1. Установите Python и отметьте **Add Python to PATH** (как ниже).
2. Дважды щёлкните **`Запустить_простой_интерфейс.bat`** в папке проекта (или вручную: `pip install -r requirements-gui.txt`, затем `streamlit run gui/streamlit_app.py`).
3. Откроется **страница в браузере**: загрузите готовый `company_data.json` **или** вставьте JSON в поле → нажмите **«Сформировать результат»** → скачайте `scenarios.json`, отчёты и **архив HTML-матриц** (формат как в методичке: способы слева, тактики сверху, техники по колонкам).

**Шаблон данных:** `input/company_data.template.json` (в интерфейсе есть кнопка «Вставить шаблон»). Пояснения по полям — `input/README.md`.

**Qwen (по желанию):** в боковой панели можно задать API-ключ (например, [DashScope](https://dashscope.console.aliyun.com/) для Qwen) и задать общий вопрос вроде «как описать topology». **Не отправляйте** в такой чат реальные секретные сведения организации — только общие вопросы по структуре JSON. Для работы движка Qwen **не обязателен**.

## Как запускать через CMD

1. Установите Python с [python.org](https://www.python.org/downloads/) и отметьте опцию **Add Python to PATH**.
2. Откройте **cmd** и перейдите в каталог проекта:
   ```cmd
   cd /d C:\Users\User\OneDrive\Desktop\DIMA\threat_modeling_engine
   ```
3. (Рекомендуется) создайте виртуальное окружение:
   ```cmd
   python -m venv .venv
   .venv\Scripts\activate
   ```
4. Установите зависимости:
   ```cmd
   pip install -r requirements.txt
   ```
5. Заполните или скопируйте `input\company_data.json` из шаблона `input\company_data.template.json`.
6. Примеры команд:
   ```cmd
   python main.py generate input\company_data.json --output output\ --validate --visualize
   python main.py validate output\scenarios.json --company input\company_data.json --filters level,topology,ubi,interface
   python main.py report --appendix 11 --format xlsx --company input\company_data.json --output output\reports
   ```
7. Результаты: `output\scenarios.json`, отчёты в `output\reports\`, **матрицы сценариев** в `output\matrices\` (HTML в формате как в методичке: способы слева, тактики Т1–Т10 сверху, техники в колонках), опционально графы pyvis в `output\graphs\`, логи в `output\logs\threat_engine.log`.

Подписи матрицы и способы реализации по УБИ настраиваются в `config/matrix_display.yaml`. Режим визуализации: `config/settings.yaml` → `visualization.mode`: `matrix` (по умолчанию), `graph` или `both`. Число HTML-файлов: `visualization.max_visualized_scenarios` — **`0` означает все сценарии** (по одному файлу на сценарий); положительное число ограничивает вывод для ускорения. В CLI: `--max-visualized 0`.

## Тесты и покрытие

Из каталога `threat_modeling_engine`:

```cmd
pytest tests -v --cov=core --cov=validation --cov=reporting --cov=visualization --cov=config --cov-report=term-missing
```

## Как сделать сборку в .exe (PyInstaller)

1. Установите PyInstaller:
   ```cmd
   pip install pyinstaller
   ```
2. Соберите один исполняемый файл (запускайте из каталога с `main.py`):
   ```cmd
   pyinstaller --onefile --name ThreatModel main.py
   ```
3. Готовый файл: `dist\ThreatModel.exe` (рядом в `build\` — промежуточные файлы, их можно не распространять).
4. **Что передать пользователю вместе с .exe:**
   - сам `ThreatModel.exe`;
   - каталоги **`config\`** (`settings.yaml`, `validation_config.yaml` и при необходимости правки `mapping_config.py` как часть сборки — при onefile внутрь попадёт только то, что PyInstaller уложил; надёжнее положить YAML рядом и читать из каталога запуска);
   - пустую структуру **`output\`** (или создавать её программой — движок создаёт подкаталоги при записи);
   - шаблон **`input\company_data.template.json`** и пример **`input\company_data.json`**.
5. Для onefile-режима пути к `config\` лучше держать **рядом с exe** (рабочая директория при запуске). При необходимости скорректируйте запуск: `cd` в папку с `config` и `input` перед вызовом `ThreatModel.exe`. В коде используется `sys._MEIPASS` для ресурсов внутри распакованного bundle и каталог приложения для пользовательских файлов — при доработке под продакшен уточните политику путей в `core/data_loader.py` (`get_resource_path`).

## Структура проекта

- `config/` — `mapping_config.py`, `settings.yaml`, `validation_config.yaml`
- `core/` — модели, загрузка данных, построитель сценариев, маппинг
- `validation/` — фильтры и движок
- `reporting/` — отчёты и таблицы приложений 6–11
- `visualization/` — HTML-матрица сценария (`matrix_visualizer.py`) и опционально графы (pyvis)
- `input/` — данные организации
- `output/` — результаты
- `tests/` — тесты и `tests/test_data/` (две тестовые организации)
- `gui/` — простой интерфейс Streamlit (`streamlit_app.py`), опциональный клиент Qwen (`qwen_client.py`)

## Конфигурация

- Пороги и фильтры: `config/validation_config.yaml`
- Цепочка тактик по умолчанию: `config/settings.yaml`
- Маппинг УБИ ↔ тактики ↔ MITRE: `config/mapping_config.py` (без данных организаций)
- **Приложение 11 (полная база техник ФСТЭК):** `config/fstec_techniques_database.py`
- **Приложение 8 (уровни нарушителей ↔ техники, финальные техники по УБИ):** `config/attacker_level_mapping.py`
- **БДУ — способы реализации угроз (СП.x.y):** `config/bdu_realization_methods.py` (структура как на [bdu.fstec.ru/threat-section/technics](https://bdu.fstec.ru/threat-section/technics)); в сценарии поле `bdu_realization_methods`, в матрице — колонка слева при `use_bdu_realization_methods: true` в `matrix_display.yaml`

Сценарии строятся с **фильтрацией техник по уровню Н1–Н4** и **финальными техниками по УБИ**; в JSON добавляются поля `fstec_techniques_by_tactic` и `ubi_final_fstec_techniques`. Сопоставление с MITRE для отчётов сохраняется в `mitre_tactic_by_fstec` / `techniques_by_tactic` (где уместно).
