# -*- coding: utf-8 -*-
"""Расширенный пайплайн с расчётом рисков и генерацией HTML-отчётов."""

from __future__ import annotations

import json
import logging
import zipfile
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from config.cve_database import get_all_techniques_with_cves
from core.data_loader import load_settings
from core.models import CompanyData
from core.risk_calculator import RiskCalculator, ScenarioRiskData
from core.scenario_builder import ThreatScenarioBuilder, build_all_scenarios
from reporting.scenario_html_generator import ScenarioHTMLGenerator

logger = logging.getLogger(__name__)


@dataclass
class EnhancedGenerateBundleResult:
    """Результат расширенной генерации с рисками и HTML."""

    scenarios_count: int
    scenarios_path: Path
    html_scenarios_dir: Path | None = None
    index_html_path: Path | None = None
    archive_path: Path | None = None
    scenarios_with_risks: list[tuple[dict[str, Any], dict[str, Any]]] = field(
        default_factory=list
    )
    errors: list[str] = field(default_factory=list)


def run_enhanced_generate_bundle(
    company: CompanyData,
    output_dir: Path,
    *,
    engine_root: Path,
    max_scenarios_per_ubi: int = 10,
    generate_html: bool = True,
) -> EnhancedGenerateBundleResult:
    """Расширенная генерация сценариев с расчётом рисков и HTML-отчётами.

    Args:
        company: Валидированные данные организации.
        output_dir: Рабочий каталог для вывода.
        engine_root: Корень движка (где лежат config/).
        max_scenarios_per_ubi: Лимит сценариев на УБИ.
        generate_html: Генерировать ли HTML-отчёты.

    Returns:
        EnhancedGenerateBundleResult с результатами.
    """
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    settings = load_settings(engine_root)

    # Шаг 1: Построение сценариев
    logger.info("Построение сценариев угроз...")
    builder = ThreatScenarioBuilder(settings)
    scenarios = build_all_scenarios(company, builder, max_per_ubi=max_scenarios_per_ubi)
    logger.info(f"Построено {len(scenarios)} сценариев")

    # Сохранение сырых сценариев
    scenarios_path = output_dir / "scenarios.json"
    scenarios_path.write_text(
        json.dumps(scenarios, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )

    # Шаг 2: Инициализация калькулятора рисков
    logger.info("Инициализация калькулятора рисков...")
    calculator = RiskCalculator()
    technique_cve_mapping = get_all_techniques_with_cves()
    calculator.load_technique_cve_mapping(technique_cve_mapping)

    # Шаг 3: Расчёт рисков для каждого сценария
    logger.info("Расчёт рисков сценариев...")
    scenarios_with_risks: list[tuple[dict[str, Any], ScenarioRiskData]] = []

    for scenario in scenarios:
        attacker_level = scenario.get("attacker", {}).get("level", "Н2")
        try:
            risk_data = calculator.calculate_scenario_risk(scenario, attacker_level)
            scenarios_with_risks.append((scenario, risk_data))
            logger.debug(
                f"Сценарий {scenario.get('scenario_id', 'unknown')}: "
                f"риск={risk_data.risk_score:.3f}"
            )
        except Exception as e:
            logger.exception(f"Ошибка расчёта риска для {scenario.get('scenario_id')}")
            scenarios_with_risks.append(
                (
                    scenario,
                    ScenarioRiskData(
                        scenario_id=scenario.get("scenario_id", "unknown"),
                        risk_score=0.0,
                        risk_level="low",
                        risk_color="green",
                    ),
                )
            )

    # Шаг 4: Сортировка сценариев по убыванию риска
    logger.info("Сортировка сценариев по риску...")
    scenarios_with_risks_sorted = calculator.sort_scenarios_by_risk(scenarios_with_risks)

    # Шаг 5: Генерация HTML-отчётов
    html_scenarios_dir: Path | None = None
    index_html_path: Path | None = None

    if generate_html:
        logger.info("Генерация HTML-отчётов...")
        html_scenarios_dir = output_dir / "scenarios"
        html_scenarios_dir.mkdir(parents=True, exist_ok=True)

        generator = ScenarioHTMLGenerator()

        # Генерация индивидуальных страниц сценариев
        for idx, (scenario, risk_data) in enumerate(scenarios_with_risks_sorted, 1):
            scenario_file = html_scenarios_dir / f"scenario_{idx}.html"

            # Преобразование ScenarioRiskData в dict
            risk_dict = {
                "risk_score": risk_data.risk_score,
                "risk_level": risk_data.risk_level,
                "risk_color": risk_data.risk_color,
                "scenario_probability": risk_data.scenario_probability,
                "scenario_damage": risk_data.scenario_damage,
                "techniques": [
                    {
                        "technique_id": tech.technique_id,
                        "technique_name": tech.technique_name,
                        "cves": [
                            {
                                "cve_id": cve.cve_id,
                                "cvss_score": cve.cvss_score,
                                "epss_score": cve.epss_score,
                                "attacker_level": cve.attacker_level,
                            }
                            for cve in tech.cves
                        ],
                        "probability": tech.probability,
                        "normalized_cve_probabilities": tech.normalized_cve_probabilities,
                    }
                    for tech in risk_data.techniques
                ],
            }

            generator.generate_scenario_html(scenario, risk_dict, scenario_file)

        # Генерация индексной страницы
        index_html_path = html_scenarios_dir / "index.html"

        # Преобразование для генератора
        scenarios_for_index = [
            (
                scenario,
                {
                    "risk_score": risk_data.risk_score,
                    "risk_level": risk_data.risk_level,
                    "scenario_probability": risk_data.scenario_probability,
                    "scenario_damage": risk_data.scenario_damage,
                },
            )
            for scenario, risk_data in scenarios_with_risks_sorted
        ]

        generator.generate_index_html(scenarios_for_index, index_html_path)

        logger.info(f"HTML-отчёты сгенерированы в {html_scenarios_dir}")

    # Шаг 6: Создание ZIP-архива
    archive_path: Path | None = None
    if generate_html and html_scenarios_dir:
        logger.info("Создание ZIP-архива...")
        archive_name = f"threat_scenarios_{datetime.now().strftime('%Y%m%d_%H%M%S')}.zip"
        archive_path = output_dir / archive_name
        
        with zipfile.ZipFile(archive_path, 'w', zipfile.ZIP_DEFLATED) as zipf:
            for html_file in html_scenarios_dir.glob("*.html"):
                arcname = f"scenarios/{html_file.name}"
                zipf.write(html_file, arcname)
        
        logger.info(f"ZIP-архив создан: {archive_path} ({archive_path.stat().st_size / 1024 / 1024:.2f} МБ)")

    # Преобразование ScenarioRiskData в dict для возврата
    scenarios_with_risks_dict = [
        (
            scenario,
            {
                "risk_score": risk_data.risk_score,
                "risk_level": risk_data.risk_level,
                "risk_color": risk_data.risk_color,
                "scenario_probability": risk_data.scenario_probability,
                "scenario_damage": risk_data.scenario_damage,
            },
        )
        for scenario, risk_data in scenarios_with_risks_sorted
    ]

    return EnhancedGenerateBundleResult(
        scenarios_count=len(scenarios),
        scenarios_path=scenarios_path,
        html_scenarios_dir=html_scenarios_dir,
        index_html_path=index_html_path,
        archive_path=archive_path,
        scenarios_with_risks=scenarios_with_risks_dict,
        errors=[],
    )
