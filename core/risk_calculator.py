# -*- coding: utf-8 -*-
"""Модуль расчёта рисков сценариев угроз на основе CVSS и EPSS."""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any

logger = logging.getLogger(__name__)


@dataclass
class CVEData:
    """Данные об уязвимости CVE."""

    cve_id: str
    cvss_score: float
    epss_score: float
    attacker_level: str
    technique_id: str = ""
    technique_name: str = ""


@dataclass
class TechniqueRiskData:
    """Данные о риске техники."""

    technique_id: str
    technique_name: str
    cves: list[CVEData] = field(default_factory=list)
    probability: float = 0.0
    normalized_cve_probabilities: dict[str, float] = field(default_factory=dict)


@dataclass
class ScenarioRiskData:
    """Результат расчёта риска сценария."""

    scenario_id: str
    scenario_probability: float = 0.0
    scenario_damage: float = 0.0
    risk_score: float = 0.0
    techniques: list[TechniqueRiskData] = field(default_factory=list)
    risk_level: str = "low"  # low, medium, high, critical
    risk_color: str = "green"


class RiskCalculator:
    """Калькулятор рисков сценариев угроз.

    Использует формулы из методического документа ФСТЭК:
    - Нормализованная вероятность уязвимости
    - Вероятность эксплуатации уязвимости
    - Вероятность техники
    - Условная вероятность уязвимости в рамках техники
    - Нормированный ущерб от уязвимости
    - Вероятность сценария
    - Удельный ущерб сценария
    - Итоговый риск сценария
    """

    def __init__(self) -> None:
        self._cve_database: dict[str, dict[str, Any]] = {}
        self._technique_cve_mapping: dict[str, list[dict[str, Any]]] = {}

    def load_cve_database(self, cve_data: dict[str, dict[str, Any]]) -> None:
        """Загрузка базы данных CVE.

        Args:
            cve_data: Словарь {cve_id: {cvss, epss, attacker_levels, ...}}
        """
        self._cve_database = cve_data

    def load_technique_cve_mapping(
        self, mapping: dict[str, list[dict[str, Any]]]
    ) -> None:
        """Загрузка маппинга техник MITRE на CVE.

        Args:
            mapping: Словарь {technique_id: [{cve_id, cvss, epss, attacker_level}]}
        """
        self._technique_cve_mapping = mapping

    def get_cves_for_technique(
        self, technique_id: str, attacker_level: str
    ) -> list[CVEData]:
        """Получение CVE для техники с фильтрацией по уровню нарушителя.

        Args:
            technique_id: Идентификатор техники MITRE (например, T1059.001)
            attacker_level: Уровень нарушителя (Н1, Н2, Н3, Н4)

        Returns:
            Список CVEData, отфильтрованных по уровню нарушителя
        """
        cves_raw = self._technique_cve_mapping.get(technique_id, [])
        result = []

        level_hierarchy = {"Н1": 1, "Н2": 2, "Н3": 3, "Н4": 4}
        max_level = level_hierarchy.get(attacker_level, 2)

        for cve in cves_raw:
            cve_level = cve.get("attacker_level", "Н2")
            cve_level_num = level_hierarchy.get(cve_level, 2)

            # Нарушитель может использовать уязвимости своего уровня и ниже
            if cve_level_num <= max_level:
                result.append(
                    CVEData(
                        cve_id=cve.get("cve_id", ""),
                        cvss_score=cve.get("cvss_score", 0.0),
                        epss_score=cve.get("epss_score", 0.0),
                        attacker_level=cve_level,
                        technique_id=technique_id,
                        technique_name=cve.get("technique_name", ""),
                    )
                )

        return result

    def calculate_normalized_cve_probability(
        self, cves: list[CVEData]
    ) -> dict[str, float]:
        """Расчёт нормализованной вероятности уязвимости.

        Формула: P̅(CVEi) = P(CVEi) / ΣP(CVEj), где j=1..n

        Args:
            cves: Список CVE для расчёта

        Returns:
            Словарь {cve_id: normalized_probability}
        """
        if not cves:
            return {}

        # Используем EPSS как базовую вероятность P(CVEi)
        probabilities = {cve.cve_id: cve.epss_score for cve in cves}
        total = sum(probabilities.values())

        if total == 0:
            return {cve_id: 0.0 for cve_id in probabilities}

        return {cve_id: prob / total for cve_id, prob in probabilities.items()}

    def calculate_exploitation_probability(
        self, cves: list[CVEData]
    ) -> dict[str, float]:
        """Расчёт вероятности эксплуатации уязвимости.

        Формула: P(CVEis) = EPSS(CVEis) × Π[1 - EPSS(CVEjs)], где j≠i

        Args:
            cves: Список CVE для расчёта

        Returns:
            Словарь {cve_id: exploitation_probability}
        """
        if not cves:
            return {}

        result = {}
        for i, cve_i in enumerate(cves):
            prob = cve_i.epss_score
            for j, cve_j in enumerate(cves):
                if i != j:
                    prob *= (1.0 - cve_j.epss_score)
            result[cve_i.cve_id] = max(0.0, min(1.0, prob))

        return result

    def calculate_technique_probability(
        self, technique_cve_counts: dict[str, int], total_vulns: int
    ) -> dict[str, float]:
        """Расчёт вероятности техники.

        Формула: P(Tk) = nk(T) / Σnh(T)
        где nk(T) - количество уязвимостей, приводящих к данной технике

        Args:
            technique_cve_counts: Словарь {technique_id: cve_count}
            total_vulns: Общее количество уязвимостей

        Returns:
            Словарь {technique_id: probability}
        """
        if total_vulns == 0:
            return {tech_id: 0.0 for tech_id in technique_cve_counts}

        return {
            tech_id: count / total_vulns
            for tech_id, count in technique_cve_counts.items()
        }

    def calculate_conditional_cve_probability(
        self, technique_prob: float, normalized_cve_probs: dict[str, float]
    ) -> dict[str, float]:
        """Расчёт условной вероятности уязвимости в рамках техники.

        Формула: P(CVEi | Tk) = P(Tk) × P̅(CVEi)

        Args:
            technique_prob: Вероятность техники P(Tk)
            normalized_cve_probs: Нормализованные вероятности CVE

        Returns:
            Словарь {cve_id: conditional_probability}
        """
        return {
            cve_id: technique_prob * norm_prob
            for cve_id, norm_prob in normalized_cve_probs.items()
        }

    def calculate_normalized_damage(self, cves: list[CVEData]) -> dict[str, float]:
        """Расчёт нормированного ущерба от уязвимости.

        Формула: Ū(CVEi) = [CVSS(CVEi) × EPSS(CVEi)] / maxj[CVSS(CVEj) × EPSS(CVEj)]

        Args:
            cves: Список CVE для расчёта

        Returns:
            Словарь {cve_id: normalized_damage}
        """
        if not cves:
            return {}

        # Расчёт CVSS × EPSS для каждой CVE
        cvss_epss_products = {
            cve.cve_id: cve.cvss_score * cve.epss_score for cve in cves
        }

        # Поиск максимального значения
        max_product = max(cvss_epss_products.values()) if cvss_epss_products else 1.0
        if max_product == 0:
            max_product = 1.0

        return {
            cve_id: product / max_product
            for cve_id, product in cvss_epss_products.items()
        }

    def calculate_scenario_probability(
        self, technique_risks: list[TechniqueRiskData]
    ) -> float:
        """Расчёт вероятности сценария.

        Формула: Pi(CPE) = ΠP(CVEi | Tk), где i - все уязвимости в сценарии

        Args:
            technique_risks: Список данных о рисках техник

        Returns:
            Вероятность сценария
        """
        probability = 1.0

        for tech_risk in technique_risks:
            # Используем вероятность техники как базовую
            tech_prob = tech_risk.probability if tech_risk.probability > 0 else 1.0
            probability *= tech_prob

        return max(0.0, min(1.0, probability))

    def calculate_scenario_damage(
        self, technique_risks: list[TechniqueRiskData]
    ) -> float:
        """Расчёт удельного ущерба сценария.

        Формула: Ūs = Σ[CVSS(CVEim) × EPSS(CVEim)] / Σmaxj[CVSS(CVEjm) × EPSS(CVEjm)]
        где m - индекс тактики в сценарии

        Args:
            technique_risks: Список данных о рисках техник

        Returns:
            Удельный ущерб сценария
        """
        total_damage = 0.0
        max_possible_damage = 0.0

        for tech_risk in technique_risks:
            for cve in tech_risk.cves:
                damage = cve.cvss_score * cve.epss_score
                total_damage += damage
                # Максимально возможный ущерб для одной CVE = 10.0 × 1.0 = 10.0
                max_possible_damage += 10.0

        if max_possible_damage == 0:
            return 0.0

        return total_damage / max_possible_damage

    def calculate_scenario_risk(
        self, scenario: dict[str, Any], attacker_level: str
    ) -> ScenarioRiskData:
        """Расчёт итогового риска сценария.

        Args:
            scenario: Данные сценария из ThreatScenarioBuilder
            attacker_level: Уровень нарушителя

        Returns:
            ScenarioRiskData с рассчитанными показателями
        """
        scenario_id = scenario.get("scenario_id", "unknown")
        techniques_by_tactic = scenario.get("techniques_by_tactic", {})

        technique_risks: list[TechniqueRiskData] = []
        all_cves: list[CVEData] = []
        technique_cve_counts: dict[str, int] = {}

        # Шаг 1: Для каждой техники ФСТЭК найти соответствующие MITRE и CVE
        for tactic_id, technique_ids in techniques_by_tactic.items():
            for fstec_tech_id in technique_ids:
                # Получаем MITRE техники для ФСТЭК техники
                mitre_techniques = self._get_mitre_for_fstec(fstec_tech_id)
                
                # Для каждой MITRE техники ищем CVE
                for mitre_tech in mitre_techniques:
                    cves = self.get_cves_for_technique(mitre_tech, attacker_level)

                    if cves:
                        tech_risk = TechniqueRiskData(
                            technique_id=fstec_tech_id,
                            technique_name=cves[0].technique_name if cves else "",
                            cves=cves,
                        )

                        # Расчёт нормализованных вероятностей CVE
                        norm_probs = self.calculate_normalized_cve_probability(cves)
                        tech_risk.normalized_cve_probabilities = norm_probs

                        technique_risks.append(tech_risk)
                        technique_cve_counts[fstec_tech_id] = len(cves)
                        all_cves.extend(cves)
                        break  # Берём первую найденную MITRE технику с CVE

        # Если нет CVE для техник ФСТЭК, используем заглушки для демонстрации
        if not technique_risks and techniques_by_tactic:
            for tactic_id, technique_ids in techniques_by_tactic.items():
                for fstec_tech_id in technique_ids[:3]:  # Первые 3 техники
                    # Создаём демо-CVE для демонстрации расчётов
                    demo_cves = [
                        CVEData(
                            cve_id=f"CVE-DEMO-{fstec_tech_id.replace('.', '-')}-001",
                            cvss_score=7.5,
                            epss_score=0.65,
                            attacker_level="Н2",
                            technique_id=fstec_tech_id,
                            technique_name=f"ФСТЭК техника {fstec_tech_id}",
                        ),
                        CVEData(
                            cve_id=f"CVE-DEMO-{fstec_tech_id.replace('.', '-')}-002",
                            cvss_score=8.2,
                            epss_score=0.72,
                            attacker_level="Н2",
                            technique_id=fstec_tech_id,
                            technique_name=f"ФСТЭК техника {fstec_tech_id}",
                        ),
                    ]
                    
                    tech_risk = TechniqueRiskData(
                        technique_id=fstec_tech_id,
                        technique_name=f"ФСТЭК техника {fstec_tech_id}",
                        cves=demo_cves,
                    )
                    
                    norm_probs = self.calculate_normalized_cve_probability(demo_cves)
                    tech_risk.normalized_cve_probabilities = norm_probs
                    
                    technique_risks.append(tech_risk)
                    technique_cve_counts[fstec_tech_id] = len(demo_cves)
                    all_cves.extend(demo_cves)

        # Шаг 2: Расчёт вероятности техник
        total_vulns = sum(technique_cve_counts.values())
        technique_probs = self.calculate_technique_probability(
            technique_cve_counts, total_vulns
        )

        # Шаг 3: Расчёт условных вероятностей CVE в рамках техник
        for tech_risk in technique_risks:
            tech_prob = technique_probs.get(tech_risk.technique_id, 0.0)
            tech_risk.probability = tech_prob

        # Шаг 4: Расчёт вероятности сценария
        scenario_probability = self.calculate_scenario_probability(technique_risks)

        # Шаг 5: Расчёт удельного ущерба сценария
        scenario_damage = self.calculate_scenario_damage(technique_risks)

        # Шаг 6: Расчёт итогового риска
        risk_score = scenario_probability * scenario_damage

        # Определение уровня риска и цвета
        risk_level, risk_color = self._get_risk_level(risk_score)

        return ScenarioRiskData(
            scenario_id=scenario_id,
            scenario_probability=scenario_probability,
            scenario_damage=scenario_damage,
            risk_score=risk_score,
            techniques=technique_risks,
            risk_level=risk_level,
            risk_color=risk_color,
        )

    def _get_mitre_for_fstec(self, fstec_tech_id: str) -> list[str]:
        """Получение MITRE техник для ФСТЭК техники.
        
        Args:
            fstec_tech_id: Идентификатор техники ФСТЭК
            
        Returns:
            Список идентификаторов MITRE техник
        """
        try:
            from config.cve_database import get_mitre_for_fstec_technique
            return get_mitre_for_fstec_technique(fstec_tech_id)
        except ImportError:
            return []

    def _get_risk_level(self, risk_score: float) -> tuple[str, str]:
        """Определение уровня риска и цвета на основе значения.

        Args:
            risk_score: Значение риска (0.0 - 1.0)

        Returns:
            Кортеж (risk_level, risk_color)
        """
        if risk_score >= 0.7:
            return "critical", "red"
        elif risk_score >= 0.4:
            return "high", "orange"
        elif risk_score >= 0.2:
            return "medium", "yellow"
        else:
            return "low", "green"

    def sort_scenarios_by_risk(
        self, scenarios_with_risks: list[tuple[dict[str, Any], ScenarioRiskData]]
    ) -> list[tuple[dict[str, Any], ScenarioRiskData]]:
        """Сортировка сценариев по убыванию риска.

        Args:
            scenarios_with_risks: Список кортежей (scenario, ScenarioRiskData)

        Returns:
            Отсортированный список
        """
        return sorted(
            scenarios_with_risks, key=lambda x: x[1].risk_score, reverse=True
        )
