"""
Report Generator Module
Generates JSON-LD threat reports with STIX 2.1 compatibility and ATT&CK Navigator layer exports.

Paper DNA from Paper #2 (ATT&CK Survey): Integration patterns with Diamond Model / Kill Chain.
"""

import json
from typing import Dict, List, Any, Optional
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path


class ReportGenerator:
    """
    Generates structured threat reports in multiple formats:
    - JSON-LD (STIX 2.1 compatible)
    - ATT&CK Navigator layer JSON
    - Markdown summary
    """

    STIX_CONTEXT = "https://raw.githubusercontent.com/mitre/cti/master/stix-2.1/"

    def __init__(self, output_dir: str = "reports"):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)

    def generate_json_ld(
        self,
        mappings: List[Any],
        report_id: Optional[str] = None,
        title: str = "MITRE ATT&CK Auto-Mapper Report",
        description: str = "Automated threat intelligence report"
    ) -> Dict[str, Any]:
        """
        Generate a JSON-LD threat report compatible with STIX 2.1.

        Args:
            mappings: List of TechniqueMapping objects
            report_id: Unique report identifier
            title: Report title
            description: Report description

        Returns:
            JSON-LD dictionary
        """
        report_id = report_id or f"report--{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}"

        attack_patterns = []
        for mapping in mappings:
            attack_pattern = {
                "@context": self.STIX_CONTEXT,
                "@type": "AttackPattern",
                "id": f"attack-pattern--{mapping.technique_id}",
                "name": mapping.technique_name,
                "technique_id": mapping.technique_id,
                "tactic": mapping.tactic,
                "confidence": mapping.confidence,
                "kill_chain_phase": mapping.kill_chain_phase,
                "evidence": mapping.evidence,
                "diamond_model": mapping.diamond_model,
                "context_features": mapping.context_features,
            }
            attack_patterns.append(attack_pattern)

        report = {
            "@context": self.STIX_CONTEXT,
            "@type": "Report",
            "id": report_id,
            "title": title,
            "description": description,
            "created": datetime.now(timezone.utc).isoformat(),
            "modified": datetime.now(timezone.utc).isoformat(),
            "report_types": ["threat-actor", "attack-pattern"],
            "object_refs": [ap["id"] for ap in attack_patterns],
            "attack_patterns": attack_patterns,
            "summary": {
                "total_techniques": len(mappings),
                "unique_techniques": len(set(m.technique_id for m in mappings)),
                "tactics_observed": list(set(m.tactic for m in mappings)),
                "mean_confidence": round(
                    sum(m.confidence for m in mappings) / len(mappings), 3
                ) if mappings else 0,
                "kill_chain_coverage": list(set(m.kill_chain_phase for m in mappings)),
            }
        }

        return report

    def generate_navigator_layer(
        self,
        mappings: List[Any],
        layer_name: str = "Auto-Mapper Layer",
        domain: str = "enterprise"
    ) -> Dict[str, Any]:
        """
        Generate an ATT&CK Navigator layer JSON.

        Args:
            mappings: List of TechniqueMapping objects
            layer_name: Name for the Navigator layer
            domain: ATT&CK domain (enterprise, ics, mobile)

        Returns:
            Navigator layer JSON dictionary
        """
        techniques = []
        for mapping in mappings:
            # Navigator uses technique IDs without sub-technique dots for coloring
            base_tech = mapping.technique_id.split(".")[0] if "." in mapping.technique_id else mapping.technique_id

            techniques.append({
                "techniqueID": base_tech,
                "tactic": mapping.tactic,
                "score": round(mapping.confidence * 100),
                "comment": f"{mapping.technique_name} (confidence: {mapping.confidence})",
                "enabled": True,
                "metadata": [
                    {"name": "confidence", "value": mapping.confidence},
                    {"name": "evidence", "value": json.dumps(mapping.evidence)},
                    {"name": "diamond_adversary", "value": mapping.diamond_model.get("adversary", "unknown")},
                ],
                "showSubtechniques": True,
            })

        layer = {
            "name": layer_name,
            "versions": {
                "attack": "15",
                "navigator": "4.9.1",
                "layer": "4.5"
            },
            "domain": f"mitre-attack-{domain}",
            "description": f"Techniques identified by MITRE ATT&CK Auto-Mapper ({domain} domain)",
            "techniques": techniques,
            "gradient": {
                "colors": ["#ff6666", "#ffe766", "#8ec843"],
                "minValue": 0,
                "maxValue": 100
            },
            "legendItems": [
                {"label": "High Confidence (>0.8)", "color": "#8ec843"},
                {"label": "Medium Confidence (0.5-0.8)", "color": "#ffe766"},
                {"label": "Low Confidence (<0.5)", "color": "#ff6666"},
            ],
            "showTacticRowBackground": True,
            "tacticRowBackground": "#dddddd",
            "selectTechniquesAcrossTactics": True,
            "selectSubtechniquesWithParent": True,
        }

        return layer

    def generate_markdown(
        self,
        mappings: List[Any],
        title: str = "Threat Intelligence Report"
    ) -> str:
        """Generate a Markdown summary report."""
        lines = [
            f"# {title}",
            "",
            f"**Generated:** {datetime.now(timezone.utc).isoformat()}",
            "",
            "## Summary",
            f"- **Total Mappings:** {len(mappings)}",
            f"- **Unique Techniques:** {len(set(m.technique_id for m in mappings))}",
            f"- **Mean Confidence:** {round(sum(m.confidence for m in mappings) / len(mappings), 3) if mappings else 0}",
            "",
            "## Technique Mappings",
            "| Technique | Name | Tactic | Confidence | Kill Chain |",
            "|-----------|------|--------|------------|------------|",
        ]

        for mapping in mappings:
            lines.append(
                f"| {mapping.technique_id} | {mapping.technique_name} | "
                f"{mapping.tactic} | {mapping.confidence} | {mapping.kill_chain_phase} |"
            )

        lines.extend([
            "",
            "## Diamond Model Analysis",
            "| Technique | Adversary | Capability | Infrastructure | Victim |",
            "|-----------|-----------|------------|----------------|--------|",
        ])

        for mapping in mappings:
            dm = mapping.diamond_model
            lines.append(
                f"| {mapping.technique_id} | {dm.get('adversary', 'unknown')} | "
                f"{dm.get('capability', 'unknown')} | {dm.get('infrastructure', 'unknown')} | "
                f"{dm.get('victim', 'unknown')} |"
            )

        lines.extend([
            "",
            "---",
            "*Generated by MITRE ATT&CK Auto-Mapper v1.0.0*"
        ])

        return "\n".join(lines)

    def save_report(
        self,
        report: Dict[str, Any],
        filename: str,
        format: str = "json"
    ) -> Path:
        """Save a report to disk."""
        filepath = self.output_dir / f"{filename}.{format}"

        with open(filepath, "w") as f:
            if format == "json":
                json.dump(report, f, indent=2, default=str)
            elif format == "md":
                f.write(report)

        return filepath
