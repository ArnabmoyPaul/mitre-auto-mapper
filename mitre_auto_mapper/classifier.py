"""
Technique Classifier Module
Maps parsed commands to MITRE ATT&CK techniques with confidence scoring.
Uses hybrid regex + ML classification with active learning support.

Paper DNA:
- Paper #2 (ATT&CK Survey): Validation methodology, Diamond Model integration
- Paper #3 (I3TM): Context-aware keyword-based detection
- Paper #10 (ATT&CK Applications): Attack scenario generation for rare techniques
"""

import json
import yaml
import re
from typing import Dict, List, Optional, Tuple, Any
from dataclasses import dataclass
from pathlib import Path
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction import DictVectorizer
from sklearn.calibration import CalibratedClassifierCV
import joblib


@dataclass
class TechniqueMapping:
    """Result of a technique mapping with confidence and metadata."""
    technique_id: str
    technique_name: str
    tactic: str
    confidence: float
    evidence: Dict[str, Any]
    diamond_model: Dict[str, str]
    kill_chain_phase: str
    context_features: Dict[str, Any]


class TechniqueClassifier:
    """
    Hybrid classifier for MITRE ATT&CK technique mapping.

    Uses a two-stage approach:
    1. Regex-based fast matching for common patterns
    2. ML-based classification for ambiguous cases
    """

    # Kill Chain to ATT&CK tactic mapping (Paper #2)
    KILL_CHAIN_MAP = {
        "reconnaissance": "Reconnaissance",
        "weaponization": "Resource Development",
        "delivery": "Initial Access",
        "exploitation": "Execution",
        "installation": "Persistence",
        "c2": "Command and Control",
        "actions_on_objectives": "Impact",
    }

    def __init__(self, mappings_dir: str = "mappings", domain: str = "enterprise"):
        self.mappings_dir = Path(mappings_dir)
        self.domain = domain
        self.techniques: Dict[str, Dict] = {}
        self.regex_patterns: Dict[str, List[re.Pattern]] = {}
        self.ml_model = None
        self.vectorizer = None
        self._load_mappings()
        self._compile_regex_patterns()

    def _load_mappings(self):
        """Load technique definitions from YAML/JSON files."""
        mapping_file = self.mappings_dir / f"{self.domain}_techniques.yaml"
        if mapping_file.exists():
            with open(mapping_file, "r") as f:
                data = yaml.safe_load(f)
                self.techniques = data.get("techniques", {})

    def _compile_regex_patterns(self):
        """Compile regex patterns for each technique."""
        for tech_id, tech_data in self.techniques.items():
            patterns = tech_data.get("patterns", [])
            self.regex_patterns[tech_id] = [
                re.compile(p, re.IGNORECASE) for p in patterns
            ]

    def classify(self, parsed_command) -> List[TechniqueMapping]:
        """
        Classify a parsed command into MITRE ATT&CK techniques.

        Args:
            parsed_command: ParsedCommand from CommandParser

        Returns:
            List of TechniqueMapping with confidence scores
        """
        candidates = []

        # Stage 1: Regex-based fast matching
        regex_matches = self._regex_classify(parsed_command)

        # Stage 2: ML-based classification for ambiguous cases
        if len(regex_matches) == 0 or len(regex_matches) > 3:
            ml_matches = self._ml_classify(parsed_command)
            candidates = self._merge_candidates(regex_matches, ml_matches)
        else:
            candidates = regex_matches

        # Sort by confidence
        candidates.sort(key=lambda x: x.confidence, reverse=True)

        return candidates[:5]  # Return top-5

    def _regex_classify(self, parsed_command) -> List[TechniqueMapping]:
        """Regex-based classification using technique patterns."""
        matches = []
        command = parsed_command.raw_command
        features = parsed_command.features

        for tech_id, patterns in self.regex_patterns.items():
            tech_data = self.techniques[tech_id]
            score = 0.0
            matched_patterns = []

            for pattern in patterns:
                if pattern.search(command):
                    score += 1.0
                    matched_patterns.append(pattern.pattern)

            if score > 0:
                # Context-aware scoring (Paper #3 - I3TM extension)
                context_multiplier = self._compute_context_multiplier(
                    tech_id, features
                )
                confidence = min(0.99, (score / len(patterns)) * context_multiplier)

                mapping = TechniqueMapping(
                    technique_id=tech_id,
                    technique_name=tech_data["name"],
                    tactic=tech_data["tactic"],
                    confidence=round(confidence, 3),
                    evidence={
                        "matched_patterns": matched_patterns,
                        "command": command,
                        "context": parsed_command.context,
                    },
                    diamond_model=self._build_diamond_model(
                        tech_id, parsed_command
                    ),
                    kill_chain_phase=self._map_to_kill_chain(tech_data["tactic"]),
                    context_features=features
                )
                matches.append(mapping)

        return matches

    def _ml_classify(self, parsed_command) -> List[TechniqueMapping]:
        """ML-based classification for ambiguous cases."""
        if self.ml_model is None:
            return []

        features = parsed_command.features
        feature_vector = self.vectorizer.transform([features])

        probabilities = self.ml_model.predict_proba(feature_vector)[0]
        top_indices = np.argsort(probabilities)[::-1][:5]

        matches = []
        tech_ids = list(self.techniques.keys())

        for idx in top_indices:
            if probabilities[idx] > 0.1:  # Threshold
                tech_id = tech_ids[idx]
                tech_data = self.techniques[tech_id]

                mapping = TechniqueMapping(
                    technique_id=tech_id,
                    technique_name=tech_data["name"],
                    tactic=tech_data["tactic"],
                    confidence=round(float(probabilities[idx]), 3),
                    evidence={
                        "classifier": "ml",
                        "command": parsed_command.raw_command,
                        "context": parsed_command.context,
                    },
                    diamond_model=self._build_diamond_model(
                        tech_id, parsed_command
                    ),
                    kill_chain_phase=self._map_to_kill_chain(tech_data["tactic"]),
                    context_features=features
                )
                matches.append(mapping)

        return matches

    def _compute_context_multiplier(self, tech_id: str, features: Dict) -> float:
        """
        Compute context multiplier for confidence adjustment.

        Paper DNA from I3TM (#3): Context changes technique mapping.
        Example: wget in /tmp vs /etc/cron.d maps to different techniques.
        """
        multiplier = 1.0

        # Persistence techniques boost confidence in system directories
        if tech_id in ["T1053.003", "T1543.002", "T1547.001"]:
            if features.get("is_system_dir") or features.get("paths_in_system_dir") > 0:
                multiplier += 0.3
            if features.get("is_cron_dir") or features.get("paths_in_cron") > 0:
                multiplier += 0.4
            if features.get("is_init_dir") or features.get("paths_in_init") > 0:
                multiplier += 0.4

        # Ingress Tool Transfer boost with executable downloads
        if tech_id == "T1105":
            if features.get("has_executable_download"):
                multiplier += 0.2
            if features.get("has_url"):
                multiplier += 0.1

        # Privilege Escalation boost when run as root
        if tech_id in ["T1068", "T1548.003", "T1574.010"]:
            if features.get("is_root"):
                multiplier += 0.25

        # Defense Evasion in web directories
        if tech_id in ["T1070", "T1222", "T1564"]:
            if features.get("is_web_dir") or features.get("paths_in_web_dir") > 0:
                multiplier += 0.2

        # ICS/IoT specific boosts
        if tech_id.startswith("T08"):  # ICS techniques
            iot_kw = features.get("iot_keywords", {})
            if any(v > 0 for v in iot_kw.values()):
                multiplier += 0.3

        return min(multiplier, 2.0)

    def _build_diamond_model(
        self, tech_id: str, parsed_command
    ) -> Dict[str, str]:
        """
        Build Diamond Model metadata (Paper #2).

        Maps ATT&CK technique to Diamond Model features:
        - Adversary: Unknown (to be filled by analyst)
        - Capability: The ATT&CK technique
        - Infrastructure: URLs, IPs extracted from command
        - Victim: Target system context
        """
        return {
            "adversary": "unknown",
            "capability": tech_id,
            "infrastructure": ", ".join(
                parsed_command.urls + parsed_command.ip_addresses
            ) or "local",
            "victim": parsed_command.context.get("hostname", "unknown"),
        }

    def _map_to_kill_chain(self, tactic: str) -> str:
        """Map ATT&CK tactic to Kill Chain phase (Paper #2)."""
        tactic_lower = tactic.lower().replace(" ", "_")
        for phase, mapped_tactic in self.KILL_CHAIN_MAP.items():
            if tactic.lower() == mapped_tactic.lower():
                return phase
        return "unknown"

    def _merge_candidates(
        self,
        regex_matches: List[TechniqueMapping],
        ml_matches: List[TechniqueMapping]
    ) -> List[TechniqueMapping]:
        """Merge and deduplicate candidates from both classifiers."""
        seen = set()
        merged = []

        for match in regex_matches + ml_matches:
            if match.technique_id not in seen:
                seen.add(match.technique_id)
                merged.append(match)
            else:
                # Boost confidence if both classifiers agree
                for existing in merged:
                    if existing.technique_id == match.technique_id:
                        existing.confidence = min(
                            0.99,
                            existing.confidence + (match.confidence * 0.2)
                        )

        return merged

    def train(self, training_data: List[Tuple[Dict, str]]):
        """
        Train the ML classifier on labeled data.

        Args:
            training_data: List of (features_dict, technique_id) tuples
        """
        if not training_data:
            return

        X, y = zip(*training_data)
        self.vectorizer = DictVectorizer(sparse=True)
        X_vec = self.vectorizer.fit_transform(X)

        base_clf = RandomForestClassifier(
            n_estimators=200,
            max_depth=20,
            class_weight="balanced",
            random_state=42,
            n_jobs=-1
        )
        self.ml_model = CalibratedClassifierCV(base_clf, cv=5)
        self.ml_model.fit(X_vec, y)

    def save_model(self, path: str):
        """Save trained model to disk."""
        joblib.dump({
            "model": self.ml_model,
            "vectorizer": self.vectorizer,
            "techniques": self.techniques
        }, path)

    def load_model(self, path: str):
        """Load trained model from disk."""
        data = joblib.load(path)
        self.ml_model = data["model"]
        self.vectorizer = data["vectorizer"]
        self.techniques = data["techniques"]
        self._compile_regex_patterns()
