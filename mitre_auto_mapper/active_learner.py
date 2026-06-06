"""
Active Learning Module
Implements confidence-based feedback loop where manual corrections improve the classifier.

Unique angle: Human-in-the-loop feedback that continuously retrains the model
on corrected mappings, with uncertainty sampling for efficient learning.
"""

import json
from typing import Dict, List, Optional, Any, Tuple
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction import DictVectorizer
import joblib


@dataclass
class FeedbackEntry:
    """Single feedback entry from human analyst."""
    command: str
    context: Dict[str, Any]
    predicted_technique: str
    predicted_confidence: float
    human_correction: str
    analyst_id: str
    timestamp: str
    notes: str = ""


class ActiveLearner:
    """
    Active Learning system for continuous classifier improvement.

    Features:
    - Uncertainty sampling: Prioritizes low-confidence predictions for review
    - Feedback storage: Persistent storage of human corrections
    - Incremental retraining: Updates model without full retraining
    - Confidence calibration: Adjusts confidence scores based on feedback history
    """

    def __init__(
        self,
        classifier,
        feedback_db_path: str = "data/feedback_db.json",
        confidence_threshold: float = 0.75,
        min_feedback_before_retrain: int = 10
    ):
        self.classifier = classifier
        self.feedback_db_path = Path(feedback_db_path)
        self.feedback_db_path.parent.mkdir(parents=True, exist_ok=True)
        self.confidence_threshold = confidence_threshold
        self.min_feedback_before_retrain = min_feedback_before_retrain
        self.feedback_history: List[FeedbackEntry] = []
        self.correction_stats: Dict[str, Dict] = {}
        self._load_feedback()

    def should_request_feedback(
        self,
        technique_mapping
    ) -> bool:
        """
        Determine if a prediction should be sent for human review.

        Uses uncertainty sampling: requests feedback for predictions
        where confidence is below threshold or where historical accuracy
        for the technique is low.
        """
        tech_id = technique_mapping.technique_id
        confidence = technique_mapping.confidence

        # Low confidence trigger
        if confidence < self.confidence_threshold:
            return True

        # Historical accuracy trigger
        stats = self.correction_stats.get(tech_id, {})
        if stats:
            accuracy = stats.get("accuracy", 1.0)
            if accuracy < 0.8 and confidence < 0.9:
                return True

        # Random exploration (5% chance for high-confidence predictions)
        if confidence >= self.confidence_threshold and np.random.random() < 0.05:
            return True

        return False

    def add_feedback(
        self,
        command: str,
        context: Dict[str, Any],
        predicted_technique: str,
        predicted_confidence: float,
        human_correction: str,
        analyst_id: str = "anonymous",
        notes: str = ""
    ) -> FeedbackEntry:
        """
        Add human feedback for a prediction.

        Args:
            command: The original command
            context: Execution context
            predicted_technique: Technique ID predicted by classifier
            predicted_confidence: Confidence score of prediction
            human_correction: Correct technique ID from analyst
            analyst_id: Identifier for the analyst
            notes: Optional notes

        Returns:
            FeedbackEntry object
        """
        entry = FeedbackEntry(
            command=command,
            context=context,
            predicted_technique=predicted_technique,
            predicted_confidence=predicted_confidence,
            human_correction=human_correction,
            analyst_id=analyst_id,
            timestamp=datetime.now(timezone.utc).isoformat(),
            notes=notes
        )

        self.feedback_history.append(entry)
        self._update_correction_stats(entry)
        self._save_feedback()

        # Trigger retraining if enough feedback accumulated
        if len(self.feedback_history) >= self.min_feedback_before_retrain:
            if len(self.feedback_history) % self.min_feedback_before_retrain == 0:
                self._retrain_classifier()

        return entry

    def _update_correction_stats(self, entry: FeedbackEntry):
        """Update per-technique correction statistics."""
        tech_id = entry.predicted_technique

        if tech_id not in self.correction_stats:
            self.correction_stats[tech_id] = {
                "total_predictions": 0,
                "correct_predictions": 0,
                "accuracy": 1.0,
                "common_corrections": {},
            }

        stats = self.correction_stats[tech_id]
        stats["total_predictions"] += 1

        if entry.predicted_technique == entry.human_correction:
            stats["correct_predictions"] += 1
        else:
            correction = entry.human_correction
            stats["common_corrections"][correction] = (
                stats["common_corrections"].get(correction, 0) + 1
            )

        stats["accuracy"] = (
            stats["correct_predictions"] / stats["total_predictions"]
        )

    def get_uncertainty_samples(
        self,
        n_samples: int = 10
    ) -> List[Dict]:
        """
        Get the most uncertain predictions for human review.

        Prioritizes:
        1. Low confidence predictions
        2. Techniques with low historical accuracy
        3. Techniques with high correction variance

        Returns:
            List of prediction dicts to review
        """
        # This would be called with a batch of predictions from the classifier
        # For now, return feedback history sorted by confidence
        sorted_feedback = sorted(
            self.feedback_history,
            key=lambda x: x.predicted_confidence
        )

        return [
            {
                "command": f.command,
                "predicted": f.predicted_technique,
                "confidence": f.predicted_confidence,
                "correction": f.human_correction,
            }
            for f in sorted_feedback[:n_samples]
        ]

    def get_correction_summary(self) -> Dict[str, Any]:
        """Get summary of corrections and model improvement."""
        total_feedback = len(self.feedback_history)
        correct = sum(
            1 for f in self.feedback_history
            if f.predicted_technique == f.human_correction
        )

        # Most commonly confused technique pairs
        confusion_pairs = {}
        for f in self.feedback_history:
            if f.predicted_technique != f.human_correction:
                pair = (f.predicted_technique, f.human_correction)
                confusion_pairs[pair] = confusion_pairs.get(pair, 0) + 1

        top_confusions = sorted(
            confusion_pairs.items(),
            key=lambda x: x[1],
            reverse=True
        )[:10]

        return {
            "total_feedback": total_feedback,
            "overall_accuracy": correct / total_feedback if total_feedback > 0 else 0,
            "technique_stats": self.correction_stats,
            "top_confusions": [
                {"predicted": p, "corrected_to": c, "count": n}
                for (p, c), n in top_confusions
            ],
            "retraining_history": getattr(self, "retraining_history", []),
        }

    def _retrain_classifier(self):
        """Retrain classifier with feedback data."""
        print(f"Retraining classifier with {len(self.feedback_history)} feedback entries...")

        # Build training data from feedback
        training_data = []
        for entry in self.feedback_history:
            # Parse command to get features
            from .parser import CommandParser
            parser = CommandParser()
            parsed = parser.parse(entry.command, entry.context)

            training_data.append((parsed.features, entry.human_correction))

        # Retrain
        self.classifier.train(training_data)

        # Record retraining event
        if not hasattr(self, "retraining_history"):
            self.retraining_history = []

        self.retraining_history.append({
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "num_samples": len(training_data),
            "accuracy_before": self.get_correction_summary()["overall_accuracy"],
        })

        print("Retraining complete.")

    def calibrate_confidence(
        self,
        technique_id: str,
        raw_confidence: float
    ) -> float:
        """
        Calibrate confidence score based on historical accuracy.

        If a technique historically has low accuracy, reduce its
        confidence score to reflect true uncertainty.
        """
        stats = self.correction_stats.get(technique_id, {})
        if not stats or stats["total_predictions"] < 5:
            return raw_confidence

        historical_accuracy = stats["accuracy"]

        # Bayesian calibration: blend raw confidence with historical accuracy
        # Weight historical accuracy more as we get more samples
        n = stats["total_predictions"]
        weight = min(n / 50, 0.5)  # Max 50% weight to historical accuracy

        calibrated = (1 - weight) * raw_confidence + weight * historical_accuracy
        return round(calibrated, 3)

    def _save_feedback(self):
        """Save feedback history to disk."""
        data = {
            "feedback": [
                {
                    "command": f.command,
                    "context": f.context,
                    "predicted_technique": f.predicted_technique,
                    "predicted_confidence": f.predicted_confidence,
                    "human_correction": f.human_correction,
                    "analyst_id": f.analyst_id,
                    "timestamp": f.timestamp,
                    "notes": f.notes,
                }
                for f in self.feedback_history
            ],
            "correction_stats": self.correction_stats,
        }

        with open(self.feedback_db_path, "w") as f:
            json.dump(data, f, indent=2, default=str)

    def _load_feedback(self):
        """Load feedback history from disk."""
        if not self.feedback_db_path.exists():
            return

        with open(self.feedback_db_path, "r") as f:
            data = json.load(f)

        for entry in data.get("feedback", []):
            self.feedback_history.append(FeedbackEntry(**entry))

        self.correction_stats = data.get("correction_stats", {})

    def export_feedback_for_review(self, output_path: str) -> Path:
        """Export feedback data for analyst review."""
        output = Path(output_path)

        review_data = {
            "summary": self.get_correction_summary(),
            "pending_review": self.get_uncertainty_samples(n_samples=20),
            "all_feedback": [
                {
                    "command": f.command,
                    "predicted": f.predicted_technique,
                    "corrected_to": f.human_correction,
                    "confidence": f.predicted_confidence,
                    "timestamp": f.timestamp,
                }
                for f in self.feedback_history
            ],
        }

        with open(output, "w") as f:
            json.dump(review_data, f, indent=2)

        return output
