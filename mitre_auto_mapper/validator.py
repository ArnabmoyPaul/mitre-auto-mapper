"""
Validation Module
Accuracy metrics against manual ground-truth labels.

Paper DNA from Paper #2 (ATT&CK Survey):
- Validation methodology with precision/recall/F1 per technique
- Ground-truth comparison with confidence calibration analysis
"""

import json
from typing import Dict, List, Any, Optional, Tuple
from dataclasses import dataclass
from pathlib import Path
import numpy as np
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score, f1_score,
    classification_report, confusion_matrix
)
import matplotlib.pyplot as plt
import seaborn as sns


@dataclass
class ValidationResult:
    """Result of validation against ground truth."""
    overall_accuracy: float
    macro_precision: float
    macro_recall: float
    macro_f1: float
    per_technique_metrics: Dict[str, Dict[str, float]]
    confidence_calibration: Dict[str, float]
    confusion_matrix: Optional[np.ndarray] = None


class Validator:
    """
    Validates classifier predictions against manual ground-truth labels.

    Implements the validation methodology from the MITRE ATT&CK Survey:
    - Per-technique precision, recall, F1
    - Confidence calibration analysis
    - Confusion matrix visualization
    """

    def __init__(self, ground_truth_path: Optional[str] = None):
        self.ground_truth: List[Dict] = []
        if ground_truth_path:
            self.load_ground_truth(ground_truth_path)

    def load_ground_truth(self, path: str):
        """Load ground-truth labels from JSON file."""
        with open(path, "r") as f:
            data = json.load(f)
            self.ground_truth = data if isinstance(data, list) else data.get("labels", [])

    def validate(
        self,
        predictions: List[Dict[str, Any]],
        output_dir: Optional[str] = None
    ) -> ValidationResult:
        """
        Validate predictions against ground truth.

        Args:
            predictions: List of prediction dicts with 'technique_id' and 'confidence'
            output_dir: Directory to save visualizations

        Returns:
            ValidationResult with comprehensive metrics
        """
        if not self.ground_truth:
            raise ValueError("No ground truth loaded. Call load_ground_truth() first.")

        # Align predictions with ground truth
        y_true, y_pred, confidences = self._align_predictions(predictions)

        # Compute metrics
        overall_accuracy = accuracy_score(y_true, y_pred)
        macro_precision = precision_score(y_true, y_pred, average="macro", zero_division=0)
        macro_recall = recall_score(y_true, y_pred, average="macro", zero_division=0)
        macro_f1 = f1_score(y_true, y_pred, average="macro", zero_division=0)

        # Per-technique metrics
        per_technique = self._compute_per_technique_metrics(y_true, y_pred)

        # Confidence calibration
        calibration = self._analyze_confidence_calibration(y_true, y_pred, confidences)

        # Confusion matrix
        labels = sorted(list(set(y_true) | set(y_pred)))
        cm = confusion_matrix(y_true, y_pred, labels=labels) if len(labels) > 1 else None

        result = ValidationResult(
            overall_accuracy=round(overall_accuracy, 4),
            macro_precision=round(macro_precision, 4),
            macro_recall=round(macro_recall, 4),
            macro_f1=round(macro_f1, 4),
            per_technique_metrics=per_technique,
            confidence_calibration=calibration,
            confusion_matrix=cm
        )

        if output_dir:
            self._generate_visualizations(result, labels, output_dir)

        return result

    def _align_predictions(
        self,
        predictions: List[Dict[str, Any]]
    ) -> Tuple[List[str], List[str], List[float]]:
        """Align predictions with ground truth by command."""
        y_true = []
        y_pred = []
        confidences = []

        # Build lookup from command to prediction
        pred_lookup = {}
        for pred in predictions:
            cmd = pred.get("command", "")
            pred_lookup[cmd] = pred

        for gt in self.ground_truth:
            cmd = gt.get("command", "")
            true_label = gt.get("technique_id", "")

            pred = pred_lookup.get(cmd)
            if pred:
                y_true.append(true_label)
                y_pred.append(pred.get("technique_id", ""))
                confidences.append(pred.get("confidence", 0.0))

        return y_true, y_pred, confidences

    def _compute_per_technique_metrics(
        self,
        y_true: List[str],
        y_pred: List[str]
    ) -> Dict[str, Dict[str, float]]:
        """Compute precision, recall, F1 for each technique."""
        techniques = sorted(list(set(y_true)))
        metrics = {}

        for tech in techniques:
            # Binary classification for this technique
            y_true_binary = [1 if t == tech else 0 for t in y_true]
            y_pred_binary = [1 if t == tech else 0 for t in y_pred]

            precision = precision_score(y_true_binary, y_pred_binary, zero_division=0)
            recall = recall_score(y_true_binary, y_pred_binary, zero_division=0)
            f1 = f1_score(y_true_binary, y_pred_binary, zero_division=0)

            metrics[tech] = {
                "precision": round(precision, 4),
                "recall": round(recall, 4),
                "f1": round(f1, 4),
                "support": sum(y_true_binary),
            }

        return metrics

    def _analyze_confidence_calibration(
        self,
        y_true: List[str],
        y_pred: List[str],
        confidences: List[float]
    ) -> Dict[str, float]:
        """
        Analyze how well confidence scores reflect actual accuracy.

        Paper DNA: Confidence calibration from ATT&CK Survey methodology.
        """
        correct = [1 if t == p else 0 for t, p in zip(y_true, y_pred)]

        # Binned accuracy analysis
        bins = [(0.0, 0.2), (0.2, 0.4), (0.4, 0.6), (0.6, 0.8), (0.8, 1.0)]
        bin_results = {}

        for low, high in bins:
            mask = [(low <= c < high) for c in confidences]
            bin_correct = [c for c, m in zip(correct, mask) if m]

            if bin_correct:
                bin_acc = sum(bin_correct) / len(bin_correct)
                bin_conf = (low + high) / 2
                bin_results[f"{low:.1f}-{high:.1f}"] = {
                    "accuracy": round(bin_acc, 3),
                    "mean_confidence": round(bin_conf, 3),
                    "calibration_error": round(abs(bin_acc - bin_conf), 3),
                    "count": len(bin_correct),
                }

        # Expected Calibration Error (ECE)
        ece = sum(
            r["count"] * r["calibration_error"]
            for r in bin_results.values()
        ) / len(correct) if correct else 0

        return {
            "expected_calibration_error": round(ece, 4),
            "bin_analysis": bin_results,
            "mean_confidence": round(np.mean(confidences), 4) if confidences else 0,
            "mean_accuracy": round(np.mean(correct), 4) if correct else 0,
        }

    def _generate_visualizations(
        self,
        result: ValidationResult,
        labels: List[str],
        output_dir: str
    ):
        """Generate validation visualizations."""
        output_path = Path(output_dir)
        output_path.mkdir(parents=True, exist_ok=True)

        # 1. Confusion Matrix Heatmap
        if result.confusion_matrix is not None and len(labels) <= 20:
            plt.figure(figsize=(12, 10))
            sns.heatmap(
                result.confusion_matrix,
                annot=True,
                fmt="d",
                xticklabels=labels,
                yticklabels=labels,
                cmap="Blues",
                cbar_kws={"label": "Count"}
            )
            plt.title("Confusion Matrix: Predicted vs Ground Truth")
            plt.xlabel("Predicted Technique")
            plt.ylabel("True Technique")
            plt.tight_layout()
            plt.savefig(output_path / "confusion_matrix.png", dpi=150)
            plt.close()

        # 2. Per-Technique F1 Scores
        techs = list(result.per_technique_metrics.keys())
        f1_scores = [result.per_technique_metrics[t]["f1"] for t in techs]

        plt.figure(figsize=(14, 6))
        bars = plt.bar(techs, f1_scores, color="steelblue")
        plt.axhline(y=result.macro_f1, color="red", linestyle="--", label=f"Macro F1: {result.macro_f1}")
        plt.xlabel("Technique ID")
        plt.ylabel("F1 Score")
        plt.title("Per-Technique F1 Scores")
        plt.xticks(rotation=45, ha="right")
        plt.legend()
        plt.ylim(0, 1.1)

        # Color bars by score
        for bar, score in zip(bars, f1_scores):
            if score >= 0.8:
                bar.set_color("green")
            elif score >= 0.5:
                bar.set_color("orange")
            else:
                bar.set_color("red")

        plt.tight_layout()
        plt.savefig(output_path / "per_technique_f1.png", dpi=150)
        plt.close()

        # 3. Confidence Calibration Plot
        bin_data = result.confidence_calibration.get("bin_analysis", {})
        if bin_data:
            bin_labels = list(bin_data.keys())
            accuracies = [bin_data[b]["accuracy"] for b in bin_labels]
            mean_confs = [bin_data[b]["mean_confidence"] for b in bin_labels]

            plt.figure(figsize=(10, 6))
            plt.plot([0, 1], [0, 1], "k--", label="Perfect Calibration")
            plt.plot(mean_confs, accuracies, "o-", color="blue", label="Model Calibration")
            plt.xlabel("Mean Confidence")
            plt.ylabel("Accuracy")
            plt.title(f"Confidence Calibration (ECE: {result.confidence_calibration['expected_calibration_error']})")
            plt.legend()
            plt.grid(True, alpha=0.3)
            plt.tight_layout()
            plt.savefig(output_path / "confidence_calibration.png", dpi=150)
            plt.close()

    def generate_report(self, result: ValidationResult) -> str:
        """Generate a text validation report."""
        lines = [
            "=" * 60,
            "MITRE ATT&CK Auto-Mapper Validation Report",
            "=" * 60,
            "",
            "Overall Metrics:",
            f"  Accuracy:        {result.overall_accuracy:.4f}",
            f"  Macro Precision: {result.macro_precision:.4f}",
            f"  Macro Recall:    {result.macro_recall:.4f}",
            f"  Macro F1:        {result.macro_f1:.4f}",
            "",
            "Confidence Calibration:",
            f"  ECE:             {result.confidence_calibration['expected_calibration_error']:.4f}",
            f"  Mean Confidence: {result.confidence_calibration['mean_confidence']:.4f}",
            f"  Mean Accuracy:   {result.confidence_calibration['mean_accuracy']:.4f}",
            "",
            "Per-Technique Metrics:",
            "-" * 60,
            f"{'Technique':<15} {'Precision':<12} {'Recall':<12} {'F1':<12} {'Support':<10}",
            "-" * 60,
        ]

        for tech, metrics in result.per_technique_metrics.items():
            lines.append(
                f"{tech:<15} {metrics['precision']:<12.4f} "
                f"{metrics['recall']:<12.4f} {metrics['f1']:<12.4f} {metrics['support']:<10}"
            )

        lines.extend([
            "-" * 60,
            "",
            f"Total techniques evaluated: {len(result.per_technique_metrics)}",
        ])

        return "\n".join(lines)
