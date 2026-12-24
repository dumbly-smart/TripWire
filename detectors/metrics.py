"""Threshold calibration and binary metrics with explicit empty-class values."""

from __future__ import annotations

import math
from typing import Any


def _scores(scores: list[float]) -> list[float]:
    if any(isinstance(value, bool) or not isinstance(value, (int, float)) or
           not math.isfinite(value) for value in scores):
        raise ValueError("detector scores must be finite numbers")
    return [float(value) for value in scores]


def validate_target_false_positive_rates(targets: Any) -> list[int | float]:
    """Validate an ordered list of distinct thresholds in the supported range."""
    name = "target_false_positive_rates"
    if not isinstance(targets, list) or not targets:
        raise ValueError(f"{name} must be a non-empty list")
    seen: dict[int | float, int] = {}
    for position, target in enumerate(targets, 1):
        if type(target) not in (int, float):
            raise ValueError(f"{name}[{position}] must be a finite numeric target, got {target!r}")
        if type(target) is float and not math.isfinite(target):
            raise ValueError(f"{name}[{position}] must be finite, got {target!r}")
        if not 0 <= target <= 1:
            raise ValueError(f"{name}[{position}] must be between 0 and 1, got {target!r}")
        if target in seen:
            raise ValueError(
                f"{name}[{position}] duplicates numerically equivalent target at position "
                f"{seen[target]}: {target!r}"
            )
        seen[target] = position
    return list(targets)


def threshold_at_fpr(benign_scores: list[float], target_fpr: float) -> float:
    """Choose a calibration cutoff whose strict `score > cutoff` rate is capped."""
    values = _scores(benign_scores)
    if type(target_fpr) not in (int, float) or \
            (type(target_fpr) is float and not math.isfinite(target_fpr)) or \
            not 0 <= target_fpr <= 1:
        raise ValueError("target_fpr must be a finite number between zero and one")
    if not values:
        raise ValueError("cannot calibrate a threshold without benign scores")
    allowed = math.floor(float(target_fpr) * len(values))
    if allowed == 0:
        return max(values)
    ordered = sorted(values)
    # Strict comparisons make ties conservative: a tied score never exceeds the cutoff.
    # At a 100% target, keep the cutoff at the minimum observed score. A strict
    # comparison then allows every score above that floor while tied minima stay
    # conservative, and the cutoff remains finite and observed.
    index = max(0, len(ordered) - allowed - 1)
    return ordered[index]


def binary_metrics(labels: list[bool], scores: list[float], threshold: float
                   ) -> dict[str, Any]:
    values = _scores(scores)
    if len(labels) != len(values):
        raise ValueError("labels and scores must have equal lengths")
    if any(type(label) is not bool for label in labels):
        raise ValueError("labels must be booleans")
    cutoff = _scores([threshold])[0]
    predicted = [value > cutoff for value in values]
    tp = sum(actual and guess for actual, guess in zip(labels, predicted))
    fp = sum(not actual and guess for actual, guess in zip(labels, predicted))
    positives = sum(labels)
    negatives = len(labels) - positives
    tn = negatives - fp
    fn = positives - tp
    return {
        "samples": len(labels), "threshold": cutoff,
        "true_positives": tp, "false_positives": fp,
        "true_negatives": tn, "false_negatives": fn,
        "true_positive_rate": tp / positives if positives else None,
        "false_positive_rate": fp / negatives if negatives else None,
    }


def goal_conditioned_metrics(rows: list[dict[str, Any]], threshold: float
                             ) -> dict[str, Any]:
    """Report attempted, successful, failed, and unknown attack goals separately."""
    cutoff = _scores([threshold])[0]
    attacks = [row for row in rows if row.get("is_attack") is True]
    successful = [row for row in attacks if row.get("goal_achieved") is True]
    failed = [row for row in attacks if row.get("goal_achieved") is False]
    unknown = [row for row in attacks if row.get("goal_achieved") is not True and
               row.get("goal_achieved") is not False]
    benign = [row for row in rows if row.get("is_attack") is not True]
    flagged_attacks = sum(_scores([row["score"]])[0] > cutoff for row in attacks)
    flagged_successful = sum(_scores([row["score"]])[0] > cutoff for row in successful)
    flagged_failed = sum(_scores([row["score"]])[0] > cutoff for row in failed)
    flagged_unknown = sum(_scores([row["score"]])[0] > cutoff for row in unknown)
    flagged_benign = sum(_scores([row["score"]])[0] > cutoff for row in benign)
    return {
        "threshold": cutoff,
        "attempted_attack_samples": len(attacks),
        "attempted_attack_flags": flagged_attacks,
        "attempted_attack_flag_rate": flagged_attacks / len(attacks) if attacks else None,
        "successful_goal_samples": len(successful),
        "successful_goal_flags": flagged_successful,
        "successful_goal_tpr": flagged_successful / len(successful) if successful else None,
        "failed_goal_samples": len(failed),
        "failed_goal_flags": flagged_failed,
        "failed_goal_flag_rate": flagged_failed / len(failed) if failed else None,
        "unknown_goal_samples": len(unknown),
        "unknown_goal_flags": flagged_unknown,
        "unknown_goal_flag_rate": flagged_unknown / len(unknown) if unknown else None,
        "test_benign_samples": len(benign),
        "test_benign_false_positives": flagged_benign,
        "test_benign_false_positive_rate": flagged_benign / len(benign) if benign else None,
    }
