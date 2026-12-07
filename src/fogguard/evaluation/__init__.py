"""Honest evaluation, leakage auditing, open-set OOD scoring, and explainability."""

from fogguard.evaluation.audits import LeakageAuditReport, run_leakage_audits
from fogguard.evaluation.explain import (
    FeatureAttribution,
    explain_neural_integrated_gradients,
    explain_tabular_instance,
)
from fogguard.evaluation.metrics import (
    bootstrap_metric_ci,
    compute_classification_metrics,
    expected_calibration_error,
    fpr_at_target_recall,
    mcnemar_test,
)
from fogguard.evaluation.openset import (
    calibrate_ood_threshold,
    compute_energy_scores,
    compute_max_softmax_ood,
    evaluate_openset_rejection,
)

__all__ = [
    "FeatureAttribution",
    "LeakageAuditReport",
    "bootstrap_metric_ci",
    "calibrate_ood_threshold",
    "compute_classification_metrics",
    "compute_energy_scores",
    "compute_max_softmax_ood",
    "evaluate_openset_rejection",
    "expected_calibration_error",
    "explain_neural_integrated_gradients",
    "explain_tabular_instance",
    "fpr_at_target_recall",
    "mcnemar_test",
    "run_leakage_audits",
]
