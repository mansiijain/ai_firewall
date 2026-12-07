# EDGEIIOT — Paper-Faithful vs Honest Evaluation Report

- **Data origin**: `synthetic / pending real data` (synthetic=True)
- **Paper-faithful cross-split duplicates**: 0
- **Honest cross-split duplicates**: 0
- **Accuracy gap (paper_faithful - honest)**: +0.0084
- **Macro-F1 gap (paper_faithful - honest)**: +0.0926
- **McNemar (DCNNBiLSTM vs +Attn)**: `{'n01': 62, 'n10': 66, 'statistic': 0.070312, 'p_value': 0.79088232}`
- **Open-set LOAO Energy Eval**: `{'method': 'energy', 'threshold': -2.50963, 'auroc': 0.914402, 'ood_detection_rate_at_95_id': 0.025, 'id_false_reject_rate': 0.058687, 'n_id': 1295, 'n_ood': 40, 'held_out_attack_class': 'XSS'}`

| Run | Mode | Acc (mean±std) | Macro-F1 (mean±std) | MCC (mean±std) | PR-AUC | ROC-AUC | FPR@95 | ECE | Audit Passed |
|---|---|---|---|---|---|---|---|---|---|
| paper_faithful:dcnn_bilstm | paper_faithful | 0.7928±0.0292 | 0.7618±0.0453 | 0.7751±0.0313 | 0.8307 | 0.9885 | 0.0065 | 0.0610 | False |
| honest:dcnn_bilstm | honest | 0.7844±0.0463 | 0.6693±0.0408 | 0.6924±0.0462 | 0.7201 | 0.9845 | 0.0617 | 0.0619 | True |
| honest:dcnn_bilstm_attn | honest | 0.7675±0.0411 | 0.6896±0.0209 | 0.6811±0.0378 | 0.7265 | 0.9839 | 0.0477 | 0.0443 | True |
| honest:dnn | honest | 0.7771±0.0175 | 0.6673±0.0295 | 0.6788±0.0211 | 0.7033 | 0.9815 | 0.0992 | 0.0420 | True |
| honest:cnn | honest | 0.7874±0.0297 | 0.6940±0.0152 | 0.7006±0.0301 | 0.7422 | 0.9857 | 0.0516 | 0.0367 | True |
| honest:ae | honest | 0.7730±0.0158 | 0.6774±0.0308 | 0.6739±0.0167 | 0.7198 | 0.9781 | 0.1458 | 0.0846 | True |
| honest:lstm | honest | 0.8028±0.0136 | 0.6096±0.0373 | 0.6924±0.0253 | 0.6493 | 0.9495 | 0.0992 | 0.3916 | True |
| honest:random_forest | honest | 0.7820±0.0000 | 0.5582±0.0000 | 0.6538±0.0000 | 0.6031 | 0.9761 | 0.0951 | 0.1759 | True |
| honest:lightgbm | honest | 0.7685±0.0000 | 0.5584±0.0000 | 0.6385±0.0000 | 0.5873 | 0.9740 | 0.1237 | 0.1316 | True |
| honest:logistic_regression | honest | 0.7558±0.0000 | 0.6260±0.0000 | 0.6532±0.0000 | 0.6503 | 0.9813 | 0.0391 | 0.0693 | True |
| honest:isolation_forest | honest | 0.5813±0.0000 | 0.0711±0.0000 | 0.3795±0.0000 | 0.0973 | 0.5558 | 0.4284 | 0.3290 | True |
