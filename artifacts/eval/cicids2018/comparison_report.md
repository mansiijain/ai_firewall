# CICIDS2018 — Paper-Faithful vs Honest Evaluation Report

- **Data origin**: `real download (https://cse-cic-ids2018.s3.amazonaws.com/Processed%20Traffic%20Data%20for%20ML%20Algorithms/Wednesday-21-02-2018_TrafficForML_CICFlowMeter.csv)` (synthetic=False)
- **Paper-faithful cross-split duplicates**: 223
- **Honest cross-split duplicates**: 0
- **Accuracy gap (paper_faithful - honest)**: +0.0003
- **Macro-F1 gap (paper_faithful - honest)**: -0.0008
- **McNemar (DCNNBiLSTM vs +Attn)**: `{'n01': 2, 'n10': 1, 'statistic': 0.0, 'p_value': 1.0}`
- **Open-set LOAO Energy Eval**: `{'method': 'energy', 'threshold': -0.354847, 'auroc': 0.62381, 'ood_detection_rate_at_95_id': 0.0, 'id_false_reject_rate': 0.0465, 'n_id': 2000, 'n_ood': 50, 'held_out_attack_class': 'DDOS attack-LOIC-UDP'}`

| Run | Mode | Acc (mean±std) | Macro-F1 (mean±std) | MCC (mean±std) | PR-AUC | ROC-AUC | FPR@95 | ECE | Audit Passed |
|---|---|---|---|---|---|---|---|---|---|
| paper_faithful:dcnn_bilstm | paper_faithful | 0.9988±0.0011 | 0.9907±0.0087 | 0.9976±0.0023 | 0.9994 | 1.0000 | 0.0000 | 0.0377 | False |
| honest:dcnn_bilstm | honest | 0.9986±0.0007 | 0.9915±0.0035 | 0.9971±0.0013 | 0.9998 | 0.9998 | 0.0013 | 0.1138 | True |
| honest:dcnn_bilstm_attn | honest | 0.9982±0.0008 | 0.9938±0.0060 | 0.9964±0.0016 | 0.9998 | 0.9999 | 0.0005 | 0.0371 | True |
| honest:dnn | honest | 0.9992±0.0004 | 0.9964±0.0035 | 0.9985±0.0008 | 0.9999 | 0.9999 | 0.0005 | 0.0779 | True |
| honest:cnn | honest | 0.9978±0.0008 | 0.9947±0.0030 | 0.9956±0.0016 | 0.9990 | 0.9994 | 0.0013 | 0.0159 | True |
| honest:ae | honest | 0.9991±0.0004 | 0.9980±0.0013 | 0.9981±0.0009 | 0.9999 | 0.9999 | 0.0005 | 0.0429 | True |
| honest:lstm | honest | 0.6084±0.1450 | 0.6008±0.1458 | 0.3416±0.2629 | 0.9080 | 0.8950 | 0.3893 | 0.1644 | True |
| honest:random_forest | honest | 1.0000±0.0000 | 1.0000±0.0000 | 1.0000±0.0000 | 1.0000 | 1.0000 | 0.0000 | 0.0006 | True |
| honest:lightgbm | honest | 0.9991±0.0000 | 0.9993±0.0000 | 0.9981±0.0000 | 1.0000 | 1.0000 | 0.0000 | 0.0009 | True |
| honest:logistic_regression | honest | 0.9986±0.0000 | 0.9990±0.0000 | 0.9971±0.0000 | 1.0000 | 1.0000 | 0.0000 | 0.0011 | True |
| honest:isolation_forest | honest | 0.9337±0.0000 | 0.6295±0.0000 | 0.8629±0.0000 | 0.6281 | 0.8047 | 0.0400 | 0.1972 | True |
