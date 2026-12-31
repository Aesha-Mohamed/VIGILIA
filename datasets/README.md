# VIGILIA — Machine Learning Datasets

This directory contains the datasets used for training, evaluating, and improving VIGILIA's experimental machine-learning URL phishing detection component.

VIGILIA combines multiple publicly available data sources to improve dataset diversity, classification performance, and model generalization across legitimate and phishing URLs.

## 1. Dataset Sources

The project uses the following datasets:

| Dataset | Purpose | Local Directory |
|---|---|---|
| PhiUSIIL | Primary phishing and legitimate URL dataset | `raw/phiusiil/` |
| LegitPhish | Additional phishing and legitimate URL samples | `raw/legitphish/` |
| Faizann24 | Additional phishing URL samples | `raw/faizann24/` |
| Tranco | Popular-domain information supporting legitimate-domain representation and dataset preparation | `raw/tranco/` |

### PhiUSIIL

A publicly available phishing URL dataset containing legitimate and phishing samples. It serves as a primary source for URL classification experiments.

### LegitPhish

An additional dataset used to expand the representation of legitimate and phishing URLs and support training across different data sources.

### Faizann24

An additional phishing URL source used to increase the diversity of phishing samples available during dataset preparation.

### Tranco

A research-oriented ranking of popular domains. It provides domain information that can support legitimate-domain representation and dataset preparation.

## 2. Dataset Organization

```text
datasets/
├── raw/
│   ├── phiusiil/
│   │   └── extracted/
│   ├── legitphish/
│   ├── faizann24/
│   └── tranco/
│
├── processed/
│
└── README.md
```

- `raw/` contains the original downloaded datasets.
- `processed/` is reserved for cleaned and prepared training data.
- `README.md` documents dataset sources and preparation information.

## 3. Label Standardization

VIGILIA uses a consistent binary classification convention:

| Label | Classification |
|---|---|
| `0` | Legitimate |
| `1` | Phishing |

Original dataset labels may use different conventions. Label conversion must be performed during dataset preparation to ensure consistency across sources.

Dataset-specific labels should be verified before combining samples.

## 4. Data Preparation

The dataset preparation workflow may include:

1. Loading the original dataset files.
2. Validating URL fields and classification labels.
3. Removing missing or invalid records.
4. Normalizing URL representations.
5. Handling duplicate URLs and overlapping records.
6. Standardizing classification labels.
7. Extracting URL-based numerical features.
8. Preparing training and testing datasets.

Care is taken to avoid data leakage between training and testing samples, particularly when URLs share the same registered domain.

## 5. Model Training and Evaluation

The prepared datasets support experiments involving multiple machine-learning classification algorithms.

The evaluation process considers:

- Accuracy
- Precision
- Recall
- F1-score
- False-positive rate (FPR)
- ROC-AUC
- PR-AUC
- Confusion matrix
- Inference latency

The objective is to compare model performance and identify a suitable classifier for VIGILIA's URL analysis component.

## 6. Reproducibility

To reproduce the experiments:

1. Obtain the datasets from their respective original sources.
2. Place the files in the corresponding `datasets/raw/` directories.
3. Follow the dataset preparation and feature extraction procedures implemented in the project.
4. Run the available training scripts under `models/`.
5. Review the generated evaluation metrics and model artifacts.

Exact training parameters, dataset versions, preprocessing settings, and evaluation results should be retained with the corresponding experiment.

## 7. Dataset Licensing and Attribution

All datasets are obtained from external sources.

Users should consult the original dataset documentation and licensing terms before redistributing, modifying, or using the datasets.

VIGILIA does not claim ownership of the original datasets.

Dataset attribution and source references should be maintained when using or redistributing the data.

## 8. Data Privacy and Safety

The datasets are intended for controlled research and machine-learning development.

URLs should be treated as potentially malicious indicators. Avoid opening suspicious URLs directly in a normal browser or production environment.

VIGILIA's URL classification workflow performs local feature extraction and inference without requiring automatic visits to the analyzed destinations.
