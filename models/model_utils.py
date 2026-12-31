"""Shared data preparation utilities for phishing URL ML models."""

import json
from pathlib import Path
from urllib.parse import urlsplit

import pandas as pd
import tldextract
from sklearn.model_selection import StratifiedGroupKFold

from src.url_analyzer import (
    extract_url_features,
    normalize_url,
)


PROJECT_ROOT = Path(__file__).resolve().parents[1]

RAW_DATASET = (
    PROJECT_ROOT
    / "datasets"
    / "raw"
    / "phiusiil"
    / "extracted"
    / "PhiUSIIL_Phishing_URL_Dataset.csv"
)


PROCESSED_DIR = PROJECT_ROOT / "datasets" / "processed"

LEGITPHISH_DATASET = (
    PROJECT_ROOT
    / "datasets"
    / "raw"
    / "legitphish"
    / "extracted"
    / "LegitPhish Dataset"
    / "url_features_extracted1.csv"
)

COMBINED_PROCESSED_DIR = PROCESSED_DIR / "combined"

FEATURE_COLUMNS = [
    "url_length",
    "hostname_length",
    "path_length",
    "query_length",
    "num_dots",
    "num_hyphens",
    "num_underscores",
    "num_digits",
    "num_subdomains",
    "has_ip_address",
    "has_punycode",
    "has_at_symbol",
    "has_port",
    "has_fragment",
    "uses_https",
    "num_encoded_characters",
    "num_query_parameters",
    "has_suspicious_keywords",
]

RANDOM_STATE = 42
N_SPLITS = 5


# ML-only extractor: recognizes private hosting suffixes such as
# github.io and pages.dev without changing application-wide URL analysis.
ML_DOMAIN_EXTRACTOR = tldextract.TLDExtract(
    suffix_list_urls=(),
    include_psl_private_domains=True,
)


def get_domain_group(url: str) -> str:
    """Return a private-suffix-aware domain group for ML splitting."""
    hostname = urlsplit(url).hostname

    if not hostname:
        raise ValueError(f"Cannot determine hostname for URL: {url}")

    hostname = hostname.lower().rstrip(".")

    result = ML_DOMAIN_EXTRACTOR(hostname)
    registered_domain = result.top_domain_under_public_suffix

    return (registered_domain or hostname).lower()



def build_feature_dataset(
    csv_path: Path = RAW_DATASET,
) -> tuple[pd.DataFrame, dict]:
    """
    Build a URL-only feature dataset from PhiUSIIL.

    Original labels:
        0 = phishing
        1 = legitimate

    Project labels:
        0 = legitimate
        1 = phishing
    """

    csv_path = Path(csv_path)

    if not csv_path.exists():
        raise FileNotFoundError(
            f"PhiUSIIL dataset not found: {csv_path}"
        )

    source = pd.read_csv(
        csv_path,
        usecols=["URL", "label"],
    )

    records = []
    seen_urls = {}
    stats = {
        "source_records": len(source),
        "invalid_urls": 0,
        "duplicate_urls": 0,
        "conflicting_duplicate_urls": 0,
        "processed_records": 0,
    }

    for row in source.itertuples(index=False):
        raw_url = row.URL
        original_label = row.label

        if pd.isna(raw_url) or pd.isna(original_label):
            stats["invalid_urls"] += 1
            continue

        try:
            original_label = int(original_label)
        except (TypeError, ValueError):
            stats["invalid_urls"] += 1
            continue

        if original_label not in (0, 1):
            stats["invalid_urls"] += 1
            continue

        normalized_url = normalize_url(str(raw_url))

        if not normalized_url:
            stats["invalid_urls"] += 1
            continue

        if normalized_url in seen_urls:
            stats["duplicate_urls"] += 1

            if seen_urls[normalized_url] != original_label:
                stats["conflicting_duplicate_urls"] += 1

            continue

        seen_urls[normalized_url] = original_label

        features = extract_url_features(normalized_url)

        if not features:
            stats["invalid_urls"] += 1
            continue

        try:
            domain_group = get_domain_group(normalized_url)
        except (ValueError, TypeError):
            stats["invalid_urls"] += 1
            continue

        record = {
            "url": normalized_url,
            "domain_group": domain_group,
        }

        for feature_name in FEATURE_COLUMNS:
            value = features.get(feature_name)

            if value is None:
                raise ValueError(
                    f"Missing feature '{feature_name}' "
                    f"for URL: {normalized_url}"
                )

            record[feature_name] = int(value)

        # Convert PhiUSIIL labels to the project convention.
        record["label"] = 1 if original_label == 0 else 0

        records.append(record)

    if stats["conflicting_duplicate_urls"] > 0:
        raise ValueError(
            "Conflicting labels found for duplicate normalized URLs."
        )

    dataset = pd.DataFrame(records)

    if dataset.empty:
        raise ValueError("No valid records were extracted.")

    if dataset[FEATURE_COLUMNS + ["label"]].isna().any().any():
        raise ValueError("Missing values found in the processed dataset.")

    stats["processed_records"] = len(dataset)
    stats["label_distribution"] = {
        str(int(label)): int(count)
        for label, count in dataset["label"].value_counts().items()
    }
    stats["unique_domain_groups"] = int(
        dataset["domain_group"].nunique()
    )

    return dataset, stats


def create_grouped_split(
    dataset: pd.DataFrame,
    n_splits: int = N_SPLITS,
    random_state: int = RANDOM_STATE,
) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Create a stratified split without registered-domain leakage."""

    if n_splits < 2:
        raise ValueError("n_splits must be at least 2.")

    required_columns = FEATURE_COLUMNS + ["label", "domain_group"]

    missing = set(required_columns) - set(dataset.columns)

    if missing:
        raise ValueError(f"Missing required columns: {sorted(missing)}")

    if dataset["label"].nunique() != 2:
        raise ValueError("Both classes must be present.")

    if dataset["domain_group"].nunique() < n_splits:
        raise ValueError("Not enough domain groups for the requested split.")

    X = dataset[FEATURE_COLUMNS]
    y = dataset["label"]
    groups = dataset["domain_group"]

    splitter = StratifiedGroupKFold(
        n_splits=n_splits,
        shuffle=True,
        random_state=random_state,
    )

    train_indices, test_indices = next(
        splitter.split(X, y, groups)
    )

    train_data = dataset.iloc[train_indices].copy()
    test_data = dataset.iloc[test_indices].copy()

    train_domains = set(train_data["domain_group"])
    test_domains = set(test_data["domain_group"])

    overlap = train_domains.intersection(test_domains)

    if overlap:
        raise RuntimeError(
            f"Domain leakage detected: {len(overlap)} overlapping groups."
        )

    return train_data, test_data


def prepare_and_save_dataset(
    csv_path: Path = RAW_DATASET,
    output_dir: Path = PROCESSED_DIR,
) -> dict:
    """Prepare, split, and save the ML dataset."""

    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    dataset, stats = build_feature_dataset(csv_path)

    train_data, test_data = create_grouped_split(dataset)

    dataset.to_csv(
        output_dir / "phiusiil_url_features.csv",
        index=False,
    )

    train_data.to_csv(
        output_dir / "train.csv",
        index=False,
    )

    test_data.to_csv(
        output_dir / "test.csv",
        index=False,
    )

    stats["train_records"] = len(train_data)
    stats["test_records"] = len(test_data)
    stats["train_phishing_rate"] = round(
        float(train_data["label"].mean()), 4
    )
    stats["test_phishing_rate"] = round(
        float(test_data["label"].mean()), 4
    )
    stats["train_test_domain_overlap"] = 0

    with (output_dir / "preparation_summary.json").open(
        "w", encoding="utf-8"
    ) as file:
        json.dump(stats, file, indent=4)

    return stats


def build_combined_feature_dataset() -> tuple[pd.DataFrame, dict]:
    """
    Combine PhiUSIIL and LegitPhish using only their original URL
    and label columns.

    Both sources:
        Original: 0 = phishing, 1 = legitimate
        Project:  0 = legitimate, 1 = phishing

    Invalid URLs and missing/invalid labels are excluded.
    Features are regenerated using the project URL analyzer.
    """

    sources = [
        {
            "name": "PhiUSIIL",
            "path": RAW_DATASET,
            "label_column": "label",
        },
        {
            "name": "LegitPhish",
            "path": LEGITPHISH_DATASET,
            "label_column": "ClassLabel",
        },
    ]

    records_by_url = {}
    source_stats = {}

    for source_info in sources:
        name = source_info["name"]
        path = source_info["path"]
        label_column = source_info["label_column"]

        if not path.exists():
            raise FileNotFoundError(
                f"{name} dataset not found: {path}"
            )

        source = pd.read_csv(
            path,
            usecols=["URL", label_column],
        )

        stats = {
            "raw_records": len(source),
            "missing_urls": 0,
            "missing_labels": 0,
            "invalid_labels": 0,
            "invalid_urls": 0,
            "invalid_features": 0,
            "valid_records_before_deduplication": 0,
        }

        for row in source.itertuples(index=False):
            raw_url = row.URL
            original_label = getattr(row, label_column)

            if pd.isna(raw_url):
                stats["missing_urls"] += 1
                continue

            if pd.isna(original_label):
                stats["missing_labels"] += 1
                continue

            try:
                numeric_label = float(original_label)

                if numeric_label not in (0.0, 1.0):
                    raise ValueError

                original_label = int(numeric_label)

            except (TypeError, ValueError, OverflowError):
                stats["invalid_labels"] += 1
                continue

            normalized_url = normalize_url(str(raw_url))

            if not normalized_url:
                stats["invalid_urls"] += 1
                continue

            # Both sources use the same original label convention.
            project_label = 1 if original_label == 0 else 0

            stats["valid_records_before_deduplication"] += 1

            if normalized_url in records_by_url:
                existing = records_by_url[normalized_url]

                if existing["label"] != project_label:
                    raise ValueError(
                        "Conflicting labels found for normalized URL: "
                        f"{normalized_url}"
                    )

                existing["sources"].add(name)
                continue

            features = extract_url_features(normalized_url)

            if not features:
                stats["invalid_features"] += 1
                continue

            missing_features = [
                column
                for column in FEATURE_COLUMNS
                if features.get(column) is None
            ]

            if missing_features:
                raise ValueError(
                    f"Missing features {missing_features} "
                    f"for URL: {normalized_url}"
                )

            domain_group = get_domain_group(normalized_url)

            record = {
                "url": normalized_url,
                "domain_group": domain_group,
            }

            for feature_name in FEATURE_COLUMNS:
                record[feature_name] = int(features[feature_name])

            record["label"] = project_label

            records_by_url[normalized_url] = {
                "record": record,
                "label": project_label,
                "sources": {name},
            }

        source_stats[name] = stats

    records = []

    for item in records_by_url.values():
        record = item["record"].copy()
        record["source"] = ";".join(
            sorted(item["sources"])
        )
        records.append(record)

    dataset = pd.DataFrame(records)

    if dataset.empty:
        raise ValueError("No valid combined records were extracted.")

    required_columns = (
        ["url", "domain_group"]
        + FEATURE_COLUMNS
        + ["label", "source"]
    )

    dataset = dataset[required_columns]

    if dataset.duplicated(subset=["url"]).any():
        raise ValueError("Duplicate normalized URLs remain.")

    if dataset[FEATURE_COLUMNS + ["label"]].isna().any().any():
        raise ValueError("Missing values found in combined dataset.")

    source_distribution = {
        str(source): int(count)
        for source, count in dataset["source"].value_counts().items()
    }

    label_distribution = {
        str(int(label)): int(count)
        for label, count in dataset["label"].value_counts().items()
    }

    cross_source_duplicates = sum(
        1
        for item in records_by_url.values()
        if len(item["sources"]) > 1
    )

    stats = {
        "sources": source_stats,
        "total_raw_records": sum(
            item["raw_records"]
            for item in source_stats.values()
        ),
        "valid_records_before_deduplication": sum(
            item["valid_records_before_deduplication"]
            for item in source_stats.values()
        ),
        "unique_normalized_urls": len(dataset),
        "duplicate_records_removed": (
            sum(
                item["valid_records_before_deduplication"]
                for item in source_stats.values()
            )
            - len(dataset)
        ),
        "cross_source_duplicate_urls": cross_source_duplicates,
        "conflicting_duplicate_urls": 0,
        "processed_records": len(dataset),
        "label_distribution": label_distribution,
        "source_distribution": source_distribution,
        "unique_domain_groups": int(
            dataset["domain_group"].nunique()
        ),
    }

    return dataset, stats


def prepare_and_save_combined_dataset() -> dict:
    """Prepare, split, and save the combined dataset separately."""

    COMBINED_PROCESSED_DIR.mkdir(
        parents=True,
        exist_ok=True,
    )

    dataset, stats = build_combined_feature_dataset()

    train_data, test_data = create_grouped_split(dataset)

    dataset.to_csv(
        COMBINED_PROCESSED_DIR / "combined_url_features.csv",
        index=False,
    )

    train_data.to_csv(
        COMBINED_PROCESSED_DIR / "train.csv",
        index=False,
    )

    test_data.to_csv(
        COMBINED_PROCESSED_DIR / "test.csv",
        index=False,
    )

    train_domains = set(train_data["domain_group"])
    test_domains = set(test_data["domain_group"])

    stats["train_records"] = len(train_data)
    stats["test_records"] = len(test_data)
    stats["train_phishing_rate"] = round(
        float(train_data["label"].mean()), 4
    )
    stats["test_phishing_rate"] = round(
        float(test_data["label"].mean()), 4
    )
    stats["train_test_domain_overlap"] = len(
        train_domains.intersection(test_domains)
    )

    with (
        COMBINED_PROCESSED_DIR / "preparation_summary.json"
    ).open("w", encoding="utf-8") as file:
        json.dump(stats, file, indent=4)

    return stats

if __name__ == "__main__":
    summary = prepare_and_save_dataset()

    print("\n--- DATASET PREPARATION SUMMARY ---")

    for key, value in summary.items():
        print(f"{key}: {value}")
