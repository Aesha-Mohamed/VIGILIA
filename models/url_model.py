"""Train and compare URL phishing models on several datasets.

Run from the project root: python -m models.url_model
"""

import argparse
import re
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import tldextract
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import (ExtraTreesClassifier, HistGradientBoostingClassifier,
                              RandomForestClassifier)
from sklearn.feature_extraction.text import HashingVectorizer
from sklearn.linear_model import LogisticRegression, SGDClassifier
from sklearn.metrics import average_precision_score, brier_score_loss, confusion_matrix
from sklearn.model_selection import GroupShuffleSplit
from sklearn.naive_bayes import ComplementNB
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import FunctionTransformer
from sklearn.svm import LinearSVC

from models.model_utils import FEATURE_COLUMNS, LEGITPHISH_DATASET, RAW_DATASET
from src.url_analyzer import extract_url_features, normalize_url

ROOT = Path(__file__).resolve().parents[1]
MODEL_PATH = ROOT / "models" / "artifacts" / "url_model.joblib"
REPORT_PATH = ROOT / "output" / "ml_reports" / "model_comparison.csv"

# holdout=True keeps a source out of training, as an honest final test.
DATASETS = [
    {"name": "PhiUSIIL", "path": RAW_DATASET, "url": "URL", "label": "label",
     "phishing": "0", "holdout": False},
    {"name": "faizann24", "path": ROOT / "datasets" / "raw" / "faizann24" / "data.csv",
     "url": "url", "label": "label", "phishing": "bad", "holdout": False},
    {"name": "LegitPhish", "path": LEGITPHISH_DATASET, "url": "URL",
     "label": "ClassLabel", "phishing": "0", "holdout": True},
    {"name": "Tranco", "path": ROOT / "datasets" / "raw" / "tranco" / "data.csv",
     "url": "url", "label": "label", "phishing": "bad", "holdout": False},
]

# Everyday safe links. None of them should be flagged.
PROBES = [
    "https://www.google.com", "https://github.com/Aesha-Mohamed/VIGILIA",
    "https://docs.python.org/3/library/csv.html",
    "https://en.wikipedia.org/wiki/Phishing",
    "https://stackoverflow.com/questions/231767/what-does-yield-do",
    "https://www.bbc.com/news/technology", "https://mail.google.com/mail/u/0/",
    "https://pypi.org/project/flask/", "https://www.youtube.com/watch?v=dQw4w9WgXcQ",
    "https://accounts.google.com/signin", "https://www.paypal.com/signin",
    "https://cairo.edu.eg/en/admissions",
]


def clean_url(url) -> str:
    """Drop the scheme and www, which differ between datasets, not attacks."""
    url = re.sub(r"^(?:https?://)?(?:www\.)?", "", str(url).strip(), flags=re.I)
    return url.rstrip("/")


def lexical_features(urls):
    """The project's URL features, for the tree models."""
    rows = []
    for url in urls:
        normalized = normalize_url("http://" + clean_url(url))
        features = extract_url_features(normalized) if normalized else None
        rows.append([float((features or {}).get(name) or 0) for name in FEATURE_COLUMNS])
    return np.array(rows)


def candidates() -> dict:
    def text(classifier, ngrams=(3, 5), size=2**19):
        vectorizer = HashingVectorizer(
            analyzer="char", ngram_range=ngrams, n_features=size,
            alternate_sign=False, preprocessor=clean_url)
        return make_pipeline(vectorizer, classifier)

    def features(classifier):
        return make_pipeline(FunctionTransformer(lexical_features), classifier)

    return {
        "ngram_logistic_regression": text(LogisticRegression(solver="liblinear")),
        "ngram_linear_svm": text(CalibratedClassifierCV(LinearSVC(), cv=3)),
        "ngram_sgd": text(SGDClassifier(loss="log_loss", alpha=1e-6, random_state=42)),
        "ngram_naive_bayes": text(ComplementNB()),
        "random_forest": features(RandomForestClassifier(
            100, min_samples_leaf=5, n_jobs=-1, random_state=42)),
        "extra_trees": features(ExtraTreesClassifier(
            100, min_samples_leaf=5, n_jobs=-1, random_state=42)),
        "gradient_boosting": features(HistGradientBoostingClassifier(random_state=42)),
        "ngram_sgd_wide": text(SGDClassifier(loss="log_loss", alpha=1e-6, random_state=42),
                               ngrams=(2, 5), size=2**20),
        "ngram_logistic_c4": text(LogisticRegression(C=4, solver="liblinear"),
                                  ngrams=(2, 5), size=2**20),
    }


def load_sources(limit: int) -> pd.DataFrame:
    extract = tldextract.TLDExtract(suffix_list_urls=(), include_psl_private_domains=True)
    frames = []
    for source in DATASETS:
        if not Path(source["path"]).is_file():
            print(f"Skipped {source['name']}: {source['path']} not found")
            continue
        data = pd.read_csv(source["path"], usecols=[source["url"], source["label"]],
                           on_bad_lines="skip").dropna()
        data = data.sample(min(limit, len(data)), random_state=42)
        label = data[source["label"]].astype(str).str.replace(r"\.0$", "", regex=True)
        frames.append(pd.DataFrame({
            "url": data[source["url"]].astype(str),
            "label": (label == source["phishing"]).astype(int),
            "source": source["name"], "holdout": source["holdout"],
        }))
        print(f"Loaded {source['name']}: {len(data):,} URLs")
    if not frames:
        raise FileNotFoundError("No datasets found.")

    data = pd.concat(frames, ignore_index=True)
    data["clean"] = data.url.map(clean_url)
    # Drop URLs labelled both ways, then duplicates.
    data = data[data.groupby("clean").label.transform("nunique") == 1]
    data = data.drop_duplicates("clean")
    hosts = data.clean.str.split(r"[/?#]", regex=True).str[0].str.lower()
    data["domain"] = [extract(h).top_domain_under_public_suffix or h for h in hosts]
    return data.reset_index(drop=True)


def evaluate(model, data: pd.DataFrame) -> dict:
    probability = model.predict_proba(data.url.tolist())[:, 1]
    tn, fp, fn, tp = confusion_matrix(
        data.label, probability >= 0.5, labels=[0, 1]).ravel()
    return {
        "precision": tp / max(tp + fp, 1), "recall": tp / max(tp + fn, 1),
        "false_positive_rate": fp / max(fp + tn, 1),
        "pr_auc": average_precision_score(data.label, probability),
        "brier": brier_score_loss(data.label, probability),
    }


def brand_examples() -> pd.DataFrame:
    """Made-up training URLs: real brand pages (0) and lookalikes of them (1)."""
    brands = ["google.com", "paypal.com", "microsoft.com", "apple.com", "amazon.com",
              "facebook.com", "netflix.com", "yahoo.com", "linkedin.com",
              "dropbox.com", "github.com", "instagram.com"]
    subdomains = ["", "www.", "accounts.", "myaccount.", "mail.", "login.",
                  "support.", "help.", "docs.", "secure."]
    paths = ["", "/login", "/signin", "/account", "/security", "/account/security",
             "/password/reset", "/settings", "/mail/u/0", "/help/article",
             "/en/home", "/verify", "/update/payment", "/collect.php"]
    rng = np.random.default_rng(42)
    rows = []
    for brand in brands:
        rows += [("https://" + sub + brand + path, 0)
                 for sub in subdomains for path in paths[:-3]]
        name = brand.split(".")[0]
        fakes = {name + extra for extra in ("-secure", "-login", "-support", "-verify")}
        fakes.add(name + name[-1])
        for old, new in (("o", "0"), ("l", "1"), ("i", "1"), ("m", "rn"),
                         ("e", "3"), ("a", "4")):
            if old in name:
                fakes |= {name.replace(old, new, 1), name.replace(old, new)}
        for fake in sorted(fakes):
            for path in rng.choice(paths, 8, replace=False):
                prefix = str(rng.choice(["", "www.", "login."]))
                rows.append(("https://" + prefix + fake + ".com" + str(path), 1))
    return pd.DataFrame(rows, columns=["url", "label"])


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--limit", type=int, default=150_000,
                        help="maximum URLs taken from each dataset")
    data = load_sources(parser.parse_args().limit)

    main_data = data[~data.holdout]
    holdout = data[data.holdout & ~data.domain.isin(main_data.domain)]
    splitter = GroupShuffleSplit(n_splits=1, test_size=0.3, random_state=42)
    train_index, rest_index = next(splitter.split(main_data, groups=main_data.domain))
    train, rest = main_data.iloc[train_index], main_data.iloc[rest_index]
    splitter = GroupShuffleSplit(n_splits=1, test_size=0.5, random_state=42)
    a, b = next(splitter.split(rest, groups=rest.domain))
    validation, test = rest.iloc[a], rest.iloc[b]
    print(f"Train {len(train):,}, validation {len(validation):,}, test {len(test):,}")
    
    
    extra = brand_examples()
    train_urls = train.url.tolist() + extra.url.tolist() * 3
    train_labels = train.label.tolist() + extra.label.tolist() * 3
    

    rows, models = [], {}
    for name, model in candidates().items():
        print(f"Training {name}...", flush=True)
        models[name] = model.fit(train_urls, train_labels)
        probes = model.predict_proba(PROBES)[:, 1]
        rows.append({"model": name, **evaluate(model, validation),
                     "safe_probes_flagged": int((probes >= 0.5).sum())})

    report = pd.DataFrame(rows).sort_values("brier")  # lower is better
    print("\nValidation results\n", report.round(4).to_string(index=False))
    best = report.iloc[0]["model"]
    print(f"\nBest model: {best}")
    print("Test:", {k: round(float(v), 4) for k, v in evaluate(models[best], test).items()})
    if len(holdout):
        print("Unseen dataset:",
              {k: round(float(v), 4) for k, v in evaluate(models[best], holdout).items()})

    for url, p in zip(PROBES, models[best].predict_proba(PROBES)[:, 1]):
        if p >= 0.5:
            print(f"Safe link flagged: {p:.2f} {url}")
    print(f"Unseen URLs tested: {len(holdout):,}, phishing share {holdout.label.mean():.2f}")

    models[best].model_name = best
    MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(models[best], MODEL_PATH, compress=3)
    REPORT_PATH.parent.mkdir(parents=True, exist_ok=True)
    report.to_csv(REPORT_PATH, index=False)
    print(f"Saved {MODEL_PATH.name} and {REPORT_PATH.name}")


if __name__ == "__main__":
    # Import by package name, so the saved model can be loaded elsewhere.
    from models import url_model
    url_model.main()