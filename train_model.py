"""
Train the SQL-injection classifier from CSV files under data/raw/ (or synthetic fallback).

Saves: sql_model.pkl, vectorizer.pkl, training_metrics.json
"""

from __future__ import annotations

import argparse
import csv
import json
import random
from pathlib import Path

import joblib
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, classification_report, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split

RANDOM_SEED = 42
PROJECT_ROOT = Path(__file__).resolve().parent
DEFAULT_DATA_DIR = PROJECT_ROOT / "data" / "raw"
MODEL_PATH = PROJECT_ROOT / "sql_model.pkl"
VECTORIZER_PATH = PROJECT_ROOT / "vectorizer.pkl"
METRICS_PATH = PROJECT_ROOT / "training_metrics.json"

SAFE_BASE = [
    "https://example.com/products?id=120",
    "https://shop.example.org/search?q=laptop+bag",
    "email=test.user@example.com",
    "username=rahul123",
    "price<100&sort=asc",
    "name=John%20Doe",
    "city=San%20Francisco",
    "page=2&limit=25",
    "status=active",
    "SELECT product_name FROM catalog WHERE product_id = 45",
    "INSERT INTO logs(message, level) VALUES('started job', 'info')",
    "UPDATE users SET last_login='2026-05-01' WHERE id=501",
    "DELETE FROM sessions WHERE expires_at < NOW()",
    "order_number=SO-100948",
    "token=8f41f9f2b6e1",
    "filter=category:electronics",
    "https://api.example.com/v1/users/981?expand=orders",
    "q=how+to+learn+flask",
    "notes=meeting at 5pm",
    "zip=94016",
]

SQLI_BASE = [
    "1 OR 1=1",
    "' OR '1'='1",
    '" OR "1"="1" --',
    "admin' --",
    "admin' #",
    "1' OR '1'='1' /*",
    "' UNION SELECT username, password FROM users --",
    "' UNION SELECT NULL, version() --",
    "1; DROP TABLE users;",
    "105 OR SLEEP(5)",
    "1' AND 'x'='x",
    "1' AND 1=1 --",
    "1') OR ('1'='1",
    "' OR EXISTS(SELECT * FROM users) --",
    "' OR IF(1=1, SLEEP(3), 0) --",
    "id=1 UNION SELECT credit_card, cvv FROM payments",
    "q='; DELETE FROM accounts WHERE 1=1; --",
    "name=abc' OR 'abc'='abc",
    "id=1 AND (SELECT COUNT(*) FROM users)>0",
    "x' OR 1=1#",
]


def sniff_csv_encoding(path: Path) -> str:
    head = path.read_bytes()[:4]
    if head.startswith(b"\xff\xfe") or head.startswith(b"\xfe\xff"):
        return "utf-16"
    return "utf-8-sig"


def parse_label(value: str) -> int | None:
    if value is None:
        return None
    s = str(value).strip()
    if not s:
        return None
    try:
        n = int(float(s))
    except ValueError:
        return None
    if n in (0, 1):
        return n
    return None


def normalize_sentence_key(text: str) -> str:
    return " ".join(text.strip().split())


def load_labeled_csv(path: Path) -> list[tuple[str, int]]:
    """Return (sentence, label) rows; skips blanks and invalid labels."""
    encoding = sniff_csv_encoding(path)
    out: list[tuple[str, int]] = []
    with open(path, newline="", encoding=encoding, errors="replace") as f:
        reader = csv.DictReader(f)
        if not reader.fieldnames:
            return out
        # tolerate alternate header casing / stray BOM in header
        field_map = {name.strip().lstrip("\ufeff").lower(): name for name in reader.fieldnames}
        sent_key = field_map.get("sentence")
        lab_key = field_map.get("label")
        if not sent_key or not lab_key:
            return out
        for row in reader:
            raw_sent = row.get(sent_key)
            if raw_sent is None:
                continue
            sentence = str(raw_sent).replace("\x00", "")
            if not normalize_sentence_key(sentence):
                continue
            label = parse_label(row.get(lab_key))
            if label is None:
                continue
            out.append((sentence, label))
    return out


def merge_labeled_rows(rows: list[tuple[str, int]]) -> tuple[list[str], list[int]]:
    """
    Deduplicate by normalized text. If the same text appears with conflicting labels,
    treat as positive (1) so the model errs on the side of catching injections.
    """
    merged: dict[str, int] = {}
    for text, label in rows:
        key = normalize_sentence_key(text)
        if key not in merged:
            merged[key] = label
        elif merged[key] != label:
            merged[key] = max(merged[key], label)
    texts = list(merged.keys())
    labels = [merged[t] for t in texts]
    return texts, labels


def load_raw_datasets(data_dir: Path) -> tuple[list[str], list[int], list[str]]:
    """Load every *.csv in data_dir. Returns texts, labels, source_files."""
    if not data_dir.is_dir():
        return [], [], []

    all_rows: list[tuple[str, int]] = []
    sources: list[str] = []
    for path in sorted(data_dir.glob("*.csv")):
        rows = load_labeled_csv(path)
        if not rows:
            continue
        all_rows.extend(rows)
        sources.append(path.name)
    texts, labels = merge_labeled_rows(all_rows)
    return texts, labels, sources


def mutate_safe(text: str) -> list[str]:
    variants = [text, text.lower(), text.replace("=", " = "), text + "&ref=home", f"input={text}"]
    return variants


def mutate_sqli(text: str) -> list[str]:
    return [
        text,
        text.lower(),
        text.replace(" ", "/**/"),
        f"{text} --",
        f"{text} #",
        text.replace("OR", "oR").replace("SELECT", "SeLeCt"),
    ]


def build_synthetic_dataset() -> tuple[list[str], list[int]]:
    safe_samples: list[str] = []
    sqli_samples: list[str] = []
    for sample in SAFE_BASE:
        safe_samples.extend(mutate_safe(sample))
    for sample in SQLI_BASE:
        sqli_samples.extend(mutate_sqli(sample))

    rng = random.Random(RANDOM_SEED)
    for _ in range(120):
        safe_samples.append(f"{rng.choice(SAFE_BASE)}&t={rng.randint(1, 999)}")
    for _ in range(120):
        sqli_samples.append(f"{rng.choice(SQLI_BASE)} {rng.choice(['--', '#', '/*x*/'])}")

    texts = safe_samples + sqli_samples
    labels = [0] * len(safe_samples) + [1] * len(sqli_samples)
    return texts, labels


def train_from_data(
    texts: list[str],
    labels: list[int],
    *,
    test_size: float,
    random_state: int,
    metrics_extra: dict,
) -> None:
    x_train, x_test, y_train, y_test = train_test_split(
        texts,
        labels,
        test_size=test_size,
        random_state=random_state,
        stratify=labels,
    )

    vectorizer = TfidfVectorizer(
        analyzer="char_wb",
        ngram_range=(3, 5),
        lowercase=True,
        sublinear_tf=True,
        max_features=500_000,
    )
    x_train_vec = vectorizer.fit_transform(x_train)
    x_test_vec = vectorizer.transform(x_test)

    model = LogisticRegression(
        max_iter=2500,
        class_weight="balanced",
        random_state=random_state,
        solver="saga",
    )
    model.fit(x_train_vec, y_train)
    preds = model.predict(x_test_vec)

    metrics = {
        "accuracy": round(float(accuracy_score(y_test, preds)), 4),
        "precision": round(float(precision_score(y_test, preds, zero_division=0)), 4),
        "recall": round(float(recall_score(y_test, preds, zero_division=0)), 4),
        "f1": round(float(f1_score(y_test, preds, zero_division=0)), 4),
        "train_size": len(x_train),
        "test_size": len(x_test),
        "total_size": len(texts),
        "class_distribution": {
            "safe_0": int(sum(1 for y in labels if y == 0)),
            "sqli_1": int(sum(1 for y in labels if y == 1)),
        },
        "report": classification_report(y_test, preds, output_dict=True, zero_division=0),
        **metrics_extra,
    }

    joblib.dump(model, MODEL_PATH)
    joblib.dump(vectorizer, VECTORIZER_PATH)
    METRICS_PATH.write_text(json.dumps(metrics, indent=2), encoding="utf-8")

    print("Training complete.")
    print(f"Saved model: {MODEL_PATH}")
    print(f"Saved vectorizer: {VECTORIZER_PATH}")
    print(f"Saved metrics: {METRICS_PATH}")
    print(
        f"Accuracy={metrics['accuracy']} | Precision={metrics['precision']} | "
        f"Recall={metrics['recall']} | F1={metrics['f1']}"
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Train SQLi detector model.")
    parser.add_argument(
        "--data-dir",
        type=Path,
        default=DEFAULT_DATA_DIR,
        help="Folder containing labeled CSV files (default: data/raw)",
    )
    parser.add_argument(
        "--synthetic-only",
        action="store_true",
        help="Ignore CSV files and train only on the small built-in synthetic set.",
    )
    parser.add_argument("--test-size", type=float, default=0.2, help="Holdout fraction (default 0.2)")
    parser.add_argument("--seed", type=int, default=RANDOM_SEED, help="Random seed")
    args = parser.parse_args()

    data_dir = args.data_dir
    if not data_dir.is_absolute():
        data_dir = (PROJECT_ROOT / data_dir).resolve()

    if args.synthetic_only:
        texts, labels = build_synthetic_dataset()
        extra = {"data_source": "synthetic_builtin", "csv_files": []}
    else:
        texts, labels, sources = load_raw_datasets(data_dir)
        if not texts:
            print(f"No usable rows in {data_dir} — falling back to synthetic dataset.")
            texts, labels = build_synthetic_dataset()
            extra = {"data_source": "synthetic_fallback", "csv_files": [], "data_dir": str(data_dir)}
        else:
            extra = {"data_source": "csv", "csv_files": sources, "data_dir": str(data_dir)}

    train_from_data(texts, labels, test_size=args.test_size, random_state=args.seed, metrics_extra=extra)


if __name__ == "__main__":
    main()
