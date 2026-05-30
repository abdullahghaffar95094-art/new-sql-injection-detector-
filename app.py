from flask import Flask, render_template, request, jsonify
import re
import sqlite3
import os
import json
import joblib

app = Flask(__name__)

DB_NAME = "database.db"
MAX_INPUT_LENGTH = 4096
MODEL_PATH = "sql_model.pkl"
VECTORIZER_PATH = "vectorizer.pkl"
PATTERN_FILE_PATH = os.path.join("data", "patterns", "suspicious_patterns.json")

DEFAULT_SQLI_PATTERN_DEFS = [
    (r"(\bor\b|\band\b).*(=|>|<)", "boolean-based pattern (OR/AND with comparison)"),
    (r"(union\s+select)", "UNION SELECT"),
    (r"(drop\s+table)", "DROP TABLE"),
    (r"(insert\s+into)", "INSERT INTO"),
    (r"(delete\s+from)", "DELETE FROM"),
    (r"(exec\s*\(|execute\s*\()", "dynamic execution"),
    (r"(--|#|;)", "SQL comment or statement terminator"),
    (r"(['\"])\s*(\bor\b|\band\b)", "quoted token followed by OR/AND"),
    (r"(['\"])\s*(union|select|where)\b", "quoted token near SQL keyword"),
]


def load_pattern_definitions(path):
    """
    Load pattern list from JSON file.
    Format:
      {"patterns":[{"regex":"...", "label":"...", "id":"...", "category":"..."}]}
    Returns list[(regex, label)].
    Falls back to DEFAULT_SQLI_PATTERN_DEFS on errors.
    """
    if not os.path.exists(path):
        print(f"WARNING: Pattern file not found at {path}. Using built-in patterns.")
        return DEFAULT_SQLI_PATTERN_DEFS
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        raw_patterns = data.get("patterns", [])
        loaded = []
        for item in raw_patterns:
            regex = str(item.get("regex", "")).strip()
            label = str(item.get("label", "")).strip()
            if not regex or not label:
                continue
            # Validate regex at startup so bad config fails safely.
            re.compile(regex, re.IGNORECASE)
            loaded.append((regex, label))
        if not loaded:
            print("WARNING: Pattern file had no valid entries. Using built-in patterns.")
            return DEFAULT_SQLI_PATTERN_DEFS
        print(f"OK: Loaded {len(loaded)} suspicious patterns from {path}")
        return loaded
    except Exception as e:
        print(f"WARNING: Could not load pattern file ({e}). Using built-in patterns.")
        return DEFAULT_SQLI_PATTERN_DEFS


SQLI_PATTERN_DEFS = load_pattern_definitions(PATTERN_FILE_PATH)
SQLI_PATTERNS = [p for p, _ in SQLI_PATTERN_DEFS]
PATTERN_LABELS = {p: label for p, label in SQLI_PATTERN_DEFS}
PATTERN_DETAILS = {}


def build_pattern_details(path):
    details = {}
    if os.path.exists(path):
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
            for item in data.get("patterns", []):
                regex = str(item.get("regex", "")).strip()
                label = str(item.get("label", "")).strip()
                if not regex or not label:
                    continue
                details[regex] = {
                    "id": str(item.get("id", "")).strip() or "unknown",
                    "label": label,
                    "category": str(item.get("category", "general")).strip() or "general",
                    "cause": str(item.get("cause", "")).strip()
                    or f"Pattern matched under category '{str(item.get('category', 'general')).strip() or 'general'}'.",
                }
        except Exception:
            pass

    if details:
        return details

    for regex, label in SQLI_PATTERN_DEFS:
        details[regex] = {
            "id": "default",
            "label": label,
            "category": "general",
            "cause": "Matched a built-in suspicious SQL injection signature.",
        }
    return details


PATTERN_DETAILS = build_pattern_details(PATTERN_FILE_PATH)


def init_db():
    with sqlite3.connect(DB_NAME) as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT NOT NULL,
                is_vulnerable BOOLEAN NOT NULL,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
        conn.commit()


def load_ml_models():
    if os.path.exists(MODEL_PATH) and os.path.exists(VECTORIZER_PATH):
        return joblib.load(MODEL_PATH), joblib.load(VECTORIZER_PATH)
    return None, None


model, vectorizer = load_ml_models()
if model is not None and vectorizer is not None:
    print("OK: ML Model loaded successfully!")
else:
    print("WARNING: ML Model not found. Using pattern-based detection only.")


def normalize_input(text):
    if text is None:
        return ""
    return " ".join(str(text).strip().split())


def validate_scan_input(raw_text):
    """
    Returns (errors, warnings, normalized).
    errors: blocking issues; warnings: non-blocking hints.
    """
    errors = []
    warnings = []
    if raw_text is None:
        return ["Request body must include a URL or payload string."], warnings, ""

    text = str(raw_text)
    if "\x00" in text:
        errors.append("Input contains invalid null bytes.")
        return errors, warnings, ""

    normalized = normalize_input(text)
    if not normalized:
        errors.append("Enter a URL, query string, or SQL-like payload to analyze.")
        return errors, warnings, ""

    if len(normalized) > MAX_INPUT_LENGTH:
        errors.append(f"Input must be at most {MAX_INPUT_LENGTH} characters ({len(normalized)} given).")
        return errors, warnings, normalized

    if len(normalized) > 2000:
        warnings.append("Very long input — results are best-effort on substrings.")

    if "://" not in normalized and "?" in normalized and not normalized.lower().startswith("http"):
        warnings.append("Tip: include https:// if this is a full URL.")

    return errors, warnings, normalized


def match_regex_indicators(text):
    """Return list of human-readable labels for matched patterns."""
    hits = []
    for pattern in SQLI_PATTERNS:
        if re.search(pattern, text, re.IGNORECASE):
            hits.append(PATTERN_LABELS.get(pattern, pattern))
    return hits


def match_regex_indicator_details(text):
    hits = []
    for pattern in SQLI_PATTERNS:
        if re.search(pattern, text, re.IGNORECASE):
            d = PATTERN_DETAILS.get(pattern, {})
            hits.append(
                {
                    "id": d.get("id", "unknown"),
                    "label": PATTERN_LABELS.get(pattern, pattern),
                    "pattern": pattern,
                    "category": d.get("category", "general"),
                    "cause": d.get("cause", "Suspicious SQL injection signature matched."),
                }
            )
    return hits


def explain_validation_errors(errors):
    causes = []
    for err in errors:
        e = str(err).lower()
        if "json body" in e:
            causes.append("Cause: request body is not valid JSON.")
        elif "null byte" in e:
            causes.append("Cause: input includes null-byte characters that are blocked.")
        elif "at most" in e and "characters" in e:
            causes.append(f"Cause: payload exceeded the {MAX_INPUT_LENGTH}-character safety limit.")
        elif "enter a url" in e:
            causes.append("Cause: input is empty after trimming whitespace.")
        else:
            causes.append("Cause: request validation failed before scanning.")
    return causes


def detect_with_ml(text):
    if model is None or vectorizer is None:
        return None
    vec = vectorizer.transform([text])
    pred = model.predict(vec)
    return bool(pred[0] == 1)


def run_detection(normalized_text, mode="hybrid"):
    """
    mode: 'model'   — ML classifier only.
          'general' — pattern heuristics only.
          'hybrid'  — ML + pattern heuristics (defensive union).
    Returns (is_vulnerable: bool, indicators: list[str], engine: str).
    """
    indicators = []
    indicator_details = []
    engine_parts = []

    if mode == "full":
        mode = "hybrid"
    if mode == "regex":
        mode = "general"
    if mode not in ("model", "general", "hybrid"):
        mode = "hybrid"

    ml_positive = None
    if mode in ("model", "hybrid"):
        ml_positive = detect_with_ml(normalized_text)
        if ml_positive is True:
            indicators.append("ML classifier flagged possible SQL injection")
            indicator_details.append(
                {
                    "id": "ml_classifier_positive",
                    "label": "ML classifier flagged possible SQL injection",
                    "category": "ml",
                    "cause": "The trained model assigned this input to the SQLi class based on learned token patterns.",
                }
            )
            engine_parts.append("ml")
        elif ml_positive is False:
            engine_parts.append("ml")

    regex_hits = []
    if mode in ("general", "hybrid"):
        regex_hits = match_regex_indicators(normalized_text)
        regex_hit_details = match_regex_indicator_details(normalized_text)
        if regex_hits:
            indicators.extend(regex_hits)
            indicator_details.extend(regex_hit_details)
            engine_parts.append("regex")
        elif mode == "general":
            engine_parts.append("regex")

    if mode == "model":
        is_vulnerable = bool(ml_positive is True)
    else:
        is_vulnerable = len(indicators) > 0
    if not engine_parts:
        engine = "none"
    elif len(engine_parts) == 1:
        engine = engine_parts[0]
    else:
        engine = "+".join(sorted(set(engine_parts)))

    return is_vulnerable, indicators, indicator_details, engine, mode


def save_scan_record(url, is_vulnerable):
    try:
        with sqlite3.connect(DB_NAME) as conn:
            cursor = conn.cursor()
            cursor.execute(
                "INSERT INTO scans (url, is_vulnerable) VALUES (?, ?)",
                (url, bool(is_vulnerable)),
            )
            conn.commit()
        return True
    except Exception as e:
        print(f"Database error: {e}")
        return False


def fetch_scan_rows(limit=None, order_desc=True):
    order = "DESC" if order_desc else "ASC"
    q = f"SELECT id, url, is_vulnerable, timestamp FROM scans ORDER BY timestamp {order}"
    args = ()
    if limit is not None:
        q += " LIMIT ?"
        args = (limit,)
    with sqlite3.connect(DB_NAME) as conn:
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute(q, args)
        return cursor.fetchall()


def _level_from_risk(risk_0_100):
    if risk_0_100 <= 33:
        return "Low"
    if risk_0_100 <= 66:
        return "Medium"
    return "High"


def _level_from_safety(safety_0_100):
    if safety_0_100 >= 67:
        return "High"
    if safety_0_100 >= 34:
        return "Medium"
    return "Low"


def compute_input_risk_scores(is_vulnerable, indicator_details, indicators=None):
    """
    Heuristic 0–100 scores for this single input (not a guarantee of exploitability).
    """
    details = indicator_details or []
    inds = indicators or []
    if not is_vulnerable:
        return {
            "input_risk_index": 14,
            "input_safety_index": 86,
            "input_risk_level": "Low",
            "input_safety_level": "High",
            "risk_summary": "No strong SQLi signals matched under the selected mode; residual risk always exists with heuristics.",
        }

    high = {"destructive", "execution", "mssql-specific", "stacked-queries"}
    med = {"union-based", "blind-time-based", "blind-conditional", "error-based", "schema-enumeration", "fingerprinting"}

    cats = {str(d.get("category", "")).lower().strip() for d in details}
    cats.discard("")
    signal_count = len(details) if details else max(1, len(inds))

    risk = 52 + min(34, signal_count * 8)
    if cats & high:
        risk += 14
    elif cats & med:
        risk += 7
    risk = min(100, int(risk))
    safety = max(0, 100 - risk)

    return {
        "input_risk_index": risk,
        "input_safety_index": safety,
        "input_risk_level": _level_from_risk(risk),
        "input_safety_level": _level_from_safety(safety),
        "risk_summary": f"Flagged with {signal_count} signal(s). Higher scores mean more attacker-style patterns matched—verify with secure coding review.",
    }


def compute_scan_statistics():
    with sqlite3.connect(DB_NAME) as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT COUNT(*) FROM scans")
        total = cursor.fetchone()[0]
        cursor.execute("SELECT COUNT(*) FROM scans WHERE is_vulnerable = 1")
        vulnerable = cursor.fetchone()[0]
    safe = max(0, total - vulnerable)
    if total == 0:
        return {
            "total_scans": total,
            "vulnerable_count": vulnerable,
            "safe_count": safe,
            "project_risk_index": None,
            "project_safety_index": None,
            "project_risk_level": "Unknown",
            "project_safety_level": "Unknown",
            "project_risk_note": "Run scans to see historical risk vs safety across saved results.",
        }

    pr = round(100 * vulnerable / total)
    ps = round(100 * safe / total)
    return {
        "total_scans": total,
        "vulnerable_count": vulnerable,
        "safe_count": safe,
        "project_risk_index": pr,
        "project_safety_index": ps,
        "project_risk_level": _level_from_risk(pr),
        "project_safety_level": _level_from_safety(ps),
        "project_risk_note": "Based on share of flagged vs clean scans in your local history (heuristic, not production risk).",
    }


init_db()


@app.route("/")
def home():
    return render_template("index.html")


@app.route("/api/health", methods=["GET"])
def api_health():
    return jsonify(
        {
            "status": "ok",
            "ml_loaded": model is not None and vectorizer is not None,
            "max_input_length": MAX_INPUT_LENGTH,
        }
    )


@app.route("/api/stats", methods=["GET"])
def api_stats():
    try:
        return jsonify(compute_scan_statistics())
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/validate", methods=["POST"])
def api_validate():
    """Validate input without persisting or running full detection."""
    data = request.get_json(silent=True) or {}
    raw = data.get("url", "")
    errors, warnings, normalized = validate_scan_input(raw)
    return jsonify(
        {
            "valid": len(errors) == 0,
            "errors": errors,
            "warnings": warnings,
            "length": len(normalized),
            "max_length": MAX_INPUT_LENGTH,
        }
    )


@app.route("/scan", methods=["POST"])
def scan():
    data = request.get_json(silent=True)
    if data is None:
        errs = ["Expected JSON body."]
        return jsonify({"ok": False, "errors": errs, "error_causes": explain_validation_errors(errs)}), 400

    raw = data.get("url", "")
    mode = data.get("mode", "hybrid")

    errors, warnings, normalized = validate_scan_input(raw)
    if errors:
        return jsonify(
            {
                "ok": False,
                "errors": errors,
                "warnings": warnings,
                "error_causes": explain_validation_errors(errors),
            }
        ), 400

    is_vulnerable, indicators, indicator_details, engine, mode = run_detection(normalized, mode=mode)
    if mode == "model" and (model is None or vectorizer is None):
        warnings.append("Model mode selected, but trained model is not loaded. Train with python train_model.py.")
    save_scan_record(normalized, is_vulnerable)

    risk_block = compute_input_risk_scores(is_vulnerable, indicator_details, indicators)
    return jsonify(
        {
            "ok": True,
            "vulnerable": is_vulnerable,
            "indicators": indicators,
            "indicator_details": indicator_details,
            "engine": engine,
            "mode": mode,
            "warnings": warnings,
            **risk_block,
        }
    )


@app.route("/api/history", methods=["GET"])
def api_history():
    try:
        rows = fetch_scan_rows(limit=20)
        scans = [dict(row) for row in rows]
        return jsonify(scans)
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/history")
def history():
    scans = fetch_scan_rows(limit=None)
    return render_template("history.html", scans=scans)


if __name__ == "__main__":
    app.run(debug=True)
