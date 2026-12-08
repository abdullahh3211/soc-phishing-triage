"""Train and compare phishing/spam text classifiers on every CSV in data/."""
import json
from pathlib import Path
import shutil

import joblib
import pandas as pd
from sklearn.calibration import CalibratedClassifierCV
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression, SGDClassifier
from sklearn.metrics import confusion_matrix, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.svm import LinearSVC

try:
  from enrich import sanitize_for_ml
except ImportError:
  from src.enrich import sanitize_for_ml

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
MODEL_PATH = BASE_DIR / "models" / "model.pkl"
METRICS_PATH = BASE_DIR / "models" / "metrics.json"

CANDIDATES = {
    "logreg": lambda: LogisticRegression(max_iter=1000, class_weight="balanced"),
    "linearsvc": lambda: CalibratedClassifierCV(LinearSVC(class_weight="balanced")),
    "sgd": lambda: SGDClassifier(
        loss="modified_huber", class_weight="balanced", random_state=42),
}


def build(name):
  return Pipeline([
      ("tfidf", TfidfVectorizer(stop_words="english", ngram_range=(1, 2),
                                max_features=50000, sublinear_tf=True)),
      ("clf", CANDIDATES[name]()),
  ])


def load_data() -> pd.DataFrame:
  frames = []
  for path in sorted(DATA_DIR.glob("*.csv")):
    df = pd.read_csv(path, low_memory=False)
    if not {"body", "label"} <= set(df.columns):
      print(f"Skipping {path.name}: needs 'body' and 'label' columns")
      continue
    subject = df["subject"].fillna("") if "subject" in df.columns else ""
    label = pd.to_numeric(df["label"], errors="coerce")
    raw_text = (subject + " " + df["body"].fillna("")).astype(str).str.strip()
    part = pd.DataFrame({
        "text": raw_text.map(sanitize_for_ml),
        "label": label,
        "source": path.stem,
    })
    part = part[part["label"].isin([0, 1]) & (part["text"] != "")]
    print(f"{path.name}: {len(part)} rows, {int(part['label'].sum())} labelled 1")
    frames.append(part)
  if not frames:
    raise FileNotFoundError(f"No usable CSV files in {DATA_DIR}")
  data = pd.concat(frames).drop_duplicates("text").reset_index(drop=True)
  data["label"] = data["label"].astype(int)
  return data


def score(model, test):
  pred = model.predict(test["text"])
  y = test["label"]
  tn, fp, fn, tp = confusion_matrix(y, pred, labels=[0, 1]).ravel()
  return {
      "precision": round(float(precision_score(y, pred, zero_division=0)), 4),
      "recall": round(float(recall_score(y, pred, zero_division=0)), 4),
      "f1": round(float(f1_score(y, pred, zero_division=0)), 4),
      "tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp),
  }


def main():
  data = load_data()
  sources = sorted(data["source"].unique())
  if len(sources) > 1:
    # Hold out one whole source at a time: closer to unseen real-world mail
    method = "leave-one-source-out"
    splits = [(s, data[data.source != s], data[data.source == s]) for s in sources]
    splits = [x for x in splits if x[1].label.nunique() == 2]
  else:
    method = "random 80/20 (one source only, likely optimistic)"
    train, test = train_test_split(
        data, test_size=0.2, random_state=42, stratify=data.label)
    splits = [(sources[0], train, test)]

  print(f"\nEvaluation: {method}")
  results = {}
  for name in CANDIDATES:
    per_split = {}
    for held_out, train, test in splits:
      model = build(name).fit(train["text"], train["label"])
      per_split[held_out] = score(model, test)
      print(f"{name:10} {held_out:15} {per_split[held_out]}")
    mean_f1 = sum(r["f1"] for r in per_split.values()) / len(per_split)
    results[name] = {"mean_f1": round(mean_f1, 4), "splits": per_split}

  best = max(results, key=lambda n: results[n]["mean_f1"])
  print(f"\nBest: {best} (mean F1 {results[best]['mean_f1']})")

  MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
  if MODEL_PATH.exists():
    shutil.copy(MODEL_PATH, MODEL_PATH.with_name("model_previous.pkl"))
  joblib.dump(build(best).fit(data["text"], data["label"]), MODEL_PATH)
  METRICS_PATH.write_text(json.dumps(
      {"evaluation": method, "best": best, "rows": len(data),
       "results": results}, indent=2), encoding="utf-8")
  print(f"Saved {MODEL_PATH} and {METRICS_PATH}")


if __name__ == "__main__":
  main()