import os
import sys
import joblib
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import train_test_split


BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA_PATH = os.path.join(BASE_DIR, "data", "dataset_5971.csv")
MODEL_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "model")
TFIDF_PATH = os.path.join(MODEL_DIR, "tfidf.joblib")
LOGREG_PATH = os.path.join(MODEL_DIR, "logreg.joblib")


def main():
    if not os.path.exists(DATA_PATH):
        print(f"Error: Dataset not found at {DATA_PATH}")
        sys.exit(1)

    with open(DATA_PATH, "r", encoding="utf-8", errors="replace") as f:
        total_lines = sum(1 for _ in f)
    expected_data_rows = max(0, total_lines - 1)

    df = pd.read_csv(
        DATA_PATH,
        usecols=["LABEL", "TEXT"],
        encoding="utf-8",
        on_bad_lines="skip",
    )
    rows_loaded = len(df)
    rows_skipped = max(0, expected_data_rows - rows_loaded)

    df = df.dropna(subset=["TEXT"])
    df["TEXT"] = df["TEXT"].astype(str)
    df = df[df["TEXT"].str.strip() != ""].copy()

    df["LABEL"] = df["LABEL"].astype(str).str.strip().str.lower().replace({"smishing": "spam"})

    print(f"Rows loaded: {rows_loaded}")
    print(f"Rows skipped by on_bad_lines: {rows_skipped}")
    print("LABEL.value_counts():")
    label_counts = df["LABEL"].value_counts()
    print(label_counts)

    unique_labels = set(df["LABEL"].dropna().astype(str).unique())
    if unique_labels != {"ham", "spam"}:
        print(f"Unexpected LABEL values found: {sorted(unique_labels)}")
        print("Stopping without training.")
        sys.exit(1)

    df["LABEL"] = df["LABEL"].map({"ham": 0, "spam": 1})

    X_train, X_test, y_train, y_test = train_test_split(
        df["TEXT"],
        df["LABEL"],
        test_size=0.2,
        random_state=42,
        stratify=df["LABEL"],
    )

    vectorizer = TfidfVectorizer(
        lowercase=True,
        stop_words="english",
        max_features=5000,
    )
    X_train_vec = vectorizer.fit_transform(X_train)
    X_test_vec = vectorizer.transform(X_test)

    model = LogisticRegression(max_iter=1000)
    model.fit(X_train_vec, y_train)

    y_pred = model.predict(X_test_vec)
    print(f"Accuracy:  {accuracy_score(y_test, y_pred):.4f}")
    print(f"Precision: {precision_score(y_test, y_pred):.4f}")
    print(f"Recall:    {recall_score(y_test, y_pred):.4f}")
    print(f"F1 Score:  {f1_score(y_test, y_pred):.4f}")
    print("Confusion Matrix:")
    print(confusion_matrix(y_test, y_pred))

    os.makedirs(MODEL_DIR, exist_ok=True)
    joblib.dump(vectorizer, TFIDF_PATH)
    joblib.dump(model, LOGREG_PATH)
    print(f"Saved vectorizer to {TFIDF_PATH}")
    print(f"Saved model to {LOGREG_PATH}")


if __name__ == "__main__":
    main()
