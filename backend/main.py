from pathlib import Path

import joblib
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

try:
    from .regional import detect_script, regional_hits
except ImportError:
    from regional import detect_script, regional_hits

try:
    from .threat_intel import check_urls
except ImportError:
    from threat_intel import check_urls


BASE_DIR = Path(__file__).parent
TFIDF_PATH = BASE_DIR / "model" / "tfidf.joblib"
LOGREG_PATH = BASE_DIR / "model" / "logreg.joblib"

tfidf_vectorizer = joblib.load(TFIDF_PATH)
logreg_model = joblib.load(LOGREG_PATH)


class AnalyzeRequest(BaseModel):
    text: str


class ThreatIntelRequest(BaseModel):
    urls: list[str]


app = FastAPI()

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.post("/analyze")
def analyze(request: AnalyzeRequest):
    text = request.text[:5000]
    features = tfidf_vectorizer.transform([text])
    probabilities = logreg_model.predict_proba(features)[0]

    classes = list(logreg_model.classes_)
    spam_index = classes.index(1) if 1 in classes else 1
    ml_score = float(probabilities[spam_index])
    ml_score = max(0.0, min(1.0, ml_score))
    label = "spam" if ml_score >= 0.5 else "ham"

    coefficients = logreg_model.coef_
    coefficients = coefficients[0] if coefficients.ndim == 2 else coefficients
    feature_names = tfidf_vectorizer.get_feature_names_out()

    contributions = []
    row = features.tocsr()
    for index, value in zip(row.indices, row.data):
        contribution = float(value) * float(coefficients[index])
        if contribution > 0:
            contributions.append((contribution, str(feature_names[index])))

    contributions.sort(key=lambda item: item[0], reverse=True)
    excluded_terms = {"http", "https", "www", "com", "org", "net", "html", "php"}
    top_terms = [
        term
        for _, term in contributions
        if len(term) >= 3 and not term.isdigit() and term.lower() not in excluded_terms
    ][:5]

    return {
        "ml_score": ml_score,
        "label": label,
        "top_terms": top_terms,
        "language": detect_script(text),
        "regional_hits": regional_hits(text),
    }


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/threat-intel")
def threat_intel(request: ThreatIntelRequest):
    return {"results": check_urls(request.urls)}
