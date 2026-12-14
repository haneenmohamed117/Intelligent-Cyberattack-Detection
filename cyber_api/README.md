# Cyberattack Detection API (FastAPI)

Model: XGBoost Tuned (Sqrt Weights) — 77 CICIDS2017-improved flow features, 16 classes, SHAP explanations.

## Run
```bash
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt
uvicorn app.main:app --reload
```
Open http://127.0.0.1:8000/docs (Swagger UI).

## Endpoints
| Method | Path | Purpose |
|---|---|---|
| GET | /health | server + model status |
| GET | /model-info | classes, metrics |
| GET | /features | the 77 feature names |
| POST | /predict | one flow -> class + confidence |
| POST | /predict/explain?top_k=5 | one flow + SHAP top features |
| POST | /predict/batch | `{"flows":[{...},{...}]}` (max 5000) |
| POST | /predict/csv | upload CSV (extra columns like Label ignored) |

Request body for single flow = flat JSON: `{"Flow Duration": 60812, ...}`. Missing features are
median-imputed (up to 50% missing allowed); unknown feature names return 422.

## Test with real data
```bash
python scripts/smoke_test.py path/to/test.parquet
```

## Docker
```bash
docker build -t cyber-api . && docker run -p 8000:8000 cyber-api
```
