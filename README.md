# Intelligent Cyberattack Detection System

An AI-powered Network Intrusion Detection System (NIDS) designed to classify network flows and help users investigate potentially malicious traffic.

## Project Overview

The project combines machine learning, API-based inference, explainable AI, and an interactive dashboard.

### Main Components

- **Machine Learning:** Tuned XGBoost classifier.
- **Dataset:** CICIDS2017-improved, as documented in the project reports.
- **Classification:** 16 classes, including BENIGN and attack categories.
- **Input Features:** 77 selected network-flow features for API inference.
- **Backend API:** FastAPI.
- **Dashboard:** Streamlit.
- **Explainable AI:** SHAP-based feature explanations.
- **Model Artifacts:** Trained XGBoost model, label encoder, and model metadata.

## Repository Structure

```text
Intelligent-Cyberattack-Detection/
├── cyber_api/
│   ├── app/
│   ├── models/
│   ├── scripts/
│   ├── Dockerfile
│   ├── requirements.txt
│   └── README.md
├── Streamlit_06/
│   ├── app.py
│   ├── demo_samples.csv
│   ├── models/
│   ├── requirements.txt
│   └── .streamlit/
├── .gitignore
└── README.md
```

## Requirements

- Python compatible with the pinned or supported package versions.
- pip.
- Git, if cloning the repository.
- Docker, optionally, for running the API container.

## Run the FastAPI Backend

Open PowerShell in the repository root:

```powershell
cd cyber_api
py -3.11 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m uvicorn app.main:app --reload
```

API documentation:

- Swagger UI: http://127.0.0.1:8000/docs
- Health check: http://127.0.0.1:8000/health

See `cyber_api/README.md` for the documented endpoints and request formats.

## Run the Streamlit Dashboard

Open a **second PowerShell window** in the repository root:

```powershell
cd Streamlit_06
py -3.11 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m streamlit run app.py
```

Streamlit will print the local dashboard URL in the terminal.

## API Capabilities

The API documentation describes endpoints for:

- Health and model information.
- Listing the model's input features.
- Predicting a class for one network flow.
- Returning SHAP-based explanations.
- Batch prediction.
- CSV-based prediction.

Refer to the API's Swagger documentation for the exact request schemas and supported options.

## Demo Data and Limitations

The Streamlit directory includes `demo_samples.csv` for demonstration purposes.

A dashboard demonstration using sample or replayed data should not be interpreted as live network packet capture or production monitoring. Live traffic ingestion and deployment capabilities must be verified separately.

## Model Evaluation

The project reports include evaluation results for the classifier. Metrics may differ between reports or evaluation setups; consult the accompanying reports and verify the final evaluation protocol before using a single number as the definitive performance claim.

## Security and Responsible Use

- Use authorized datasets and networks only.
- Do not commit credentials, API keys, or private configuration files.
- Treat model predictions as detection signals requiring appropriate validation, not as conclusive proof of an attack.

## Project Documentation

The project documentation pack covers:

- Project planning.
- Stakeholder analysis.
- Database design proposal.
- UI/UX design.
- System architecture and implementation notes.

## License

No license has been specified yet. Add an appropriate license before allowing others to reuse or redistribute the project.
