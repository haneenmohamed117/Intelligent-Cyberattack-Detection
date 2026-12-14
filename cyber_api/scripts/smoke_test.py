"""Usage:  python scripts/smoke_test.py path/to/test.parquet
Run the server first:  uvicorn app.main:app --reload"""
import sys
import numpy as np
import pandas as pd
import requests

BASE = "http://127.0.0.1:8000"
df = pd.read_parquet(sys.argv[1])
feats = requests.get(f"{BASE}/features").json()["features"]

for label in ["BENIGN", "DDoS", "Portscan", "FTP-Patator"]:
    row = df[df["Label"] == label].iloc[0][feats].astype(float)
    row = row.replace([np.inf, -np.inf], np.nan)
    payload = {k: (None if pd.isna(v) else float(v)) for k, v in row.items()}
    j = requests.post(f"{BASE}/predict/explain", json=payload, params={"top_k": 3}).json()
    print(f"true={label:12} -> pred={j.get('prediction')} ({j.get('confidence_percentage')}%)")
