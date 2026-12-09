"""NIDS Live Monitor - Streamlit SOC-style dashboard for the XGBoost model.
Run:  streamlit run app.py
Needs:  models/xgb_best_model.joblib, models/label_encoder.joblib, models/model_metadata.json
        demo_samples.csv (77 feature columns + 'Label')
"""
import os, random, time
from collections import Counter
from datetime import datetime
import altair as alt, joblib, json, numpy as np, pandas as pd, requests, streamlit as st

st.set_page_config(page_title="NIDS Live Monitor", page_icon="🛡️", layout="wide")

SEV = {"BENIGN": "None",
       "Heartbleed": "Critical", "Infiltration": "Critical", "Botnet": "Critical", "Web Attack - SQL Injection": "Critical",
       "DDoS": "High", "DoS Hulk": "High", "DoS GoldenEye": "High", "Infiltration - Portscan": "High",
       "Web Attack - Brute Force": "High", "Web Attack - XSS": "High",
       "FTP-Patator": "Medium", "SSH-Patator": "Medium", "Portscan": "Medium",
       "DoS Slowloris": "Medium", "DoS Slowhttptest": "Medium"}
SEV_COLOR = {"None": "#3B4A63", "Medium": "#E3B341", "High": "#F0883E", "Critical": "#F85149"}
RANK = {"Critical": 0, "High": 1, "Medium": 2, "None": 3}

def sev(label):  # tolerant match: exact, then substring, else Medium
    if label in SEV: return SEV[label]
    l = label.lower()
    for k, v in SEV.items():
        if k.lower() in l or l in k.lower(): return v
    return "Medium"

st.markdown("""<style>
.stApp{background-color:#0B1220;
 background-image:radial-gradient(900px 500px at 88% -8%,rgba(76,154,255,.16),transparent 60%),
  radial-gradient(700px 420px at 0% 105%,rgba(248,81,73,.09),transparent 60%),
  linear-gradient(rgba(76,154,255,.045) 1px,transparent 1px),
  linear-gradient(90deg,rgba(76,154,255,.045) 1px,transparent 1px);
 background-size:auto,auto,44px 44px,44px 44px;background-attachment:fixed}
[data-testid="stHeader"]{background:transparent}
[data-testid="stStatusWidget"],.stAppDeployButton{display:none}
[data-testid="stSidebar"]{background:rgba(9,14,27,.94);border-right:1px solid #1E2B45}
.block-container{padding-top:3.5rem;max-width:1500px}
.kpi{background:#121B2E;border:1px solid #1E2B45;border-radius:10px;padding:14px 16px}
.kpi .v{font-size:1.9rem;font-weight:650;line-height:1.1}.kpi .l{font-size:.8rem;color:#8EA0BD}
.pill{padding:3px 12px;border-radius:99px;font-size:.8rem;font-weight:600}
.hdr{display:flex;align-items:center;justify-content:space-between;margin-bottom:.6rem}
.hdr h2{margin:0;font-size:1.35rem}
</style>""", unsafe_allow_html=True)

# ---------- resources ----------
@st.cache_resource
def load_model():
    d = "models"
    m = joblib.load(f"{d}/xgb_best_model.joblib"); le = joblib.load(f"{d}/label_encoder.joblib")
    feats = json.load(open(f"{d}/model_metadata.json"))["selected_features"]
    return m, le, feats

@st.cache_data
def load_samples(path_or_buf):
    df = pd.read_csv(path_or_buf); df.columns = df.columns.str.strip()
    return df.replace([np.inf, -np.inf], np.nan)

@st.cache_resource
def get_explainer():
    import shap
    m, _, _ = load_model()
    return shap.TreeExplainer(m.named_steps["clf"])

def predict(X, api_url=None):
    """Returns (labels, confidences). Local model by default; FastAPI if api_url is set."""
    m, le, feats = load_model()
    if api_url:  # ADJUST to your FastAPI contract if it differs
        r = requests.post(f"{api_url}/predict", json={"data": X[feats].fillna(0).values.tolist()}, timeout=60)
        r.raise_for_status(); out = r.json()
        return out["predictions"], out.get("confidence", [1.0] * len(X))
    p = m.predict_proba(X[feats].astype("float32"))
    return list(le.inverse_transform(p.argmax(1))), list(p.max(1))

# ---------- sidebar ----------
with st.sidebar:
    st.markdown("### Controls")
    c1, c2 = st.columns(2)
    if c1.button("▶ Start", use_container_width=True): st.session_state.running = True
    if c2.button("⏸ Pause", use_container_width=True): st.session_state.running = False
    if st.button("↺ Reset", use_container_width=True):
        for k in ("log", "counts", "timeline", "lat", "idx"): st.session_state.pop(k, None)
    speed = st.slider("Flows per second", 1, 20, 5)
    attack_mix = st.slider("Attack intensity (%)", 0, 60, 15)
    api_url = st.text_input("FastAPI URL (optional)", "", placeholder="http://127.0.0.1:8000").strip() or None
    up = st.file_uploader("Samples CSV", type="csv")

ss = st.session_state
ss.setdefault("running", False); ss.setdefault("log", []); ss.setdefault("counts", Counter())
ss.setdefault("timeline", []); ss.setdefault("lat", []); ss.setdefault("idx", 0)

src = up or ("demo_samples.csv" if os.path.exists("demo_samples.csv") else None)
if src is None: st.info("Put demo_samples.csv next to app.py or upload it from the sidebar."); st.stop()
data = load_samples(src)
benign_pool = data[data["Label"].str.upper() == "BENIGN"].reset_index(drop=True)
attack_pool = data[data["Label"].str.upper() != "BENIGN"].reset_index(drop=True)
ATTACKERS = {}

def fake_ip(attack):
    if attack:
        return ATTACKERS.setdefault(attack, [f"185.{random.randint(10,250)}.{random.randint(1,250)}.{random.randint(1,250)}" for _ in range(3)])[random.randrange(3)]
    return f"192.168.{random.randint(0,5)}.{random.randint(2,250)}"

def step():
    n = speed; pick = []
    for _ in range(n):
        pool = attack_pool if (random.random() * 100 < attack_mix and len(attack_pool)) else benign_pool
        pick.append(pool.iloc[random.randrange(len(pool))])
    X = pd.DataFrame(pick); t0 = time.time()
    try: labels, conf = predict(X, api_url)
    except Exception as e: ss.running = False; st.error(f"Prediction failed: {e}"); return
    ss.lat.append((time.time() - t0) * 1000 / n); now = datetime.now()
    b = a = 0
    attack_type_counts = Counter()
    for (_, row), lab, cf in zip(X.iterrows(), labels, conf):
        s = sev(lab); atk = lab.upper() != "BENIGN"; b += not atk; a += atk; ss.counts[lab] += 1
        if atk:
            attack_type_counts[lab] += 1
        ss.log.append({"Time": now.strftime("%H:%M:%S"), "Source IP": fake_ip(lab if atk else None), "Destination": f"10.0.0.{random.randint(2,30)}",
                       "Prediction": lab, "Confidence": round(float(cf) * 100, 1), "Severity": s, "True label": row["Label"], "_row": row.drop("Label")})
    attack_types_text = ", ".join(f"{name} ({count})" for name, count in attack_type_counts.most_common()) or "None"
    ss.timeline.append({"t": now, "Benign": b, "Attack": a, "Attack types": attack_types_text}); ss.log, ss.timeline = ss.log[-400:], ss.timeline[-90:]

def kpi(col, label, value, color="#E6EDF7"):
    col.markdown(f'<div class="kpi"><div class="v" style="color:{color}">{value}</div><div class="l">{label}</div></div>', unsafe_allow_html=True)

# ---------- header ----------
live_pill = ('<span class="pill" style="background:#12361F;color:#3FB950">● LIVE</span>' if ss.running
             else '<span class="pill" style="background:#2A3347;color:#8EA0BD">PAUSED</span>')
st.markdown(f'<div class="hdr"><h2>🛡️ Network Intrusion Detection - Live Monitor</h2>{live_pill}</div>', unsafe_allow_html=True)
tab_live, tab_inv, tab_model = st.tabs(["Live traffic", "Investigate alert", "Model"])

with tab_live:
    @st.fragment(run_every=1)
    def live():
        if ss.running: step()
        tot = sum(ss.counts.values()); atk = tot - ss.counts.get("BENIGN", 0)
        k = st.columns(5)
        kpi(k[0], "Flows analysed", f"{tot:,}"); kpi(k[1], "Benign", f"{tot-atk:,}", "#3FB950")
        kpi(k[2], "Attacks detected", f"{atk:,}", "#F85149" if atk else "#E6EDF7")
        kpi(k[3], "Attack rate", f"{(atk/tot*100 if tot else 0):.1f}%")
        kpi(k[4], "Avg latency / flow", f"{(np.mean(ss.lat[-20:]) if ss.lat else 0):.1f} ms")
        st.write("")
        l, r = st.columns([2, 1])
        if ss.timeline:
            # Keep the two original chart series/colors, but attach the predicted
            # attack names to each timestamp so they appear in the hover tooltip.
            tl_rows = []
            for item in ss.timeline:
                for traffic_type in ("Benign", "Attack"):
                    tl_rows.append({"t": item["t"], "Type": traffic_type,
                                    "Flows": item[traffic_type],
                                    "Attack types": item.get("Attack types", "None") if traffic_type == "Attack" else "—"})
            tl = pd.DataFrame(tl_rows)
            ch = alt.Chart(tl).mark_area(opacity=.75, line=True).encode(
                x=alt.X("t:T", title="Time (HH:MM:SS)", axis=alt.Axis(format="%H:%M:%S", tickCount=6, labelAngle=-35)),
                y=alt.Y("Flows:Q", stack=True, title="Flows per second"),
                color=alt.Color("Type:N", scale=alt.Scale(domain=["Benign", "Attack"], range=["#2F6FEB", "#F85149"]), legend=alt.Legend(orient="top", title=None)),
                tooltip=[alt.Tooltip("t:T", title="Time", format="%H:%M:%S"), alt.Tooltip("Type:N", title="Traffic type"),
                         alt.Tooltip("Flows:Q", title="Flows"), alt.Tooltip("Attack types:N", title="Detected attack types")]
            ).properties(height=260, title="Traffic per second")
            l.altair_chart(ch, use_container_width=True)
        atk_counts = {k2: v for k2, v in ss.counts.items() if k2.upper() != "BENIGN"}
        if atk_counts:
            dd = pd.DataFrame({"Attack": list(atk_counts), "n": list(atk_counts.values())})
            r.altair_chart(alt.Chart(dd).mark_bar().encode(x=alt.X("n:Q", title="Flows", axis=alt.Axis(tickMinStep=1, format="d")),
                           y=alt.Y("Attack:N", sort="-x", title=None, axis=alt.Axis(labelLimit=220, labelOverlap=False)),
                           color=alt.value("#F0883E")).properties(height=max(260, 28*len(atk_counts)+40), title="Attack types"), use_container_width=True)
        else: r.caption("No attacks detected yet.")
        st.markdown("##### Alert feed")
        alerts = [x for x in ss.log if x["Severity"] != "None"][-12:][::-1]
        if alerts:
            fd = pd.DataFrame(alerts)[["Time", "Source IP", "Destination", "Prediction", "Confidence", "Severity"]]
            st.dataframe(fd.style.map(lambda v: f"color:{SEV_COLOR.get(v,'inherit')};font-weight:600", subset=["Severity"]),
                         hide_index=True, use_container_width=True,
                         column_config={"Confidence": st.column_config.NumberColumn("Confidence", format="%.1f%%")})
        else: st.caption("Waiting for alerts…  press Start in the sidebar.")
    live()

with tab_inv:
    @st.fragment
    def inv():
        st.button("↻ Refresh alerts", key="refresh_alerts")
        alerts = [x for x in ss.log if x["Severity"] != "None"][::-1][:50]
        if not alerts: st.info("No alerts yet. Start the stream, then come back here.")
        else:
            opts = {f'{a["Time"]}  {a["Prediction"]}  from {a["Source IP"]}': a for a in alerts}
            a = opts[st.selectbox("Select an alert", list(opts))]
            c1, c2, c3 = st.columns(3)
            kpi(c1, "Predicted class", a["Prediction"], SEV_COLOR[a["Severity"]]); kpi(c2, "Confidence", f'{a["Confidence"]}%'); kpi(c3, "Severity", a["Severity"], SEV_COLOR[a["Severity"]])
            st.markdown("##### Why did the model flag this flow?")
            try:
                m, le, feats = load_model(); x = m[:-1].transform(pd.DataFrame([a["_row"]])[feats].astype("float32"))
                sv = get_explainer()(x).values; ci = list(le.classes_).index(a["Prediction"])
                vals = sv[0, :, ci] if sv.ndim == 3 else sv[0]
                ex = pd.DataFrame({"Feature": feats, "SHAP": vals, "Value": x[0]}); ex = ex.reindex(ex.SHAP.abs().sort_values(ascending=False).index).head(10)
                st.altair_chart(alt.Chart(ex).mark_bar().encode(x="SHAP:Q", y=alt.Y("Feature:N", sort=None, title=None),
                    color=alt.condition(alt.datum.SHAP > 0, alt.value("#F85149"), alt.value("#2F6FEB")), tooltip=["Feature", "SHAP", "Value"]).properties(height=320), use_container_width=True)
                top = ex[ex.SHAP > 0].head(3)["Feature"].tolist() or ex.head(3)["Feature"].tolist()
                st.markdown(f'The model classified this flow as **{a["Prediction"]}** with **{a["Confidence"]}%** confidence, mainly because of '
                            + ", ".join(f"**{f}**" for f in top[:-1]) + (" and " if len(top) > 1 else "") + f"**{top[-1]}**.")
                st.caption("Red pushes the model toward this class, blue pushes away (SHAP values).")
            except Exception as e: st.warning(f"Explanation unavailable: {e}")
    inv()

with tab_model:
    st.markdown("##### Deployed model: XGBoost (Tuned, 77 behavioural features, no ports)")
    st.dataframe(pd.DataFrame({"Model": ["XGBoost (Tuned)", "MLP"], "Val macro-F1": [0.9709, 0.9091],
        "Test macro-F1": ["0.8681", "0.8540"], "False alarms (test)": ["5", "580"]}), hide_index=True, use_container_width=True)
    st.caption("XGBoost was chosen for deployment: far fewer false alarms and a lighter model, with near-equal attack detection.")
