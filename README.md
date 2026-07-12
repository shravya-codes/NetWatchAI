# 🕵️ NetWatchAI

**AI-powered network intrusion detection — catches attacks in real time, explains them clearly, and doesn't bore analysts to death.**
Built for SOC teams and security learners who want fast, multi-class threat detection with a UI people actually enjoy using.

## 🌟 Key Features
- **5-Class Intrusion Detection**: Classifies traffic into Normal, DoS, Probe, R2L, and U2R — not just "attack or not," so triage is faster and more precise
- **Live Threat Gauge**: Interactive Plotly gauge visualizes real-time threat severity at a glance
- **Batch CSV Scan**: Upload a full CSV of network traffic and scan hundreds of records in one go — built for real-world SOC workflows, not just single-record demos
- **Downloadable PDF Reports**: Export scan results as a clean PDF — ready to share with a team or attach to an incident report
- **Meme-Based UI**: Results and alerts are presented with personality — makes the tool memorable, not just functional
- **Scan Dashboard**: Central dashboard to view, filter, and review all detection results in one place

## 📊 Quick Stats
| Metric | Value |
|--------|-------|
| Accuracy | 100% |
| Precision | 1.00 (macro avg) |
| Recall | 1.00 (macro avg) |
| F1-Score | 1.00 (macro avg) |
| Dataset | Synthetic — 15,000 generated network connections, modeled after NSL-KDD attack patterns | 
| Classes | DoS, Probe, R2L, U2R, Normal |

## 🚀 Live Demo
👉 **[Try it now](https://netwatchai.streamlit.app/)**
*(update this link if your actual deployed URL is different)*

## 🛠️ Tech Stack
- **Model**: **[FILL IN — e.g. Random Forest / XGBoost]**
- **Frontend**: Streamlit
- **Visualization**: Plotly
- **Report Generation**: PDF export

## 📦 Installation

### Prerequisites
- Python 3.9+
- pip or conda

### Setup
```bash
# Clone the repo
git clone https://github.com/shravya-codes/NetWatchAI.git
cd NetWatchAI

# Install dependencies
pip install -r requirements.txt

# Run the app
streamlit run app.py
```

## 🧠 How It Works
1. Upload a CSV of network traffic data (or scan a single record manually)
2. The model classifies each entry into one of 5 traffic categories
3. Results appear on the live threat gauge and dashboard
4. Download a full PDF report of the scan for documentation or sharing

## ⚠️ Limitations
- Trained on synthetic data generated to mirror NSL-KDD-style attack patterns (chosen over raw NSL-KDD/KDD99 for cleaner CSV workflows and full control over class balance) — real-world traffic is noisier, so performance on live captured data may differ from the 100% seen here
- 100% accuracy reflects clean class separation in the synthetic generation logic, not a claim of production-level robustness; next step is testing against real or noisier traffic samples
- **[FILL IN — anything else you know is a gap, e.g. real-time packet capture not yet supported]**

## 🔗 Links
- Live App: [netwatchai.streamlit.app](https://netwatchai.streamlit.app/)
- GitHub: [shravya-codes/NetWatchAI](https://github.com/shravya-codes/NetWatchAI)
