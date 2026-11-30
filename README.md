# 🛡️ AI Agents as Autonomous Phishing Email Detectors

A multi-agent, explainable AI system that analyzes emails (`.eml` upload or pasted text) and determines whether they are **Legitimate**, **Spam**, or **Phishing** — with a transparent, reproducible 0–100 risk score, attack-type classification, highlighted suspicious content, a possible attack-chain visualization, incident-response guidance, and downloadable PDF reports.

Built as a college mini-project.

---

## 1. Features

* **Multi-agent pipeline:** Email Parsing → ML/NLP → Sender/URL/Attachment/Content analysis → Attack-Type Classification → Deterministic Risk Scoring → Local LLM Explanation → Remediation guidance.

* **0–100 risk score** with a fully documented, deterministic formula (see `docs/methodology.md`).

* **Attack-type classification:** Credential Harvesting, BEC/CEO Fraud, Financial Scam, Tech Support Scam, Lottery/Prize Scam, Delivery Scam, Other/Unknown.

* **Static URL analysis:** HTTPS, IP-literal URLs, shorteners, suspicious TLDs, look-alike/typosquat domains, login/credential keywords, encoding, and URL length.

  **No links are ever visited.**

* **Static sender analysis:** Domain mismatch, display-name/domain brand impersonation, free-email providers, SPF/DKIM/DMARC indicators only if present in the email's own headers.

* **Static attachment analysis:** Dangerous/macro-enabled extensions, double extensions, and archives.

  **Attachments are never opened or executed.**

* **Suspicious-language detector:** Highlights urgency, threats, credential/financial/OTP requests, impersonation, and account-suspension language.

* **Local LLM-powered plain-language explanation:** Uses **Ollama with Llama 3.2** to generate an understandable explanation of the already-computed security findings.

* **Deterministic verdict protection:** The local LLM does not determine or override the phishing verdict, risk score, or severity. These are produced by the deterministic analysis and risk-scoring pipeline.

* **"Possible Attack Chain" visualization** for different attack types.

* **"I Already Clicked" incident-response module** with scenario-specific defensive guidance.

* **SQLite-backed analysis history** and a live security dashboard with Plotly charts.

* **Downloadable PDF security reports** using ReportLab.

* **Four ML models:** Logistic Regression, Multinomial Naive Bayes, Random Forest, and Linear SVM.

* **Real computed metrics:** Accuracy, precision, recall, F1, and ROC-AUC are calculated during model training.

* **Unit tests** for the parser, URL analyzer, risk engine, and agents.

---

## 2. Architecture

See [`docs/architecture.md`](docs/architecture.md) for the full pipeline diagram, and [`docs/methodology.md`](docs/methodology.md) for the exact scoring formula.

```text
Email
  ↓
Email Parser
  ↓
┌───────────────────────────────────────────────┐
│ ML Agent                                      │
│ Sender Agent                                  │
│ URL Agent                                     │
│ Attachment Agent                              │
│ Content Agent                                 │
└───────────────────────────────────────────────┘
  ↓
Attack-Type Classifier
  ↓
Deterministic Risk Scoring Agent
  ↓
Final Verdict + Risk Score
  ↓
Explanation Agent
  ↓
Local LLM (Ollama + Llama 3.2)
  ↓
Remediation Agent
```

### Important Design Principle

The local LLM is used as an **Explanation Agent**.

It receives structured findings produced by the security-analysis agents and explains them in plain language.

The LLM does **not** independently decide whether an email is phishing and cannot override the deterministic risk score or final verdict.

---

## 3. AI-Agent Architecture

| Agent                             | File                          | Responsibility                                            |
| --------------------------------- | ----------------------------- | --------------------------------------------------------- |
| Email Analysis Agent              | `agents/email_agent.py`       | Parses `.eml`/pasted email into structured data           |
| ML/NLP Detection Agent            | `agents/ml_agent.py`          | TF-IDF + trained classifier → phishing probability        |
| Sender Analysis Agent             | `agents/sender_agent.py`      | Domain mismatch, impersonation, SPF/DKIM/DMARC indicators |
| URL Analysis Agent                | `agents/url_agent.py`         | Static link-risk analysis                                 |
| Attachment Threat Analyzer        | `agents/attachment_agent.py`  | Static filename/extension/MIME checks                     |
| Content/Suspicious Language Agent | `agents/content_agent.py`     | Social-engineering phrase detection                       |
| Attack-Type Classification Agent  | `agents/attack_classifier.py` | Rule-based attack-type scoring                            |
| Risk Scoring Agent                | `agents/risk_agent.py`        | Deterministic 0–100 score and verdict                     |
| Explanation Agent                 | `agents/explanation_agent.py` | Local LLM explanation using Ollama + Llama 3.2            |
| Remediation Agent                 | `agents/remediation_agent.py` | Attack chain + incident-response guidance                 |
| Orchestrator                      | `agents/orchestrator.py`      | Coordinates all agents into one analysis pipeline         |

---

## 4. Technology Stack

* Python 3.11+
* Streamlit
* scikit-learn
* pandas
* NumPy
* SQLite
* Plotly
* ReportLab
* Ollama
* Llama 3.2
* python-dotenv

---

## 5. Folder Structure

```text
AI_Phishing_Detector/

├── app.py
├── pages/
│   ├── 1_Analyze_Email.py
│   ├── 2_Results.py
│   ├── 3_Dashboard.py
│   ├── 4_History.py
│   ├── 5_Reports.py
│   ├── 6_About.py
│   └── ...
│
├── agents/
│   ├── email_agent.py
│   ├── ml_agent.py
│   ├── sender_agent.py
│   ├── url_agent.py
│   ├── attachment_agent.py
│   ├── content_agent.py
│   ├── attack_classifier.py
│   ├── risk_agent.py
│   ├── explanation_agent.py
│   ├── remediation_agent.py
│   └── orchestrator.py
│
├── ml/
│   ├── train_model.py
│   ├── preprocess.py
│   ├── generate_sample_data.py
│   └── models/
│
├── security/
│   ├── url_analyzer.py
│   ├── sender_analyzer.py
│   ├── attachment_analyzer.py
│   └── security_rules.py
│
├── utils/
│   ├── email_parser.py
│   ├── text_cleaner.py
│   └── helpers.py
│
├── database/
│   ├── database.py
│   └── schema.sql
│
├── reports/
│   └── pdf_report.py
│
├── data/
│   ├── dataset.csv
│   ├── dataset_raw.csv
│   ├── sample_emails.csv
│   └── README.md
│
├── sample_data/
│   └── synthetic .eml files
│
├── tests/
│   └── unit tests
│
├── docs/
│   ├── architecture.md
│   ├── methodology.md
│   └── security.md
│
├── requirements.txt
├── .env.example
└── .gitignore
```

---

## 6. Installation — Windows

Open Command Prompt and run:

```bat
cd AI_Phishing_Detector

python -m venv venv

venv\Scripts\activate

pip install -r requirements.txt
```

### macOS/Linux

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

---

## 7. Ollama + Llama 3.2 Setup

PhishBuster uses a **local LLM through Ollama** for the Explanation Agent.

No Gemini API key or other cloud LLM API key is required.

### Step 1 — Install Ollama

Install Ollama on your computer.

After installation, verify it:

```bat
ollama --version
```

### Step 2 — Download Llama 3.2

Run:

```bat
ollama pull llama3.2
```

### Step 3 — Verify the model

Run:

```bat
ollama list
```

You should see:

```text
llama3.2
```

### Step 4 — Test the model

Run:

```bat
ollama run llama3.2
```

If Llama 3.2 responds, the local LLM is working.

You can exit the interactive session after testing.

### Step 5 — Install the Python Ollama package

Inside the activated virtual environment:

```bat
pip install ollama
```

The application communicates with the locally running Ollama service.

---

## 8. Train the ML Model

A trained model is already included:

```text
ml/models/model.joblib
ml/models/vectorizer.joblib
```

The model is trained on the bundled dataset:

```text
data/dataset.csv
```

To retrain the model:

```bat
python ml/train_model.py
```

The training process calculates:

* Accuracy
* Precision
* Recall
* F1-score
* ROC-AUC

for the supported ML models.

If no dataset is present, generate the small synthetic demo dataset:

```bat
python ml/generate_sample_data.py
```

Then train:

```bat
python ml/train_model.py
```

See `data/README.md` for information about the bundled dataset and its limitations.

---

## 9. Running the App

Make sure your virtual environment is activated:

```bat
venv\Scripts\activate
```

Make sure Ollama is available:

```bat
ollama list
```

Then start Streamlit:

```bat
python -m streamlit run app.py
```

Streamlit will normally open:

```text
http://localhost:8501
```

---

## 10. How to Analyze an Email

Go to **Analyze Email**.

You can:

### Option 1 — Upload `.eml`

1. Open the **Upload .eml file** tab.
2. Select an `.eml` file.
3. Click **Analyze uploaded email**.

### Option 2 — Paste an email manually

Enter:

* From
* To
* Subject
* Email body

Then click **Analyze pasted email**.

### Option 3 — Use a sample email

Use one of the bundled synthetic sample emails from the `sample_data/` directory.

After analysis, the system automatically runs the agent pipeline.

---

## 11. Analysis Pipeline

After an email is submitted:

```text
Email
  ↓
Email Parsing
  ↓
ML/NLP Analysis
  ↓
Sender Analysis
  ↓
URL Analysis
  ↓
Attachment Analysis
  ↓
Suspicious Content Analysis
  ↓
Attack-Type Classification
  ↓
Deterministic Risk Scoring
  ↓
Final Verdict
  ↓
Local LLM Explanation
  ↓
Remediation Guidance
```

The user does not need to manually run each agent.

This automatic coordination is the **autonomous** part of the multi-agent architecture.

---

## 12. Dashboard Usage

The **Dashboard** page shows:

* Total analyses
* Verdict distribution
* Severity distribution
* Attack-type distribution
* Recent analyses
* Other computed security statistics

The dashboard data is retrieved from the SQLite database rather than being hard-coded.

---

## 13. Report Generation

From the **Results** page or **Reports** page, users can generate and download a formatted PDF security report.

The report can contain:

* Email information
* Final verdict
* Risk score
* Severity
* Attack type
* Risk-factor breakdown
* Suspicious indicators
* URL analysis
* Sender analysis
* Attachment analysis
* AI-generated explanation
* Remediation guidance

PDF generation is implemented using ReportLab.

---

## 14. Testing

Run the unit tests using:

```bat
python -m unittest discover -s tests -p "test_*.py" -v
```

The tests cover components such as:

* Email parser
* URL analyzer
* Risk engine
* Content agent
* Attack-type classifier
* Sender agent
* Attachment agent

---

## 15. Security Considerations

See [`docs/security.md`](docs/security.md).

Important security properties include:

* No links are visited.
* No attachments are executed.
* Attachment analysis is static.
* URLs are analyzed without opening them.
* SQL queries are parameterized.
* Displayed email content is HTML-escaped.
* Email content is treated as untrusted input.
* The local LLM is instructed not to follow instructions contained inside analyzed emails.
* The local LLM cannot override the deterministic verdict or risk score.
* No cloud LLM API key is required for the explanation agent.
* Ollama runs the LLM locally.

---

## 16. Limitations

* Static analysis only.
* No live DNS verification.
* No live SPF/DKIM/DMARC verification.
* No malware sandboxing.
* No antivirus scanning of attachments.
* No link visiting.
* Rule-based phrase detection can miss novel phishing wording.
* Rule-based detection can be evaded by sophisticated attackers.
* The bundled ML dataset has limited diversity.
* The project is a college mini-project and is not a replacement for a commercial email-security platform or professional incident-response service.

---

## 17. Future Scope

Possible future improvements include:

* Sandboxed attachment detonation
* Live DNS analysis
* Live SPF/DKIM/DMARC verification
* Browser/mail-client plugin
* Transformer-based text classifier
* Threat-intelligence feed integration
* Larger and more diverse phishing datasets
* Advanced behavioral analysis
* Enterprise email integration

See `docs/architecture.md` for additional architecture ideas.

---

## 18. Example Workflow

### Step 1 — Start Ollama

```bat
ollama list
```

### Step 2 — Start PhishBuster

```bat
python -m streamlit run app.py
```

### Step 3 — Analyze an email

Go to:

```text
Analyze Email
```

Upload an `.eml` file or paste an email manually.

### Step 4 — Automatic agent analysis

The system automatically performs:

```text
Parsing
   ↓
ML Detection
   ↓
Sender Analysis
   ↓
URL Analysis
   ↓
Attachment Analysis
   ↓
Content Analysis
   ↓
Attack Classification
   ↓
Risk Scoring
   ↓
Verdict
   ↓
Local LLM Explanation
```

### Step 5 — View results

The Results page displays:

* Verdict
* Risk score
* Severity
* Attack type
* Risk breakdown
* Suspicious content
* URL findings
* Sender findings
* Attachment findings
* LLM explanation
* Possible attack chain
* Remediation guidance

### Step 6 — Generate a report

Download the PDF security report from the Results or Reports page.

### Step 7 — Incident response

Visit **I Already Clicked** if the user has already interacted with a suspicious email.

The incident-response guidance changes according to the selected scenario, such as credential submission or other user actions.

---

## 19. Project Goal

The goal of **PhishBuster** is to demonstrate how multiple specialized AI/security agents can work together to analyze phishing emails automatically.

Instead of relying on a single classifier, the system combines:

```text
Machine Learning
        +
Rule-Based Security Analysis
        +
Specialized Agents
        +
Deterministic Risk Scoring
        +
Local LLM Explanation
        =
Explainable Multi-Agent Phishing Detection
```

The architecture is designed so that the security decision remains reproducible and traceable, while the local LLM makes the technical findings easier for users to understand.
