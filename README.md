<!-- ═══════════════════════════ HEADER ═══════════════════════════ -->
<div align="center">

<img src="https://capsule-render.vercel.app/api?type=waving&color=0:0b1626,35:1e3853,70:2fd8ff,100:a389f4&height=230&section=header&text=ALGORITHMISTIC&fontSize=72&fontColor=ffffff&fontAlignY=36&animation=fadeIn&desc=AI-Powered%20Email%20Threat%20Detection%20%E2%80%A2%20GeoLocation%20%E2%80%A2%20Forensic%20Intelligence&descSize=17&descAlignY=58&descColor=e6f7ff" alt="Algorithmistic banner" width="100%"/>

<img src="https://readme-typing-svg.demolab.com?font=Fira+Code&weight=600&size=19&duration=2800&pause=900&color=2FD8FF&center=true&vCenter=true&width=760&lines=Explainable+ML+Phishing+Detection;SPF+%E2%80%A2+DKIM+%E2%80%A2+DMARC+Verification;Received-Chain+Origin+Tracing+%2B+Tor%2FVPN+Detection;Local-First+AI+Copilot+(Qwen+%2B+Nomic+AI);Court-Ready+Forensic+Reports+with+SHA-256+Evidence" alt="Typing tagline"/>

<br/>

<img src="https://img.shields.io/badge/DETECT-2fd8ff?style=for-the-badge&labelColor=0b1626" alt="Detect"/>
<img src="https://img.shields.io/badge/TRACE-35d399?style=for-the-badge&labelColor=0b1626" alt="Trace"/>
<img src="https://img.shields.io/badge/CORRELATE-a389f4?style=for-the-badge&labelColor=0b1626" alt="Correlate"/>
<img src="https://img.shields.io/badge/REPORT-ff9f43?style=for-the-badge&labelColor=0b1626" alt="Report"/>
<img src="https://img.shields.io/badge/DEFEND-ff4757?style=for-the-badge&labelColor=0b1626" alt="Defend"/>

<br/><br/>

<img src="https://img.shields.io/badge/Python-3.10%2B-3776AB?style=flat-square&logo=python&logoColor=white" alt="Python"/>
<img src="https://img.shields.io/badge/Streamlit-1.56%2B-FF4B4B?style=flat-square&logo=streamlit&logoColor=white" alt="Streamlit"/>
<img src="https://img.shields.io/badge/scikit--learn-TF--IDF%20%2B%20LogReg-F7931E?style=flat-square&logo=scikitlearn&logoColor=white" alt="scikit-learn"/>
<img src="https://img.shields.io/badge/Ollama-Local%20AI-000000?style=flat-square&logo=ollama&logoColor=white" alt="Ollama"/>
<img src="https://img.shields.io/badge/Plotly-Dark%20SOC%20UI-3F4F75?style=flat-square&logo=plotly&logoColor=white" alt="Plotly"/>
<img src="https://img.shields.io/badge/SQLite-Threat%20Memory-003B57?style=flat-square&logo=sqlite&logoColor=white" alt="SQLite"/>
<img src="https://img.shields.io/badge/ClamAV-Antivirus-8b1e1e?style=flat-square" alt="ClamAV"/>
<img src="https://img.shields.io/badge/License-MIT-35d399?style=flat-square" alt="MIT License"/>

<br/>

<img src="https://img.shields.io/badge/Local--First-100%25%20offline%20by%20default-6f42c1?style=flat-square" alt="Local first"/>
<img src="https://img.shields.io/badge/IMAP-Read--Only-2fb68e?style=flat-square" alt="Read-only IMAP"/>
<img src="https://img.shields.io/badge/OAuth-Google%20%E2%80%A2%20Outlook%20%E2%80%A2%20Yandex-4285F4?style=flat-square" alt="OAuth"/>
<img src="https://img.shields.io/badge/Smart%20India%20Hackathon-SIH26106-ff9933?style=flat-square" alt="SIH26106"/>

<br/><br/>

<b>
<a href="#-feature-highlights">Features</a> •
<a href="#-how-an-email-moves-through-the-pipeline">Pipeline</a> •
<a href="#-installation">Install</a> •
<a href="#-using-the-dashboard">Usage</a> •
<a href="#-synapse-copilot">Copilot</a> •
<a href="#-configuration-reference">Config</a> •
<a href="#-security--secrets">Security</a> •
<a href="#-license">License</a>
</b>

<br/><br/>

<i>Formerly Smart India Hackathon project <b>SIH26106</b></i>

</div>

<!-- ═══════════════════════════ AT A GLANCE ═══════════════════════════ -->

<div align="center">

| 🎯 **6-signal** explainable risk score | 🔐 **3** password-free OAuth providers | 📜 **4** report export types | 🛰️ **3** Tor exit-list sources | 🧠 **100%** local AI by default |
|:---:|:---:|:---:|:---:|:---:|

</div>

---

## 🛡️ About

Algorithmistic is an offline-first email forensics and threat-intelligence
platform. Point it at a raw `.eml` file, a bulk `.csv` export, or a live IMAP
mailbox and it will parse the message, run it through an explainable ML
phishing classifier, verify SPF/DKIM/DMARC, extract and judge every
URL/domain/IP, trace the routing chain back toward its origin (flagging
VPN/Tor/hosting infrastructure along the way), correlate it against other
cases, and generate a court-ready Markdown report, all from one dark-themed
SOC-style Streamlit dashboard.

Everything runs locally by default. The only outbound network calls are
optional: live IP geolocation (`ip-api.com`), the URLhaus threat feed, Tor
exit-node and X4BNet VPN/datacenter list refreshes, Gmail / Microsoft / Yandex
OAuth and IMAP, the optional VirusTotal and Cohere cloud fallbacks, and (if
you choose to enable it) a **local** Ollama instance for AI-written threat
narratives and semantic origin correlation.

---

## 📑 Table of contents

- [Feature highlights](#-feature-highlights)
- [How an email moves through the pipeline](#-how-an-email-moves-through-the-pipeline)
- [Project structure](#-project-structure)
- [Prerequisites](#-prerequisites)
- [Installation](#-installation)
- [Running the app](#-running-the-app)
- [Using the dashboard](#-using-the-dashboard)
- [Synapse Copilot](#-synapse-copilot)
- [Optional integrations](#-optional-integrations)
- [Configuration reference](#-configuration-reference)
- [Training / retraining the classifier](#-training--retraining-the-classifier)
- [Data, storage & privacy](#-data-storage--privacy)
- [Built-in limits](#-built-in-limits)
- [Known limitations](#-known-limitations)
- [Troubleshooting](#-troubleshooting)
- [Security & secrets](#-security--secrets)
- [Contributing](#-contributing)
- [License](#-license)
- [Acknowledgements](#-acknowledgements)

---

## ✨ Feature highlights

### <img src="https://img.shields.io/badge/-ACQUISITION-2fd8ff?style=flat-square" alt=""/>

- 📁 **Evidence file upload (Channel B · Batch)**: single `.eml`/`.txt` files, or a bulk `.csv` manifest of cases, up to **25 MB per file**. CSV columns are detected by intelligent field mapping, so the CSV doesn't need one fixed schema.
- ⚡ **Live IMAP mailbox interceptor (Channel A · Live)**: a read-only connection over IMAP-over-SSL (port 993) to Gmail, Yahoo, Outlook/Microsoft 365, Yandex, or any custom IMAP server. You can connect with an app password, an OAuth2 access token, or one-click **Sign in with Google / Outlook / Yandex**.
- 🔐 **Password-free OAuth**: with Google, Microsoft and Yandex sign-in, your password never passes through the app. Sign-in can finish in a popup or new tab, and the code is handed back to the main tab through a secure relay (`BroadcastChannel`). The signed-in address is cached so it doesn't need retyping after a restart.
- 🚀 **Instant message opening**: the newest 15 message bodies are prefetched in one background IMAP session and held in a per-session cache, so opening a message is close to instant. The inbox view shows sender avatars, subject tags (Security, Account, Billing…) and relative timestamps.

### <img src="https://img.shields.io/badge/-DETECTION-ff4757?style=flat-square" alt=""/>

- **Explainable ML classifier**: TF‑IDF (1–2 grams) + Logistic Regression, exposing the exact terms that pushed a message toward "phishing"
- **SPF / DKIM / DMARC verification**: reads the receiving server's own authentication verdicts rather than re-querying DNS after the fact
- **BEC (Business Email Compromise) heuristics**: payment pressure, urgency language, executive-identity claims, free-mail senders, and the absence of any link/attachment to scan
- **IOC extraction**: URLs, domains, IPs, email addresses and crypto wallets, with look-alike/typosquat/homoglyph brand detection (`paypa1-support.com`, `micros0ft-securelogin.ru`, …) that needs no DNS or WHOIS lookup
- **QR phishing detection (Phase 8.2, optional decoders)**: QR codes in attachments, inline images, HTML `data:` images and images inside zip/Office files are decoded locally; decoded URLs go through the existing URL engine and threat memory. See *Phase 8.2* at the end of this file
- **Attachment scanning**: real-time ClamAV (`clamd`) in-memory scanning (`zINSTREAM`), an optional VirusTotal multi-engine cloud fallback, and a risky-extension heuristic as the last resort

### <img src="https://img.shields.io/badge/-ORIGIN%20%26%20ROUTING-35d399?style=flat-square" alt=""/>

- **Received-chain reconstruction**: walks the header chain oldest-first, skipping private/loopback/reserved addresses, to find the true origin hop, and separates trusted hops from possibly forged ones
- **Geolocation**: live IP‑API lookups with an offline cache fallback, plus an optional local MaxMind GeoLite2 database, classifying infrastructure as Tor / VPN / proxy / hosting / residential / corporate
- **Interactive hop map**: a Folium satellite map (Esri World Imagery) with numbered, risk-coloured hop pins (Critical red, High orange, Medium yellow, Low blue). It has "All emails" mode (up to 10 recent emails) and "Single email" mode, and when several emails come from the same location they share one stacked pin labelled with their email numbers.
- **Confirmed Tor exit-node detection**: cross-referenced against three published sources (the official Tor Project exit list, a community exit-node mirror, and the full Tor node list), independent of the ISP-name heuristic. Lists auto-refresh every 30 minutes, with a manual "Fetch Tor lists now" button.
- **Per-sender network-trust baseline**: flags when *today's* message breaks a sender's established sending pattern (new network, new anonymising infrastructure, new country) instead of just flagging "uses a VPN," which is often normal for a given sender. *VPN masking* (was this message anonymised?) and *network trust* (is that normal for this sender?) are reported as two separate signals.
- **Bulk infrastructure scan**: scans every origin and hop IP across all loaded cases in one pass, either against X4BNet VPN/datacenter CIDR ranges (fetched live in the UI, or loaded from a local CSV for air-gapped use) or against the cached Tor exit lists
- **Optional offline VPN/datacenter CIDR check**: built from X4BNet's public lists, for environments without live internet access

### <img src="https://img.shields.io/badge/-AI%20%26%20CORRELATION-a389f4?style=flat-square" alt=""/>

- 🤖 **AI Threat Analysis**: per-email and multi-email campaign threat narratives (up to 20 recent emails in campaign mode), generated by a local Qwen model via Ollama and limited to the evidence in front of it
- 💬 **Synapse Copilot**: an always-available chat assistant (Qwen + Nomic AI) that runs forensic workflows from plain-English commands. See [Synapse Copilot](#-synapse-copilot).
- 🧠 **Nomic AI origin correlation**: embeds each message's origin/routing profile (geography, infrastructure class, relay path of up to 8 hops, network operator) with `nomic-embed-text` (via Ollama, with an optional Cohere cloud fallback) to surface cases that *behave* alike even when no literal indicator overlaps. Matches are ranked by cosine similarity plus a shared-trait bonus and grouped into **Strong ≥ 85%**, **Related ≥ 70%** and **Weak ≥ 55%** (anything lower is treated as noise).
- 🕸️ **Correlation graph**: a NetworkX graph linking senders, domains, IPs and wallets to surface multi-message campaigns. Solid edges are hard evidence and dashed edges are AI-inferred semantic links (opt-in). Click a node to highlight what it connects to. Large graphs are sampled for readability with a reproducible layout seed, and the result is cached so it doesn't re-render on every interaction.

### <img src="https://img.shields.io/badge/-INTELLIGENCE%20%26%20MEMORY-f4c95d?style=flat-square" alt=""/>

- **Local adaptive threat memory** (SQLite): every indicator seen is remembered and reused across future analyses, with repeat-offender alerts for IPs seen before
- **URLhaus live sync**: real-time Auth-Key API with an automatic CSV fallback, throttled to a 30‑minute window, plus a manual "Sync URLHaus Feed Now" button
- **Threat history**: total logged, Critical/High count, average score, and the last 200 logged messages with timestamp, IP, country, score and verdict
- **Analyst feedback loop**: "Confirm Threat" / "False Positive" verdicts are stored separately from raw indicators. Once **20 verified samples** are collected, an adaptive model is retrained, and it only replaces the base model if validation accuracy improves.

### <img src="https://img.shields.io/badge/-REPORTING-ff9f43?style=flat-square" alt=""/>

- **Court-ready Markdown reports**: full scoring breakdown, header evidence, routing chain, IOCs, model explanation, recommended response actions, and an explicit limitations/legal section, anchored by a SHA‑256 hash of the original evidence file
- **Four export types**: *AI Result Only*, *Machine Result Only*, *Combined Report*, and a batch *Joint Report*, which covers all emails in a pipeline run as one `.md` file

<p align="right"><a href="#top">⬆ back to top</a></p>

---

## 🔄 How an email moves through the pipeline

```mermaid
flowchart LR
    A[Raw .eml bytes] --> B[email_parser.py\nheaders, Received chain, body]
    B --> C[classifier.py\nML phishing probability]
    B --> D[header_analysis.py\nSPF / DKIM / DMARC, BEC]
    B --> E[ioc_extract.py\nURLs, domains, IPs, wallets]
    B --> F[geolocate.py + tor_check.py\norigin IP -> location, infra]
    C --> G[risk.py\nweighted fusion]
    D --> G
    E --> G
    F --> G
    G --> H[report.py\nMarkdown forensic report]
    E -.-> I[tracker.py\nlocal threat memory]
    F -.-> J[network_trust.py\nper-sender baseline]
    G -.-> K[ollama_threat.py\nAI narrative]
    F -.-> L[nomic_embed.py\nsemantic origin index]
    I -.-> M[correlate.py\ncampaign graph]

    classDef input fill:#0b1626,stroke:#2fd8ff,color:#e6f7ff;
    classDef detect fill:#1a0f1a,stroke:#ff4757,color:#ffe6ea;
    classDef origin fill:#0d1f19,stroke:#35d399,color:#e6fff4;
    classDef ai fill:#16112b,stroke:#a389f4,color:#f0ebff;
    classDef out fill:#22170a,stroke:#ff9f43,color:#fff3e6;
    class A,B input;
    class C,D,E,G detect;
    class F,J origin;
    class K,L,M,I ai;
    class H out;
```

`analyzer.py` is the single entry point that runs this whole pipeline for
one email and returns one unified result dict. The same function powers
both the interactive dashboard and the `analyze_all_samples()` batch/CLI
path, so nothing about the engine depends on Streamlit.

The dashboard's **batch pipeline** (started from "Analyze N Recent Emails",
the "Full Report" quick action, or a Copilot command) runs three stages over
a set of emails: machine analysis of every message, then a local AI
campaign assessment, then semantic-origin indexing for correlation. Live
IMAP messages that have already been prefetched also get a lightweight,
machine-only analysis automatically, so the Origin & Route map and the
Correlation graph can show every browsed message without waiting on the
slower LLM stages.

---

## 🗂️ Project structure

| File | Role |
| --- | --- |
| `app.py` | Streamlit dashboard: navigation, dual acquisition modes, workflow tabs, Synapse Copilot chat, live status widgets |
| `analyzer.py` | Pipeline orchestrator: runs every module over one email |
| `email_parser.py` | RFC 5322 parser, Received-chain walker |
| `classifier.py` | TF‑IDF + Logistic Regression phishing model (`load_or_train`, `predict`, adaptive retraining from feedback) |
| `header_analysis.py` | SPF/DKIM/DMARC verdicts, spoofing anomalies, BEC heuristic |
| `ioc_extract.py` | URL/domain/IP/wallet extraction, look-alike brand detection |
| `qr_phishing.py` | Phase 8.2 QR phishing engine: image extraction, local QR decoding, QR-specific URL indicators, evidence records |
| `attachment_forensics.py` | Phase 8.4 static attachment forensics: type/MIME/extension validation, ZIP/OOXML/PDF/script inspection, SHA-256 and AF# evidence |
| `html_smuggling.py` | Phase 8.3 HTML smuggling engine (static, dependency-free): Base64/Blob/atob/Uint8Array/download/data-URI detection, HS# evidence |
| `qr_redirect.py` | Optional, off-by-default bounded redirect inspector for QR URLs (SSRF-protected) |
| `geolocate.py` | IP → location/infrastructure (live API + offline cache, optional GeoLite2) |
| `tor_check.py` | Published Tor exit-node list lookups, throttled auto-refresh |
| `network_trust.py` | Per-sender network-history baseline + anomaly flags; optional offline VPN/datacenter CIDR check |
| `risk.py` | Weighted fusion of six signals into one explainable 0–100 score |
| `report.py` | Markdown forensic report generator, SHA‑256 evidence hash |
| `correlate.py` | NetworkX campaign-correlation graph (sampling, seeded layout, semantic edges, node highlight) |
| `nomic_embed.py` | Semantic origin-similarity search (local `nomic-embed-text` via Ollama, optional Cohere fallback) |
| `ollama_threat.py` | Per-email and batch AI threat narratives (local Qwen model via Ollama) |
| `antivirus_scan.py` | Real-time ClamAV (`clamd`) in-memory attachment scanning, VirusTotal fallback |
| `live_scanner.py` | Read-only IMAP browsing/fetching (Gmail, Yahoo, Outlook/365, Yandex, custom) |
| `google_oauth.py` | Google OAuth2 (PKCE) sign-in for Gmail IMAP (XOAUTH2) |
| `microsoft_oauth.py` | Microsoft / Outlook / Microsoft 365 OAuth2 sign-in for IMAP |
| `yandex_oauth.py` | Yandex OAuth2 sign-in for IMAP |
| `threat_feed.py` | URLhaus real-time API + CSV sync into local threat intel |
| `fetch_vpn_ranges.py` | Optional script to build an offline VPN/datacenter CIDR list (X4BNet), also used for live fetches in the UI |
| `tracker.py` | Local SQLite "threat memory": indicator reputation, analyst feedback, retraining samples, multi-user isolation, `delete_my_data` |
| `training_data_generator.py` | Synthetic, seeded, labelled training-corpus generator |
| `config.py` | Central config: paths, brand lists, scoring weights, verdict thresholds |
| `requirements.txt` | Python dependencies |
| `client_secret.example.json` | Template for your own Google OAuth client file (copy to `client_secret.json`) |
| `.streamlit/config.toml` | Streamlit theme/server settings |
| `LICENSE` | MIT License text |
| `data/` | Created at runtime: `emails.csv`, `model.joblib`, `geo_cache.json`, `vpn_ranges.csv` (optional), `GeoLite2-City.mmdb` (optional), `urlhaus_last_update.txt` |
| `samples/` | Demo `.eml` files and sample threat CSVs for offline testing (fictional addresses only) |
| `threat_memory.db` | SQLite database created on first run (local only, gitignored) |

> [!NOTE]
> The **About** page inside the app displays this `README.md`, so keep it
> next to `app.py`.

---

## 🧰 Prerequisites

- **Python 3.10+**
- **pip** and **git**
- *(optional)* [Ollama](https://ollama.com) running locally, with a Qwen model
  (whichever `ollama_threat.py` is configured for) and `nomic-embed-text`
  pulled. Needed for **AI Threat Analysis**, **Synapse Copilot** and **Nomic AI**.
- *(optional)* A **ClamAV** `clamd` daemon running locally, needed for the
  **Antivirus** panel (or a VirusTotal API key as a cloud fallback)
- *(optional)* A **Google Cloud OAuth 2.0 client**, needed for one-click
  **Sign in with Google** on the Live IMAP mailbox interceptor
- *(optional)* A **Microsoft** and/or **Yandex** OAuth app registration, needed
  for **Sign in with Outlook / Yandex** (configured in `microsoft_oauth.py` /
  `yandex_oauth.py`)
- *(optional)* A free **URLhaus Auth-Key** from [auth.abuse.ch](https://auth.abuse.ch/), needed for the real-time threat-intel sync (a CSV fallback works with no key)
- *(optional)* `python-docx`, used for DOCX support if installed (the app detects it automatically)

> [!TIP]
> None of the optional items block the app from running. Each one fails
> soft, and the relevant panel explains what's missing.

---

## 📦 Installation

### 1. Clone the repository

```bash
git clone https://github.com/heydrsubha-del/SMART-INDIA-HACKATHON-PROJECT-26106.git
cd SMART-INDIA-HACKATHON-PROJECT-26106
```

### 2. Create and activate a virtual environment

**Windows (PowerShell)**
```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
# If PowerShell blocks the script:
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.venv\Scripts\Activate.ps1
```

**Windows (cmd.exe)**
```cmd
python -m venv .venv
.venv\Scripts\activate.bat
```

**macOS / Linux**
```bash
python3 -m venv .venv
source .venv/bin/activate
```

### 3. Install dependencies

```bash
python -m pip install --upgrade pip
pip install -r requirements.txt
```

That's all the core app needs. `folium`, `streamlit-folium`, the Google
OAuth libraries and everything else are already pinned in
`requirements.txt`.

### 4. (Optional) Add your own credentials

The repository ships **no keys, tokens or personal data**. Every user
brings their own. The core app runs without any of this, so only add what
you need:

| Feature | What you provide | How |
| --- | --- | --- |
| Sign in with Google | Your own OAuth client | Copy `client_secret.example.json` to `client_secret.json` and fill in your values (see [Google OAuth](#-optional-integrations)) |
| Sign in with Outlook / Yandex | Your own app registration | Configure `microsoft_oauth.py` / `yandex_oauth.py` with your client details |
| Real-time URLhaus sync | Your own free Auth-Key | Set the `URLHAUS_AUTH_KEY` environment variable |
| VirusTotal fallback | Your own API key | Set `SIH26106_VT_API_KEY` |
| Cohere embedding fallback | Your own API key | Set `SIH26106_COHERE_API_KEY` |
| Gmail / IMAP via app password | Your own app password | Typed into the dashboard at runtime, never stored in the code |

`client_secret.json`, your OAuth token files, the email-cache files and
`.env` are all listed in `.gitignore`, so they stay on your machine.

---

## ▶️ Running the app

```bash
streamlit run app.py
```

Streamlit will start a local server and open your browser to
`http://localhost:8501`. On first launch the app will automatically
generate its training data, its model and its local SQLite database. See
[Training / retraining the classifier](#-training--retraining-the-classifier)
below.

---

## 🖥️ Using the dashboard

**1. Pick an acquisition mode** on the Dashboard:
   - **Channel A · Live: Live IMAP mailbox interceptor.** Connects straight
     to the mailbox and pulls messages in real time. Choose a provider (it is
     auto-detected from your email domain), enter the IMAP server/port, and
     sign in with an app password, an OAuth2 token, or Google / Outlook /
     Yandex sign-in. The scanner is strictly **read-only**: it never marks
     mail as read or deletes/moves anything.
   - **Channel B · Batch: Evidence file upload.** Analyses saved evidence
     offline, one message or a whole export. Drop in a `.eml`, `.txt`, or a
     `.csv` manifest for a bulk batch (up to 25 MB per file). CSV uploads
     support a Bulk Threat Scan with severity filtering (Critical / High /
     Medium / Low), a per-row Deep Dive, and "Analyze 10 Most Recent".

**2. Walk the workflow tabs** for any analyzed case:
   `Dashboard → AI threat analysis → Forensic report → Classification →
   Headers & auth → Origin & route → Indicators`, plus correlation,
   threat history, the URLhaus feed, antivirus, settings and about.

   Until evidence is loaded, only **Dashboard**, **Settings** and **About**
   are shown, so there are no dead links to empty panels. The full workflow
   appears as soon as a mailbox connects or a file is loaded.

**3. Use the sidebar** to jump straight to any module:

| Group | Contains |
| --- | --- |
| 🔴 Threat Operations | Upload Email(s), Live Email Scan (IMAP), AI Copilot, Nomic AI |
| 🔵 Visualization | Global Threat Map, Correlation Graph, Analytics |
| 🟣 Intelligence | Threat History, IOC Lookup, URLhaus Feed |
| 🟠 Security | Antivirus (ClamAV) |
| ⚪ System | Settings, About |

   Sidebar shortcuts map onto the workflow panels: *Nomic AI* and *Global
   Threat Map* open **Origin & Route**, *Analytics* opens **Classification**,
   and *IOC Lookup* opens **Indicators**.

**4. Review and give feedback.** At the bottom of the Dashboard, the
**Analyst Feedback** panel lets you mark a case as **Confirm Threat** or
**False Positive** after reviewing the full evidence. The **AI Learning
Status** shows progress toward the adaptive model (for example, `0 / 20
verified samples collected`).

**5. Export a report.** Every analyzed case can be exported as a Markdown
forensic report (*AI Result Only*, *Machine Result Only* or *Combined*), and
batch runs can be exported as a single *Joint Report*. Each report includes a
SHA‑256 hash of the source file so a reviewer can confirm the exhibit hasn't
been altered.

---

## 💬 Synapse Copilot

Synapse Copilot is the dashboard's built-in assistant, powered by the local
Qwen model plus Nomic AI. It knows whether you are in Live IMAP or
file-upload mode, and it will ask you to connect a mailbox or upload a CSV
if the data it needs isn't loaded. It has quick-action chips for common tasks
and accepts typed commands such as:

| Example command | What it does |
| --- | --- |
| `Track my last 10 emails` | Fetches and scans the N most recent emails (live mailbox or loaded CSV), runs the full machine + AI + semantic pipeline, and produces a downloadable forensic report |
| `Show threats from last week` | Lists the last 7 days of local threat history with verdict, score, IP and country |
| `Search similar with Nomic AI` | Runs a semantic similarity search for origins and infrastructure like the current evidence |
| *(evidence questions)* | Summarises the currently loaded evidence, including risk level and threat score |

The chat shows the most recent messages, and a pulse indicator shows when
the Copilot is ready.

---

## 🔌 Optional integrations

<details>
<summary><b>🤖 Ollama: AI Threat Analysis, Synapse Copilot & Nomic AI</b></summary>

```bash
# Install Ollama from https://ollama.com, then:
ollama pull nomic-embed-text
ollama pull <the Qwen model configured in ollama_threat.py>
ollama serve        # if it isn't already running as a service
```

These features fail soft. If Ollama isn't reachable, the relevant panel
says so instead of crashing the app.

For semantic correlation without a local Ollama, set
`SIH26106_COHERE_API_KEY` to use Cohere embeddings as a cloud fallback.
</details>

<details>
<summary><b>🦠 ClamAV: attachment scanning (with VirusTotal fallback)</b></summary>

Install and run `clamd` locally (via your OS package manager, or Docker).
By default the app looks for it at `127.0.0.1:3310`. To override that:

```bash
export SIH26106_CLAMD_HOST=127.0.0.1
export SIH26106_CLAMD_PORT=3310
```

Attachments are streamed to `clamd` in memory for a real signature scan.
The Antivirus panel shows the connected `clamd` version and, for every
attachment, its case, filename, size, status (`INFECTED`, `Clean`,
`Scan error`, `Risky extension`) and the detected signature.

If `clamd` isn't reachable, the app falls back in two steps:

1. **VirusTotal (cloud):** if `SIH26106_VT_API_KEY` is set, each attachment
   is hashed and checked against VirusTotal's multi-engine service.
2. **Heuristic:** if neither is available, attachment risk falls back to
   the built-in risky-extension heuristic.
</details>

<details>
<summary><b>🟦 Google OAuth: one-click Gmail sign-in</b></summary>

Every user creates their **own** Google OAuth client. No shared or
project-owned credentials are included in this repository.

1. In [Google Cloud Console](https://console.cloud.google.com/), create a
   project, enable the **Gmail API**, and create an OAuth 2.0 Client ID
   (Desktop or Web application type both work).
2. Create a **Web application** OAuth client and keep its client ID and
   client secret private. Set `SIH26106_GOOGLE_CLIENT_CONFIG` to the JSON
   contents of Google's downloaded client file, or set
   `SIH26106_GOOGLE_CLIENT_SECRETS` to that file's path. Do not commit the
   downloaded file.
3. Add this exact **Authorized redirect URI** in Google Cloud Console:
   `http://localhost:8501`. Set `SIH26106_GOOGLE_REDIRECT_URI` to that same
   exact value when using a different local host, port, or deployed URL.
4. Install `google-auth` and `google-auth-oauthlib` (already in
   `requirements.txt`).

The app never collects your Google password. OAuth access and refresh tokens
are kept in the current Streamlit browser session's server-side session state;
they are not written to token files and are cleared when you sign out or the
session ends. The signed-in address may be cached separately. To revoke
access at any time, remove the app at
[myaccount.google.com/permissions](https://myaccount.google.com/permissions)
and sign out of the current app session.
</details>

<details>
<summary><b>🟪 Microsoft & Yandex OAuth: one-click Outlook / Yandex sign-in</b></summary>

Sign-in for **Outlook / Microsoft 365** and **Yandex** is handled by
`microsoft_oauth.py` and `yandex_oauth.py`. Register
your own OAuth application with each provider and configure the client
details in those modules.

- In Microsoft Entra ID, add a **Web** platform redirect URI exactly equal
  to `http://localhost:8501`. Configure `SIH26106_MS_CLIENT_CONFIG` with
  JSON containing your app's `client_id`, `client_secret`, and optional
  `tenant` (defaults to `common`), or place that JSON in the ignored local
  file `client_secret_microsoft.json`. Set `SIH26106_MS_REDIRECT_URI` to the
  exact registered URI if you use a different host or port. The app uses
  signed state and PKCE for the authorization-code callback.
- Google and Microsoft each register the same local callback,
  `http://localhost:8501`; both codes are handled by the existing app
  callback. Tokens remain in the current browser session's server-side
  session state and are not written to token files.
- Start locally with `streamlit run app.py` (default port 8501). If you use
  another port, register that exact localhost URI with **both** providers
  and set `SIH26106_GOOGLE_REDIRECT_URI` and `SIH26106_MS_REDIRECT_URI` to
  the same exact URI. OAuth state is signed with a process-local random key;
  set `SIH26106_OAUTH_STATE_SECRET` to a private random value of at least 32
  bytes only when multiple app workers need to share callback state.

PowerShell example (start Streamlit from the project root after saving both
provider files described above):

```powershell
$env:SIH26106_GOOGLE_REDIRECT_URI = 'http://localhost:8501'
$env:SIH26106_MS_REDIRECT_URI = 'http://localhost:8501'
streamlit run app.py
```
- Microsoft 365 often requires OAuth2 for IMAP. If password sign-in is
  rejected, use **Sign in with Outlook**.
- Signed-in addresses are cached in `.microsoft_email_cache.json` and
  `.yandex_email_cache.json`. Treat them like the Google cache files.
- If a module is missing or fails to load, the sign-in box shows
  "Not available" along with the actual import error, to help you diagnose it.
</details>

<details>
<summary><b>🌐 URLhaus: live malicious-URL feed</b></summary>

Get a free Auth-Key from [auth.abuse.ch](https://auth.abuse.ch/) and set it
as an environment variable:

```bash
# macOS / Linux
export URLHAUS_AUTH_KEY=your-own-key-here
```

```powershell
# Windows (PowerShell)
$env:URLHAUS_AUTH_KEY = "your-own-key-here"
```

Without a key, the app automatically falls back to URLhaus's public bulk
CSV feed (no key required, just a lower refresh cadence). The feed is cached
in `threat_memory.db` so lookups keep working offline between syncs. The
URLhaus panel shows how many indicators are cached locally and when the last
sync happened.
</details>

<details>
<summary><b>🛰️ Offline VPN/datacenter ranges</b></summary>

For environments without live internet access, build a local CIDR
database from X4BNet's public lists:

```bash
python fetch_vpn_ranges.py --output data/vpn_ranges.csv
```

This needs outbound access to `raw.githubusercontent.com` while it runs.
Run it anywhere with internet access, then copy the resulting CSV into
`data/` on the machine that runs the app.

If the app does have internet access, the **Bulk infrastructure scan** in
Origin & Route can fetch the `vpn` and `datacenter` categories live, or you
can point it at a local CSV path and skip live fetching.
</details>

<details>
<summary><b>🗺️ MaxMind GeoLite2: offline geolocation</b></summary>

To resolve IPs without any live lookup, place a MaxMind GeoLite2 City
database at:

```
data/GeoLite2-City.mmdb
```

The lookup order is: bundled cache, then the local GeoLite2 database, then
"unresolved". This gives identical, network-independent results, which
helps for demos and air-gapped labs.
</details>

---

## ⚙️ Configuration reference

| Variable | Purpose | Default |
| --- | --- | --- |
| `URLHAUS_AUTH_KEY` | URLhaus real-time API key | *(unset: CSV fallback)* |
| `SIH26106_CLAMD_HOST` | ClamAV daemon host | `127.0.0.1` |
| `SIH26106_CLAMD_PORT` | ClamAV daemon port | `3310` |
| `SIH26106_VT_API_KEY` | VirusTotal cloud fallback for attachment scanning | *(unset)* |
| `SIH26106_COHERE_API_KEY` | Cohere cloud fallback for semantic embeddings | *(unset)* |
| `SIH26106_GOOGLE_CLIENT_SECRETS` | Path to your Google OAuth client JSON | `client_secret.json` |
| `SIH26106_GOOGLE_CLIENT_CONFIG` | Google OAuth client JSON text (alternative to a client file) | *(unset)* |
| `SIH26106_GOOGLE_REDIRECT_URI` | Google OAuth redirect URI | `http://localhost:8501` |
| `SIH26106_MS_CLIENT_CONFIG` | Microsoft JSON with `client_id`, `client_secret`, optional `tenant` | *(unset)* |
| `SIH26106_MS_REDIRECT_URI` | Microsoft OAuth redirect URI | `http://localhost:8501` |
| `SIH26106_OAUTH_STATE_SECRET` | Optional stable secret for signing OAuth state across app workers | *(process-local random key)* |
| `SIH26106_QR_REDIRECT_ANALYSIS` | `1` enables bounded redirect inspection of QR URLs (ignored in offline mode) | *(off)* |
| `SIH26106_QR_MAX_*` (images, image bytes/pixels/side, per-image and total codes, archive limits, seconds, HTML characters) | QR processing limits; values are clamped to absolute ceilings, see *Resource ceilings* in Phase 8.2 | defaults in the table there |

Scoring weights, verdict thresholds, brand lists and paths are in
`config.py`.

**Public / multi-user hosting.** When the app runs in multi-user mode
(`MULTIUSER`, controlled by `tracker.py`), each visitor's emails, results and
sign-in are private to their browser session. Email caches are kept in that
session instead of on disk, and a **Delete my data & sign out** button in the
sidebar wipes the visitor's stored data, clears caches and resets the
session.

---

## 🧠 Training / retraining the classifier

`classifier.load_or_train()` loads the existing model from
`data/model.joblib` if there is one. Otherwise it trains a fresh one the
first time it's needed, so a normal first launch needs nothing run by hand.

To generate (or inspect) the labelled training corpus directly:

```bash
python training_data_generator.py
```

This writes a seeded, balanced, synthetic dataset to `data/emails.csv`. It
is identical on every machine and deliberately includes **hard negatives**:
genuine business email that legitimately uses phishing vocabulary like
"invoice," "urgent," or "verify," so the model learns context instead of
matching keywords.

To force a clean retrain (e.g. after editing `config.py`'s brand lists or
scoring weights), delete `data/emails.csv` and `data/model.joblib` and
restart the app.

Verified analyst feedback captured through the dashboard is stored
separately in `threat_memory.db` (`feedback`, `feedback_samples`,
`feedback_history` tables), ready to be folded into a future retrain.

### Adaptive retraining from analyst feedback

Each **Confirm Threat** / **False Positive** submission calls
`maybe_retrain_from_feedback()`, which ends in one of three states:

| Outcome | Meaning |
| --- | --- |
| *stored* | Feedback saved; still collecting toward the 20-sample minimum |
| `trained` | Adaptive candidate validated and **promoted**; model and analysis caches are cleared so it takes effect immediately |
| `rejected` | Candidate's validation accuracy regressed versus the baseline, so the existing model is kept |

`get_adaptive_status()` drives the **AI Learning Status** card. It shows
**Base Model** or **Adaptive Model**, and how many verified analyst samples
the model has learned from.

### How the risk score is built

Six signals are combined as a plain weighted average, so every point on the
final 0–100 score can be traced to a named reason:

| Signal | Weight |
| --- | --- |
| ML phishing-language model | 38 |
| Business Email Compromise pattern | 18 |
| SPF / DKIM / DMARC authentication | 15 |
| Header & identity anomalies | 12 |
| Malicious link indicators | 12 |
| Origin infrastructure reputation | 5 |

| Score | Verdict |
| --- | --- |
| ≥ 75 | <img src="https://img.shields.io/badge/-CRITICAL-ff4757?style=flat-square" alt="Critical"/> |
| ≥ 55 | <img src="https://img.shields.io/badge/-HIGH-ff9f43?style=flat-square" alt="High"/> |
| ≥ 30 | <img src="https://img.shields.io/badge/-MEDIUM-f4c95d?style=flat-square" alt="Medium"/> |
| < 30 | <img src="https://img.shields.io/badge/-LOW-2fd8ff?style=flat-square" alt="Low"/> |

The **Classification** panel shows the breakdown: points contributed by each
detector against its maximum weight, the ML phishing probability, the
top-weighted terms, and the exact body text the model analysed.

---

## 🔒 Data, storage & privacy

- Everything is stored **locally** in `threat_memory.db` (SQLite) and the
  `data/` folder. Nothing is uploaded anywhere by default.
- Outbound calls only happen for the features you enable: live
  geolocation (`ip-api.com`), the URLhaus feed, Tor and X4BNet list
  refreshes, Gmail / Microsoft / Yandex IMAP and OAuth, the VirusTotal and
  Cohere fallbacks, and any local Ollama requests (which never leave your
  machine).
- IMAP access is **strictly read-only**: no message is ever marked read,
  moved, or deleted.
- In multi-user (public host) mode, data is isolated per browser session
  and can be wiped with **Delete my data & sign out**.
- Generated forensic reports contain personal data (sender identities,
  routing information). Handle them under your organisation's data-
  protection policy (the report template itself flags this, referencing
  India's DPDP Act 2023) and restrict access to authorised investigators.

---

## 📏 Built-in limits

| Limit | Value |
| --- | --- |
| Upload size (EML / TXT / CSV) | 25 MB per file (enforced by `maxUploadSize = 25` in `.streamlit/config.toml`) |
| IMAP messages prefetched in background | 15 newest |
| Max size of a prefetched message | 4 MB |
| Raw-message cache per session | 40 messages |
| Cases kept for map/correlation | 60 most recent |
| Hop map / correlation "All emails" view | 10 most recent |
| "Full Report" quick action | 10 most recent emails |
| AI campaign assessment | up to 20 emails |
| Threat History table | last 200 logged messages |
| Copilot "last week" query | 7 days |
| URLhaus / Tor auto-refresh throttle | 30 minutes |
| Adaptive model minimum | 20 verified analyst samples |
| Message body shown in the viewer | 200,000 characters |

---

## ⚠️ Known limitations

> [!WARNING]
> These are stated plainly in every generated report and are worth knowing
> before you start.

- **Geolocation is approximate**: city/country level at best, and can be
  wrong for VPN, proxy, Tor and cloud ranges. Treat it as an investigative
  lead, not proof of physical location.
- **Headers can be forged** below the first hop added by a trusted mail
  server.
- **The ML score is probabilistic**: a decision aid, not a sole basis for
  blocking or accusing anyone.
- **Attribution is not identification**: shared infrastructure links
  messages to a campaign; naming a person requires records obtained
  through lawful process.
- **Semantic matches are leads, not proof**: a Nomic AI similarity match
  means two origins *behave* alike, not that they share an operator.
- **The Tor exit-node check is a point-in-time snapshot** of the published
  exit list at analysis time, not necessarily at send time.

---

## 🩺 Troubleshooting

| Symptom | Likely cause / fix |
| --- | --- |
| AI panels say Ollama is unavailable | Start `ollama serve` and pull the Qwen model and `nomic-embed-text` |
| Antivirus shows "Risky extension" only | `clamd` not reachable and no `SIH26106_VT_API_KEY`; start `clamd` or set the env vars |
| "Sign in with Yandex/Outlook: Not available" | The OAuth module is missing or failed to import; the caption shows the real error |
| Microsoft 365 rejects your password | Use **Sign in with Outlook** (OAuth2); many tenants disable basic IMAP auth |
| Google sign-in redirect fails | Register your actual app URL as a redirect URI and set `SIH26106_GOOGLE_REDIRECT_URI` |
| Only Dashboard / Settings / About visible | No evidence loaded yet; connect a mailbox or upload a file |
| Correlation graph lacks sampling controls | Update `correlate.py`; the app falls back to the full unsampled graph with older versions |
| About page says README not found | Keep `README.md` in the same folder as `app.py` |

---

## 🔐 Security & secrets

> [!IMPORTANT]
> **No credentials are stored in this repository.** The URLhaus, VirusTotal
> and Cohere keys are read from environment variables, Google / Microsoft /
> Yandex sign-in use *your own* OAuth client registrations, and app
> passwords are typed into the dashboard at runtime.

Without any of them the app still runs, falling back to the keyless URLhaus
CSV feed, heuristic attachment checks and manual IMAP credentials.

The included `.gitignore` keeps local secrets and generated data out of
Git:

```gitignore
# Secrets / credentials
client_secret.json
.sih26106_google_token.json
.google_email_cache.json
.microsoft_email_cache.json
.yandex_email_cache.json
.env
.streamlit/secrets.toml

# Local data and environments
.venv/
venv/
__pycache__/
*.pyc
data/
threat_memory.db
network_trust_standalone.sqlite3
network_trust_demo.sqlite3
.vscode/
desktop.ini
```

If you fork or contribute:

- **Never commit** a real `client_secret.json`, token file, email-cache
  file, `.env`, or `threat_memory.db`. Before pushing, run `git status` and
  check the list.
- **`threat_memory.db` can contain real email content** if you have scanned
  a live mailbox (sender addresses, message text fragments). Treat it as
  private data.
- **If a key or token is ever exposed**, revoke it immediately. For Google,
  go to [myaccount.google.com/permissions](https://myaccount.google.com/permissions),
  then reset the OAuth client secret in Cloud Console. For Microsoft or
  Yandex, rotate the client secret in that provider's app registration. For
  URLhaus, generate a new key at [auth.abuse.ch](https://auth.abuse.ch/).
  Deleting the file in a later commit is **not** enough, because Git history
  keeps it.
- Consider enabling GitHub secret scanning and push protection in your
  repository settings.

---

## 🤝 Contributing

Issues and pull requests are welcome. If you propose a change to the
scoring weights, brand lists, or detection heuristics in `config.py`,
please include the reasoning (and ideally a sample email) behind it. Every
number in this project is meant to be traceable to a reason, not tuned
blind.

By submitting a contribution, you agree that it will be licensed under the
same MIT License as the rest of the project.

---

## 📄 License

This project is licensed under the **MIT License**. See the
[`LICENSE`](LICENSE) file for the full text.

You are free to use, copy, modify, merge, publish, distribute, sublicense
and/or sell copies of this software, provided the copyright notice and
permission notice are included in all copies or substantial portions of it.
The software is provided **"as is"**, without warranty of any kind.

> [!NOTE]
> The MIT License covers this project's source code only. Third-party
> services and data it integrates with (URLhaus, X4BNet lists, Tor exit
> lists, ip-api.com, MaxMind GeoLite2, VirusTotal, Cohere, Ollama models,
> Esri imagery) are governed by their own terms and licenses.

---

## 🙏 Acknowledgements

- [abuse.ch URLhaus](https://urlhaus.abuse.ch/): malicious URL feed
- [X4BNet](https://github.com/X4BNet/lists_vpn): public VPN/datacenter IP ranges
- [The Tor Project](https://www.torproject.org/): published exit-node lists
- [ip-api.com](https://ip-api.com/): IP geolocation
- [MaxMind GeoLite2](https://dev.maxmind.com/geoip/geolite2-free-geolocation-data): optional offline geolocation
- [ClamAV](https://www.clamav.net/): open-source antivirus engine
- [VirusTotal](https://www.virustotal.com/): optional multi-engine cloud fallback
- [Ollama](https://ollama.com/): local model runtime powering AI Threat Analysis, Synapse Copilot and Nomic AI
- [Nomic AI](https://www.nomic.ai/): `nomic-embed-text` embedding model
- [Esri World Imagery](https://www.esri.com/) and [Folium](https://python-visualization.github.io/folium/): satellite hop map

<!-- ═══════════════════════════ FOOTER ═══════════════════════════ -->
<div align="center">

<br/>

<b>Built for investigators, by investigators — every score traceable, every exhibit hashed.</b>

<br/><br/>

<img src="https://img.shields.io/badge/Made%20with-Python-3776AB?style=flat-square&logo=python&logoColor=white" alt="Made with Python"/>
<img src="https://img.shields.io/badge/Powered%20by-Local%20AI-a389f4?style=flat-square" alt="Local AI"/>
<img src="https://img.shields.io/badge/Smart%20India%20Hackathon-SIH26106-ff9933?style=flat-square" alt="SIH26106"/>

<img src="https://capsule-render.vercel.app/api?type=waving&color=0:a389f4,30:2fd8ff,65:1e3853,100:0b1626&height=120&section=footer" alt="footer" width="100%"/>

</div>


## ⚠️ Security: rotate leaked secrets
If any secret was ever hardcoded or committed (e.g. `client_secret_*.json`, Supabase keys), it remains in git history. **Rotate it immediately** (Google/Yandex/Microsoft OAuth client secrets, Supabase keys, VT/Groq/Cohere keys). Load secrets only via env vars / `.env` (see `.env.example`); never commit `.env` or `client_secret*.json`.

## Phase 8 - Email Thread Reconstruction

**Architecture.** `thread_reconstruction.py` (pure, local, deterministic) -> `thread_ui.py` (display only, injected table/graph helpers) -> `report.thread_section_md`. `email_parser.py` additionally exposes `message_ids`, `in_reply_to`, `references`, `sender`, `cc`; existing keys are unchanged. Results are cached per session; nothing is stored in a database and no feature flag is needed.

**Method.** Ids are extracted as `<local@host>` (host lower-cased), bounded to 50 per header, whitespace unfolded, originals kept as evidence. Parent = last In-Reply-To id, else last References id (confidence 0.95 / 0.75). A parent absent from the upload is a `missing_parent` (0.6), not an accusation. Messages are merged as duplicates ONLY when their scan ids match and are well formed (`SC-` + 32 hex = the first 128 bits of the SHA-256 of the original bytes, from `investigation_agent.scan_id_for`; a truncated digest, not a full SHA-256). A missing or malformed scan id means identity is unverifiable. Any other sharing of a Message-ID (different sender/subject/Date, different bytes, or no fingerprint) keeps every message separate, marks the id ambiguous (never silently merged) and gives children an `ambiguous_parent` edge (0.3); copies of one message with different transport headers are therefore reported as ambiguous, not merged. The engine receives the full input, enforces the 500-email limit itself (deterministic selection: scan id, name, then a SHA-256 digest of the record's complete canonical threading data, so input order never matters) and reports processed/input counts in the UI and report; the session cache is keyed by a deterministic fingerprint built from the same canonical record the engine reads (complete header values, first/last Received hops, SPF/DKIM/DMARC results, evidence-register ids and references, campaign status, score and level, engine version and limits). The record digest hashes complete values with length-prefixed framing; no field is truncated for hashing, and a message without a file name gets a content-derived name, never a position-based one. Graph nodes use unique message keys (scan id and Message-ID are attributes); unavailable, ambiguous and resolved parents are drawn as different node kinds. Conversations group only through resolved parents or a shared References root id; subject, sender and domain never link messages. Cycles are reported as a confirmed structural `reply_cycle` finding. Cycle members are removed from the normal parent-resolution map, but their relationships are retained as `conflicting_relationship` edges with reduced confidence (0.2) for evidence and graph display; they are not treated as resolved parents. Order is by Date (UTC), never upload/SQLite order.

**References logic.** In-Reply-To missing from References -> `in_reply_to_outside_references` (suspicious, 0.6). In-Reply-To present but not the last entry -> `in_reply_to_not_last_reference` (normal client behaviour, 0.4). The two are mutually exclusive, so one inconsistency yields one finding.

**Findings.** Categories: confirmed structural (self-reference, cycle, Message-ID collision, multiple Message-IDs), suspicious (unexpected sender, Reply-To redirect, display-name reuse, subject change, chronology observations), normal client behaviour, insufficient evidence. Confidence is the strength of the header evidence, not a probability of malice. Each finding lists evidence ids TE#, which quote the original header, name the scan and cite same-scan Evidence Register ids where the register mentions that header. Authentication results are reused from the existing analysis, never recomputed.

**Limitations.** Partial uploads hide parents; Cc/Bcc are not fully retained; Date and Received depend on sender clocks; sender-change findings are low confidence without full participant lists. Thread edges are drawn with the existing correlation-graph renderer, not persisted in the Entity Graph tables. Not yet tested or verified.

## Phase 8.2 - QR Phishing Detection

**Architecture.** `qr_phishing.py` is an independent engine with separate stages: image collection (`collect_images`), safe image opening (`_open_image`), local decoding (`_decode_image`), payload classification (`classify_payload`), URL normalisation (`normalize_url`), indicator analysis and IOC correlation (`analyze_url`), message-level context (`email_context`), evidence generation (`_finding`/`_finalize`) and integration (`merge_into_iocs`). `qr_redirect.py` is imported only when redirect inspection is explicitly enabled. `analyzer.analyze_email` calls the engine right after `ioc_extract.extract`, stores the outcome in `result["qr_phishing"]` and merges decoded web URLs into `result["iocs"]["urls"]` (`source: "qr code"`), so threat memory, URL scoring, Attack DNA, the Entity Graph, Retro-Hunt and the Investigation Agent use them through their existing interfaces. `investigation_agent.build_scan_evidence` adds one evidence section (type `QR`, placed before campaign intelligence, emitted only when an image was examined) and `report.qr_phishing_md` adds a subsection of report section 9. No dashboard changes.

**Supported image sources.** Attachments and inline MIME images (with or without a filename), `<img src="data:image/...">` in HTML parts, and images inside `.zip`, `.docx`, `.xlsx`, `.pptx` attachments (never extracted to disk, never nested). Formats: PNG, JPEG, GIF, BMP, WebP (first frame only). Remote `http(s)` images are NOT fetched and are disclosed as a limitation. PDF, SVG and TIFF images are not examined.

**Workflow.** Collect candidate images (bounded) -> de-duplicate by SHA-256 (an identical image is decoded once and the other names are recorded) -> check format signature, byte size and pixel dimensions BEFORE decoding -> try a few bounded pre-processing variants (original, 2x upscale, inverted, contrast, threshold, quiet-zone padding) with each available decoder, stopping at the first variant that decodes -> classify every decoded value (web URL, scheme-less address, URL inside text, dangerous scheme such as `javascript:`, Wi-Fi, OTP, mail, phone, SMS, geo, vCard, payment, plain text) -> for web URLs run `ioc_extract._judge_url` (the existing engine) and add QR-specific checks -> correlate with the visitor's threat memory -> add message-level indicators -> build evidence.

**Indicators.** From the existing URL engine: shortener, raw IP host, punycode, brand look-alike, risky TLD, credential-style path, deep subdomains, plain HTTP. Added for QR: IPv4 hidden as decimal/hex/octal, `user@host` deception, mixed-script and Unicode brand look-alike hosts (confusable-character folding, then the existing brand check), percent-encoded host, another URL carried in a query parameter (open-redirect pattern), double encoding, non-standard port, hidden whitespace/zero-width/bidirectional characters, dangerous schemes. Message level: several QR codes leading to different destinations, destination unrelated to the sender in a message that asks the reader to scan (and names a brand whose listed domains do not include the destination), image-only message. A threat-memory entry counts as a malicious IOC match only when its reputation is at least 0.7 and its category is not the neutral "observed" default; a value merely seen before is shown as context. **A QR code is not flagged merely because it holds a URL**: a clean `https` URL yields severity `info`, assessment `no_indicators_found`, low confidence. Message-context indicators alone never reach the "suspicious" threshold.

**Evidence.** Each decoded code keeps: evidence id (`QR#`), source filename/image reference, extraction source, image SHA-256, decoded content (control and bidirectional characters made visible; Wi-Fi passwords and OTP secrets redacted), URL, host, domain, indicators with weights and basis, IOC matches, source module, confidence, severity, explanation, UTC timestamp and limitations. The record separates `observed` (what was decoded), `derived` (what the checks computed) and `inferred` (assessment/conclusion). Confidence is a documented heuristic of evidence strength, not a probability of malice. The report shows URL query values and long tokens hidden; the evidence register records host/domain and counts only.

**Dependencies.** `requirements.txt` now lists Pillow and `opencv-python-headless` for QR decoding (pyzbar is NOT a default dependency, see below). The code imports them lazily and optionally: nothing is imported at start-up or for an email without images (such an email returns `not_applicable` without probing any decoder). When an image is found, OpenCV + NumPy are used if available. If OpenCV cannot be used, the structured `unavailable` result is returned: pyzbar is never imported by default. **Optional pyzbar fallback:** set `SIH26106_QR_ALLOW_PYZBAR=1` (also `true`/`yes`/`on`) to allow it; pyzbar is then imported only when OpenCV cannot be used. It requires `pip install pyzbar` and the native ZBar library (e.g. `libzbar0`); importing it makes Python search for that library and can start system utilities (`ldconfig -p`, `gcc`, `ld`), so enable it only where such subprocesses are acceptable (not in strict offline or sandboxed runs). `result["qr_phishing"]["decoder"]` reports `probed: false` when no probing happened. If the decoder dependencies are missing, an email that contains images gets status `unavailable`, an explicit "uncertain" finding and a report note: a gap, never a clean result. Decoding is fully offline.

**Security protections.** Decoded content is never opened, fetched, rendered or executed. Archive members are read with a hard byte limit even if the header lies; encrypted and oversized members are skipped and reported; member names are never used as paths. Redirect inspection is OFF by default, never runs in offline mode (`SIH26106_OFFLINE`), and only when `SIH26106_QR_REDIRECT_ANALYSIS=1`; it follows at most 4 hops by hand, allows only http/https on ports 80/443, requires every resolved address to be globally routable, connects to the pinned resolved address, re-checks every hop, sends only HEAD and reads no body.

**Resource ceilings.** Every limit can be lowered or raised through its `SIH26106_QR_*` environment variable but never above an absolute ceiling in the code. A missing value uses the default; a non-integer or a value below 1 is rejected (default used); a value above the ceiling is clamped. Rejected or clamped overrides are listed in `result["qr_phishing"]["limits"]["adjustments"]` and the effective values in `["limits"]["limits"]`.

| Limit (variable suffix) | Default | Ceiling |
|---|---|---|
| Distinct images examined (`MAX_IMAGES`) | 20 | 50 |
| Bytes per image (`MAX_IMAGE_BYTES`) | 5 MB | 10 MB |
| Pixels per image (`MAX_IMAGE_PIXELS`) | 12 000 000 | 25 000 000 |
| Pixels per side (`MAX_IMAGE_SIDE`) | 8000 | 12 000 |
| Codes per image / per email (`MAX_PER_IMAGE`, `MAX_TOTAL`) | 8 / 30 | 16 / 100 |
| Archives per email (`MAX_ARCHIVES`) | 5 | 10 |
| Entries inspected per archive (`MAX_ARCHIVE_ENTRIES`) | 200 | 1000 |
| Bytes per archive member (`MAX_ARCHIVE_MEMBER_BYTES`) | 5 MB | 10 MB |
| Extracted bytes per archive (`MAX_ARCHIVE_TOTAL_BYTES`) | 20 MB | 50 MB |
| Archive size opened (`MAX_ARCHIVE_BYTES`) | 15 MB | 25 MB |
| Compression ratio per member (`MAX_ARCHIVE_RATIO`) | 100 | 200 |
| Decoding time per email in seconds (`MAX_SECONDS`) | 20 | 60 |
| HTML characters scanned per part (`MAX_HTML_CHARS`) | 2 000 000 | 8 000 000 |
| MIME parts walked (`SIH26106_MAX_MIME_PARTS`, shared name) | 200 | 500 |

The decoding time budget is checked between images and between pre-processing variants; a single decoder call is not interrupted.

**Partial analysis.** Whenever a limit stops the examination, the result is `partial` and lists a structured entry in `result["qr_phishing"]["incomplete"]` (`code` + `detail`): MIME part limit reached or MIME walk failed, unreadable MIME part, HTML part longer than the scan limit (inline `data:` images after the cut-off were not examined), too many inline images, archive count/entry/size limits, original message bytes unavailable, image or time limits. A message whose examination was incomplete is never reported as `not_applicable`; the evidence register records an "uncertain" finding, and the absence of a QR finding is explicitly not a clean result. Fully examined messages behave as before.

**URL credential redaction.** In the Markdown report (and every export rendered from it) the user-name and password of any `scheme://user:pass@host/...` URL are replaced by `[redacted]`; the host and the rest of the URL (with the existing query-value and token redaction) remain. Redaction covers the standard user-info position of URLs that carry a scheme; a bare `user:pass@host` without a scheme is not recognised. The stored evidence (`result`) keeps the original decoded value unchanged. QR indicator text no longer repeats the user name.

**Redirect inspection limits.** One monotonic deadline (10 seconds) covers the whole inspection. DNS runs in one helper thread behind a single semaphore slot with a wait capped by the remaining time; after DNS, the TCP connect, TLS handshake, request, status line and response headers use non-blocking sockets and every wait is limited to the time left until that deadline (not to an inactivity timeout), so a server that trickles headers cannot extend it. Malformed URLs (such as an unterminated IPv6 bracket) and any C0 control character or DEL in the URL or in a redirect `Location` value are rejected with a structured `error`/`blocked` result (never encoded or repaired, never reported as a successful inspection), and `trace()` never raises. A zero-byte send raises a controlled connection error and the send loop checks the deadline on every iteration. Response headers are capped at 16 KB and no body is read. No threads are used for network I/O. The pinned-address connection, public-IP validation, TLS certificate and host-name verification, HEAD-only requests, the 4-hop and port limits and the explicit opt-in are unchanged. Honest limits: the operating-system DNS lookup cannot be cancelled, so an abandoned lookup may keep running in its single helper thread until the resolver returns (the trace does not wait for it and later lookups are refused); the guarantee is that the trace returns by the deadline plus negligible local CPU/scheduling time, not a real-time guarantee. Not exercised against a live network.

**QR-specific scoring integration.** Traced path: decoded QR web URL -> `merge_into_iocs` -> `iocs["urls"]` -> `iocs["url_score"]` -> `memory_url_risk` in `analyzer.py` -> `risk.score(url_risk=...)` with the existing `suspicious_url` weight (10 of 100 points); no separate QR score, no weight changed or hard-coded in the QR module. A clean QR URL has risk 0 and adds nothing. A QR URL's score is its existing URL risk plus structural QR evidence (obfuscated IP, user-info deception, mixed-script or Unicode look-alike host, encoded host, hidden characters, stored threat-intelligence match); message-context indicators raise it only when structural evidence of at least 0.3 already exists. **Duplicate URLs:** when the same URL is already in `iocs["urls"]` (body link or an earlier QR code) no second entry is created; the existing entry keeps its url, source and evidence, its risk becomes the maximum of the existing risk and the QR score (never lower), QR indicator labels are added to its flags without duplicates, `suspicious` is recalculated (never cleared), and every QR evidence id is kept in `qr_evidence_ids`. A malformed QR score adds no risk; a malformed existing risk is left untouched for the analyzer's input validation. `suspicious_urls`, `url_score` (never lowered), domains, IPs and counts are then recomputed, and the analyzer's threat-memory loop runs afterwards on the same entries, so the merged risk is what is remembered. The URL signal contributes at most 10 points, so a QR URL alone cannot lift a message to Medium (30) or above, but it can add to other evidence. Non-URL payloads (e.g. `javascript:`) and undecodable codes are evidence only and do not enter the score.

**Known limitations.** Damaged, tiny, curved or low-contrast codes may not decode (reported as "QR-like region not decodable", an uncertain finding). Only the first frame of animated images is read. Images served remotely, inside PDFs, nested archives or password-protected archives are not seen. Offline heuristics cannot prove a destination safe. The brand-context check uses the existing short brand list. Verification status and remaining limitations are recorded in `REVIEW.md`.

**Integration interfaces.** `qr_phishing.analyze(raw=None, parsed=None, iocs=None, redirects=None) -> dict` (never raises), `qr_phishing.merge_into_iocs(iocs, qr)`, `qr_phishing.decoder_status()`, `qr_phishing.analyze_url(url)` (reusable URL judge), `report.qr_phishing_md(result)`.

## Phase 8.3 - HTML Smuggling Detection

**Status: implementation delivered, verification pending.** No test, compile check, scan or benchmark has been run by the author; independent verification is reserved for review.

### Architecture
`html_smuggling.py` is an independent, dependency-free engine (standard library only). `analyzer.analyze_email` calls `html_smuggling.analyze(raw=raw, parsed=parsed)` once, fail-soft, and stores the result at `result["html_smuggling"]`. `investigation_agent.build_scan_evidence` adds an `HS` evidence section, `report.html_smuggling_md` renders it inside report section 9. `app.py`, `email_parser.py`, `risk.py` and all score weights are unchanged; the dashboard is left to Phase 8.10.

```
raw .eml / parsed attachments -> collect_sources (bounded MIME walk) -> per-source inspection
   -> script + event-handler contexts, API patterns, Base64 candidates, data: URIs, download anchors
   -> strict bounded Base64 decode (hash + signature only) -> correlation -> HS# evidence -> result["html_smuggling"]
```

### Supported HTML sources
`text/html` bodies (including parts the parser does not keep), `application/xhtml+xml`, `image/svg+xml`, and attachments named `.html .htm .xhtml .shtml .svg .mht .hta`. Parsed attachments are used as a fallback. HTML inside archives is not opened (stated as a limitation).

### Detection methodology
A single API never establishes intent; findings come from payload observations or from correlated constructions.
- **Base64**: strict validation (alphabet, length, padding, no mixed standard/URL-safe), decoded-size cap, bounded nested-layer decoding (default 3), SHA-256, entropy, printable ratio, signature check. Ordinary text-like Base64 is counted, not flagged.
- **Signatures** (observation of first bytes, never a file-type conclusion): ZIP, Java-archive candidate (ZIP with `META-INF/`/`.class` name in the first 64 KB), RAR, 7z, PDF, PE (MZ plus PE header at `e_lfanew`; MZ alone is reported as `mz_unverified`), ELF, Java class, gzip, CAB, OLE2.
- **Construction**: `atob`, `new Blob`, Blob MIME type, `URL.createObjectURL`, `new Uint8Array`/`Uint8Array.from`/`charCodeAt`, `createElement('a')`, `download` assignment, `click()`, `msSaveBlob`/`saveAs`, location/`window.open` navigation. Correlated per script block or inline handler (strong) and document-wide (confidence reduced). Subtypes: `decoded_payload_blob_download` (high; critical with a PE signature in the same scope), `decoded_payload_blob` (medium), `blob_download` without encoded input (low: also used by legitimate export features), `blob_object_url` (low).
- **Data URIs**: `text/html`, SVG with script, `application/octet-stream`, archive/executable/PDF types, percent-encoded and Base64 forms, MIME/signature mismatch on benign media types (high); an `<a download>` pointing at the URI raises severity one level. Never rendered.
- Severity/confidence are deterministic rule outputs (base + additive terms, documented in code), not probabilities. Confidence labels: high >= 0.75, medium >= 0.5, else low.

### Evidence format
Findings are `HS1..HSn` (deterministic, document order, deduplicated). Each has: `source` (source id, filename, MIME part, type, content type), `location` (element, context kind, character offsets, line), `observed` (patterns, encoded length, bounded excerpt: head/tail/length only, never a whole payload), `derived` (decoded length, SHA-256, signature + basis, layers, entropy, decoded kind), `inferred` (assessment, conclusion, severity, confidence), `indicators` (label + basis observed/derived/inferred), `explanation`, `observed_utc`, `provenance` (module, version, `executed_content: false`), `limitations`, `related` (real HS ids). In the scanner register they appear as `S#` evidence of type `HS` (the register validator requires `S#`); the detector id is in `metadata.hs_evidence_id`. Nothing is added to the register when no HTML source exists or when sources were fully inspected with no finding and no dynamic code (existing ids stay stable); failure or incompleteness always adds an `uncertain` finding.

### Security protections
No JavaScript execution, no HTML rendering, no `eval`/`exec`, no browser, no network, no filesystem writes, no archive extraction; decoded bytes exist in memory only to hash and match signatures. MIME types and filenames are not trusted. All excerpts are bounded and control-character-free; the report escapes Markdown. A detector fault becomes `status: failed` (evidence + report show a gap), never a clean verdict.

### Resource limits (environment `SIH26106_HS_<NAME>`, clamped to a ceiling, invalid values fall back)
`MAX_RAW_BYTES` 25 MB, `MAX_MIME_PARTS` 200, `MAX_SOURCES` 25, `MAX_HTML_CHARS` 2,000,000 per source, `MAX_TOTAL_HTML_CHARS` 6,000,000, `MAX_CONTEXTS` 300, `MAX_B64_CANDIDATES` 60 per source, `MAX_DECODED_BYTES` 4 MB per payload, `MAX_TOTAL_DECODED` 16 MB, `MAX_DEPTH` 3, `MAX_FINDINGS` 100, `MIN_B64_CHARS` 128. Reaching any limit sets `status: partial`, `incomplete: true` and lists it in `limits_hit`.

### Dependencies and interfaces
No new dependency. `html_smuggling.analyze(raw=None, parsed=None) -> dict` (never raises), `failure_result(reason)`, `collect_sources`, `decode_base64`, `signature_of`, `for_evidence`; `report.html_smuggling_md(result)`. Result keys: `status` (`not_applicable|ok|partial|failed`), `incomplete`, `limits_hit`, `sources_examined`, `sources`, `findings`, `finding_count`, `max_severity`, `limitations`, `limits`, `analyzed_utc`, `version`, `error`.

### Known limitations
Static only: strings assembled at run time, aliased APIs, `eval`/`Function`/`fromCharCode` chains and payloads split across string concatenation are not resolved (dynamic code is reported as a limitation); Base64 split into concatenated literals is not reassembled; HTML in archives and remote scripts are not inspected; signatures cover only the first bytes; heuristics are rule-based and have not been calibrated on a corpus. The result adds no score weight: findings are indicators for the analyst.

## Phase 8.4 - Advanced Attachment Forensics

**Status: implementation delivered, verification pending.** No test, compilation, scan or benchmark has been run by the author.

`attachment_forensics.py` (standard library only) statically inspects the attachments already extracted by `email_parser` (size-limited, `parsed["attachments"]`); declared MIME types come from a bounded header-only MIME walk of the raw message. `analyzer.analyze_email` calls `attachment_forensics.analyze(raw=raw, parsed=parsed)` once, fail-soft, and stores the result at `result["attachment_forensics"]`. `investigation_agent` adds an `AF` evidence section; `report.attachment_forensics_md` renders it in section 9. Scoring, IOC handling, `app.py`, Phase 8.1-8.3 results and `antivirus_scan` are untouched; this module does not scan for malware.

**Security boundary:** attachments are never executed, opened by an application, rendered, written to disk, extracted or fetched. Archives are read in memory only: central-directory metadata, 4 KB member heads, and size-capped reads of nested containers and relationship files. Macros, scripts, PDF actions and embedded objects are never run.

**Capabilities**
- *Identification*: magic bytes (PE/MZ, ELF, Java class, ZIP/JAR/APK, OOXML docx/xlsx/pptx via member names, RAR, 7z, gzip, CAB, ISO, PDF, OLE2, RTF, PNG/JPEG/GIF, LNK) plus text/script heuristics; compared with the declared MIME type and the filename extension (`extension_signature_mismatch`, `mime_signature_mismatch`); filename checks (double extension, bidirectional/control characters, padding, trailing dot/space, length).
- *ZIP*: entry count, declared/compressed totals and ratios, encrypted-flag members, `..` and absolute/drive member names, control characters, executable/script members, member head signature vs extension, nested archives opened to a depth limit with their own findings (`member_path` such as `a.zip!inner.zip`), malformed archives reported explicitly. Declared sizes are header values and may be false; bounded reads compare actual vs declared size for nested containers.
- *Office/PDF/RTF*: OOXML VBA project parts, macro content types/extensions, embedded/ActiveX parts, external relationships (scheme and host only; `attachedTemplate`/`oleObject`/`frame` raise severity); PDF name-token scan (`/JavaScript /JS /OpenAction /AA /Launch /EmbeddedFile /SubmitForm /GoToR /RichMedia /XFA /Encrypt`, `#xx` name obfuscation, header offset); OLE2 VBA/auto-run markers; RTF object control words.
- *Executables/scripts*: executable signatures, PE facts (machine, sections, DLL flag, subsystem), Windows shortcuts, script indicators (encoded commands, download/execute primitives, dynamic execution, host objects, char-code building, long Base64 literals, long lines, hex/backtick escapes, concatenation), reported as indicators.

**Evidence and hash semantics.** Findings are `AF1..AFn` (deterministic order, deduplicated) with `classification`: `confirmed_observation` (a parsing fact: flag, name, byte signature), `suspicious_indicator` (heuristic; never a malware verdict) or `unsupported_inspection` (a gap). Each carries attachment id, filename, declared MIME, size, SHA-256 of the exact attachment bytes (null when not inspected), detected type, `member_path`, observed/derived/inferred parts, indicators, severity, confidence (deterministic rule output, not a probability), `observed_utc`, provenance (`executed_content: false`, `extracted_to_disk: false`) and limitations. Register entries use `S#` ids of type `AF` (`metadata.af_evidence_id` holds the detector id). Nothing is registered when there is no attachment or when attachments were fully inspected with no finding (existing ids stay stable); partial, unsupported, skipped or failed inspection always adds an `uncertain` finding.

**Limits** (`SIH26106_AF_<NAME>`, clamped, invalid values fall back; reaching one gives `status: partial`, `incomplete: true` and a `limits_hit` entry): `MAX_ATTACHMENTS` 25, `MAX_ATTACH_BYTES` 15 MB, `MAX_ENTRIES` 2000, `MAX_HEAD_READS` 300, `MAX_DEPTH` 3, `MAX_NESTED` 50, `MAX_MEMBER_READ` 8 MB, `MAX_TOTAL_DECOMPRESS` 32 MB per attachment, `MAX_DECLARED_TOTAL` 1 GB (flag threshold), `RATIO_LIMIT` 100, `MAX_RELS` 100, `MAX_REL_BYTES` 256 KB, `SCAN_BYTES` 5 MB, `MAX_FINDINGS` 150. One failing attachment becomes `status: failed` for that attachment only.

**Unsupported / limitations.** RAR, 7z, CAB and ISO contents are identified but not listed (TAR, GZIP and TGZ contents are inspected since Phase 8.5, see below); encrypted members/PDFs are not read; compressed PDF object streams, VBA code, shortcut targets and executable internals beyond PE header facts are not decoded; signatures cover the first bytes only; script analysis is pattern matching (run-time-built strings are invisible); files beyond the size limit are skipped and reported; no findings means nothing suspicious in what could be inspected, never "safe". No claim of comprehensive malware detection is made.

### Phase 8.4 review corrections (implementation delivered, verification pending)
- **ZIP structural validation:** every attachment (and every nested container read) first passes `antivirus_scan.inspect_zip` (existing, bounded, central-directory-only; detects ZIPs hidden in prefixes, comments and gaps, malformed or overlapping structures, entry-count/ratio/size bombs). A rejection is reported as `hidden_zip_content`, `malformed_archive` or `zip_preflight_rejected` (suspicious indicator), attachment forensics skips its own detailed ZIP analysis (`_zip_forensics`) of it, the attachment status is `unsupported`, `limits_hit` gains `zip_preflight_rejected:<name>` and the result is `partial` with `incomplete: true`. If the validator is unavailable or errors, anything that looks like a ZIP is rejected (fails closed).
- **TAR:** identified by structure (ustar magic at offset 257 and/or a valid header checksum), not by extension. (Phase 8.4 left TAR contents uninspected; Phase 8.5 below now inspects TAR, GZIP and TGZ. RAR, 7z, CAB and ISO still give `partial` with an `unsupported_inspection` finding.)
- **Encrypted ZIP entries:** reported from the encryption flag in the central directory; entries are not read, the result is `partial`.
- **Partial vs complete:** `ok` means every attachment was inspected within limits and no archive/format gap exists; any skipped, unsupported, rejected, truncated or failed inspection gives `partial` (or `failed` for the whole engine) and an `uncertain` evidence finding. Never a clean result.
- **Evidence ids:** `AF` register entries are appended after all other sections, so existing `S#` ids from Phase 8.1-8.3 are unchanged; AF entries are identified by `metadata.af_evidence_id` (`AF1..`, deterministic) and `metadata.attachment_id`/`sha256`, not by position. Limits are unchanged from the table above.

- **Hidden ZIP after a non-ZIP file (Phase 8.4 correction):** after the strict preflight accepts the data, a bounded structural check looks for a valid ZIP end-of-central-directory record inside a file whose signature identifies it as PDF, PNG, JPEG, GIF, RTF, OLE2, gzip, RAR, 7z, CAB, ISO, LNK or Java class (signature-based, not extension-based). It records `hidden_zip_after_file` (high, suspicious indicator) with the container type, ZIP offset/prefix length, whether a local header sits at that offset and, for PDF, whether `%%EOF` precedes it. `antivirus_scan.inspect_zip` runs first and performs its existing bounded central-directory metadata inspection: it may construct a `ZipFile` and enumerate `ZipInfo` records (member names, declared sizes, compression ratios, nested-archive counts). Attachment forensics then detects the appended ZIP and skips its own `_zip_forensics()` analysis of it. This AF path does not read member contents, extract files or decompress member data, and it records no per-member findings for the appended archive; the validator's metadata enumeration is a separate, earlier step. The attachment is `unsupported`, `limits_hit` gains `hidden_zip_after_file:<name>` and the result is `partial`. Executable-stub (PE/MZ, ELF) prefixes are not judged by this rule, so legitimate self-extracting ZIPs keep the validator's existing accept/reject behaviour.

## Phase 8.5 - Bounded Archive Content Forensics

**Status: implementation delivered, verification pending.** No test, compilation, scan or benchmark has been run by the author.

Extends `attachment_forensics.py` (no new module, no new dependency; standard-library `tarfile` and `zlib` only). `_inspect_bytes` now routes TAR to `_tar_forensics` and GZIP (including TGZ) to `_gzip_forensics`; everything is in memory, statically, and recursive inspection reuses the existing helpers (`identify`, `_name_checks`, `_bad_member_name`, `_zip_forensics`/`_zip_preflight` for nested ZIPs, `_pdf_forensics`, `_script_forensics`, `html_smuggling.analyze` for HTML-like members). Scoring, verdicts, IOCs, `analyzer.py`, `investigation_agent.py`, `report.py` and the result schema are unchanged (new findings are ordinary `attachment_forensics` findings; AF evidence ids and `S#` ordering are unaffected).

**Supported:** TAR (uncompressed), GZIP and TGZ (gzip wrapping TAR). **Still unsupported (explicit `unsupported_inspection`, result `partial`):** RAR, 7z, CAB, ISO. No standard-library parser exists for them and no optional third-party parser is used, so none is claimed; nothing is installed or launched.

**Security boundary:** archives are never extracted, written to disk, executed, rendered or fetched. TAR members are read by slicing the bytes already held in memory (no `extract`-style API is called); gzip is inflated with a hard output cap (`zlib.decompressobj` with `max_length`); symlinks and hard links are recorded and never followed or resolved against the filesystem (targets are judged lexically); names, modes and declared sizes are untrusted.

**Detections:** path traversal, absolute/drive paths, control/bidi characters, over-long names; duplicate and conflicting member paths (`duplicate_member_paths`, high when type or size differs); symlink/hardlink entries (`link_entries`), link targets leaving the archive (`link_target_escape`), members written through an earlier symlink (`symlink_path_write`); device/FIFO members; setuid/setgid bits; declared-vs-available size inconsistency (truncated TAR, gzip trailer size mismatch); gzip decompression limit reached, extreme ratio, trailing data after the stream, truncated or corrupt streams, suspicious original name in the gzip header; executable/script members and members whose content contradicts their extension; nested archives and depth; nested PDF, Office (via ZIP), script and HTML members (`html_smuggling_in_member`). Findings keep the three classes (`confirmed_observation`, `suspicious_indicator`, `unsupported_inspection`) and carry `member_path` (nested members use `outer!inner`), bounded observed metadata, confidence, provenance and limitations. Nothing is claimed to be malware.

**New limits** (`SIH26106_AF_<NAME>`, invalid values fall back, excessive values are clamped to the ceiling; every limit reached sets `status: partial`, `incomplete: true` and a `limits_hit` entry): `MAX_ARCHIVE_MEMBERS` 2000 (ceiling 20000), `MAX_ARCHIVE_DECOMPRESSED` 16 MB per archive (64 MB), `MAX_MEMBER_BYTES` 2 MB read per member (16 MB), `MAX_MEMBER_READS` 200 (2000), `MAX_NAME_CHARS` 255 (1024), `MAX_SECONDS` 10 per attachment (60). Existing limits still apply and are shared across nesting: `MAX_DEPTH` 3, `MAX_NESTED` 50, `MAX_TOTAL_DECOMPRESS` 32 MB per attachment, `RATIO_LIMIT` 100, `MAX_FINDINGS` 150. Limit names recorded in `limits_hit`: `archive_member_limit`, `archive_decompressed_bytes_limit`, `member_over_read_limit`, `member_read_limit`, `archive_depth_limit`, `nested_archive_limit`, `decompression_budget_limit`, `attachment_time_limit`, `tar_stream_incomplete`, `gzip_stream_incomplete`, `gzip_trailing_data_not_inspected`, `declared_size_inconsistent`.

**Known limitations:** members above the per-member byte limit are only head-inspected; archives above the member/byte/read/time limits are only partly inspected (always reported as `partial`); sparse TAR members are never read or reconstructed: each gives an `unsupported_inspection` finding (`sparse_member_not_inspected`, with member path), a `limits_hit` entry `sparse_member_not_inspected:<path>` and a `partial` archive and overall result (ordinary zero-length files are unaffected); encrypted or exotic formats are not decoded; gzip members after the first and trailing bytes are not inspected; the time budget is checked between members and before inflating, not inside a single inflate (which is bounded by the output cap); heuristics are unexercised rules, not a malware verdict.

## Phase 8.6 - BZIP2 and XZ Archive Forensics

Extends `attachment_forensics.py` (no new module, no new dependency; standard-library `bz2` and `lzma` only). `_inspect_bytes` routes BZIP2 and XZ streams to `_compressed_forensics`, which decompresses in memory with a hard output cap and hands the result back to the existing inspection (`identify`, `_name_checks`, `_tar_forensics`, the strict ZIP preflight and `_zip_forensics`, `_pdf_forensics`, `_script_forensics`, `html_smuggling.analyze` through `_html_member`). No TAR, ZIP or HTML-smuggling logic is duplicated. Scoring, verdicts, IOCs, `analyzer.py`, `investigation_agent.py`, `report.py`, the result schema, finding classifications, confidence semantics, AF evidence ids and `S#` ordering are unchanged (new findings are ordinary `attachment_forensics` findings). Phase 8.4 and 8.5 behaviour, including sparse TAR handling and the GZIP corrections, is untouched.

**Supported:** BZIP2 (`BZh` followed by a block-size digit 1-9), XZ (`FD 37 7A 58 5A 00`), and TAR/ZIP/PDF/script/HTML content inside them, including `.tar.bz2`/`.tbz2`/`.tbz`, `.tar.xz`/`.txz` and compression layered on compression (for example XZ around BZIP2 around TAR). Identification is structural; `.bz2`, `.tbz2`, `.tbz`, `.xz` and `.txz` are only hints compared with the detected type (`extension_signature_mismatch` when they disagree) and never cause or prevent decompression. The inner name is derived from the outer name (`.bz2`/`.xz` stripped, `.tbz2`/`.tbz`/`.txz` become `.tar`) and is also only a hint. Nested paths keep the `outer!inner` convention (for example `a.tar!run.exe`). A file that merely begins with `BZh` plus a digit is identified as BZIP2 and, if it does not decode, is reported as a corrupt stream rather than as clean.

**Security boundary:** streams are decompressed in memory only; nothing is written to disk, extracted, executed, rendered or fetched, and no `bz2.open`/`lzma.open`/file-object API or one-shot unbounded `decompress` helper is used. Every decoder call passes `max_length` (at most 1 MiB per step, never more than the remaining cap plus one byte) and at most 64 KiB of compressed input (`_IN_STEP`), so output cannot exceed the cap and neither output-heavy nor input-heavy work can run unchecked between two deadline checks; the wall-clock deadline is checked before every such step. The XZ decoder is created with a 64 MiB memory limit (`_XZ_MEMLIMIT`) because an XZ header can request a dictionary far larger than the output cap. Output of a stream that fails to decode (corrupt data, failed integrity check, stalled decoder, time or memory limit) is discarded and never inspected; no recovery is attempted.

**Resource limits (existing, shared):** `MAX_ARCHIVE_DECOMPRESSED` per stream, `MAX_TOTAL_DECOMPRESS` per attachment across all nested layers, `MAX_DEPTH`, `MAX_NESTED` (each compressed layer inside a compressed layer counts), `MAX_SECONDS`, `RATIO_LIMIT`, plus the attachment-level and `MAX_FINDINGS` limits. No new environment variable was added. Every limit reached sets `limits_hit`, `incomplete: true` and `status: partial`. New `limits_hit` names: `bzip2_stream_incomplete`, `xz_stream_incomplete`, `xz_memory_limit`, `bzip2_trailing_data_not_inspected`, `xz_trailing_data_not_inspected`, `bzip2_concatenated_stream_not_inspected`, `xz_concatenated_stream_not_inspected`, `unsupported:corrupt_bzip2`, `unsupported:corrupt_xz` (each suffixed with the member path); existing names (`archive_decompressed_bytes_limit`, `decompression_budget_limit`, `archive_depth_limit`, `nested_archive_limit`, `attachment_time_limit`) are reused.

**Findings:** `malformed_archive` (invalid header, corrupt data or failed checksum; attachment `unsupported`), `truncated_bzip2`/`truncated_xz` (data before the break is inspected but unverified; `partial`), `decompression_limit_reached` (output cap or XZ memory limit), `suspicious_compression_ratio`, `bzip2_trailing_data`/`xz_trailing_data` and `bzip2_concatenated_stream`/`xz_concatenated_stream` (bytes after the first stream are reported, not decompressed or analysed; `partial`), plus every existing archive, member, executable, script, PDF and HTML-smuggling finding on the decompressed content.

**Known limitations:** only the first stream of a concatenated BZIP2/XZ file is inspected; trailing bytes (including XZ stream padding) are reported, never analysed; the standard library does not distinguish a checksum failure from other corruption, so both are reported as one uninspected corrupt stream; BZIP2 declares no size and XZ index/size mismatches are rejected by `lzma` as corrupt, so no separate declared-size finding exists for these formats; the deadline is checked between decoder steps (at most 1 MiB of output or 64 KiB of input each), not inside a step, and inspection of the decompressed content outside TAR member loops (single-file ZIP, PDF, script, HTML scans) is bounded by size limits rather than re-checked against the deadline; an XZ stream using no integrity check (`CHECK_NONE`) cannot be integrity-verified; heuristics remain unexercised rules, not a malware verdict. Unsupported or incomplete inspection is always uncertain and never clean.

**Verification status:** verified locally on Python 3.12 (see REVIEW.md for commands and results): attachment-forensics, HTML-smuggling and evidence-integration tests, the CI-equivalent full suite, `compileall`, Bandit (`-lll`) and pip-audit. CodeQL and the private SQL-export corpus tests were not available.

---

# Phase 8.7 — Unified Campaign Timeline

> **Evidence-driven chronology, not attribution.** The timeline groups observations into a readable sequence for analyst review. A grouping or relationship does not establish common ownership, coordination, or attacker identity, and the timeline does not alter the email threat score or verdict.

Algorithmistic includes a Unified Campaign Timeline over the analysed emails retained in the current session. It presents evidence-linked observations in chronological context and connects them to the available thread-reconstruction context. The feature is designed to make related activity easier to inspect without turning correlation into attribution.

### Design and safeguards

- **Input validation and deterministic processing:** timeline inputs are validated before processing. A deterministic input fingerprint supports session caching; when a reliable fingerprint cannot be produced, the result is not cached.
- **Duplicate handling:** identical full-content relationship records are collapsed. Conflicting records for the same message are retained and disclosed rather than silently overwritten.
- **Conservative conflict handling:** disagreements in relationship class, confidence, or score are handled conservatively. A conflict is surfaced as uncertainty, not resolved by choosing the most favourable interpretation.
- **Bounded provenance:** each observation retains a bounded list of originating messages, and each message retains a bounded number of distinct source records. The current caps are 25 originating messages per observation and 5 distinct records per message.
- **Explicit omission accounting:** provenance truncation is disclosed with origin and record omission counts. A truncated provenance list must not be read as a complete record of all supporting messages.
- **Analyst-facing warnings:** the timeline UI displays provenance truncation and relationship-conflict notes where applicable.
- **Fail-soft integration:** the panel is isolated so a timeline rendering failure does not break the surrounding dossier.
- **No scoring side effects:** the timeline is a presentation/correlation layer. It does not modify the machine score, verdict, or evidence source records.

### Where it appears

Open the analysed-email dossier and expand **Unified Campaign Timeline**. The panel is built from the current session's successfully analysed messages and the session's thread-reconstruction result. It is session-scoped; it is not a global cross-user campaign database.

### Implementation files

- `campaign_timeline.py` — input validation, deterministic fingerprinting, relationship de-duplication, conservative conflict handling, bounded provenance, and timeline construction.
- `campaign_timeline_ui.py` — timeline presentation and provenance/conflict warnings.
- `test_campaign_timeline.py` — regression coverage for validation, de-duplication, bounds, omission counts, conflict handling, determinism, and UI warnings.
- `app.py` — dossier integration and session cache wiring.

### Interpretation limits

The timeline is only as complete as the messages and records available in the current session. Missing messages, unavailable timestamps, conflicting source records, and provenance caps can limit chronology or context. Similarity, sequence, or a shared relationship is an investigative lead—not proof that two messages were sent by the same person or group.

---

## Phase 8.8 — Threat Hunting Query Language (THQL)

> **Search, not detection.** THQL lets an analyst query evidence Algorithmistic already holds using readable expressions. It never changes a threat score or verdict, never writes to any store, and a match is evidence that a condition held — not proof of malicious intent, common ownership or attribution.

### Where it appears
Analysed-email dossier → **Threat Hunting Query (THQL)** (section 11). It searches the current session's analysed emails, or threat memory (`threat_intel`, the store Retro-Hunt reads). Campaign ids come from the Unified Campaign Timeline when it has been built for the session.

### Syntax
```text
query     := or_expr
or_expr   := and_expr ("OR" and_expr)*
and_expr  := not_expr ("AND" not_expr)*
not_expr  := "NOT" not_expr | "(" query ")" | condition
condition := FIELD ("=" | "!=" | "<" | "<=" | ">" | ">=") value
           | FIELD ["NOT"] "CONTAINS" "text"
           | FIELD ["NOT"] "IN" "(" value ("," value)* ")"
           | FIELD "EXISTS" | FIELD "NOT EXISTS"
value     := "text" | 'text' | number | true | false
```
**Precedence:** parentheses, then `NOT`, then `AND` / `OR`. `AND` and `OR` may not be mixed at the same level without parentheses (rejected as ambiguous), so there is no hidden precedence. Keywords are case-insensitive; text comparison is case-insensitive.

**Missing data:** a value is *missing* when it is absent, `None`, or empty / whitespace-only text — never an empty-string value. A condition on a missing field is false (including `!=`, `NOT CONTAINS`, `NOT IN`); use `NOT EXISTS` to find missing fields. `NOT ( ... )` negates a whole sub-expression, so it also matches records where the field is missing. Empty text values in a query (`= ""`, `CONTAINS ""`) are rejected. `attachment.present` / `attachment.risky` are always present (true or false), so `EXISTS` on them is always true.

**Multi-valued fields:** `=`, `CONTAINS`, `IN` and the numeric operators match if any value matches; `!=`, `NOT CONTAINS`, `NOT IN` require the field to exist and no value to match. Evaluation is three-valued (true / false / unknown). A field is *uncertain* when it has more than the per-field value cap, has a text value longer than the string limit (only the first 4096 characters are compared), or its extraction failed (including a failure inside Retro-Hunt's artifact extraction, which is never treated as "no artifacts"). On an uncertain field a condition that finds no match is *unknown*, `NOT` and the negative operators keep it unknown, and a record is listed only if the whole query is true; such records are counted as *undecided* and the panel reports the capped, truncated, unreadable and undecided counts. A value that is seen still decides a condition, even on an uncertain field.

**Text:** comparison is case-insensitive and ignores surrounding blanks; `CONTAINS` is a plain substring test. In quoted text only a backslash-escaped quote (of the quote in use) and a doubled backslash are escapes; control characters are rejected. **Datasets:** a query uses fields of one dataset only (`emails` or `intel.*`).

### Field allowlist (unknown fields are rejected)
| Field | Type | Dataset | Meaning |
|---|---|---|---|
| `attachment.count` | num | emails | Attachment count |
| `attachment.extension` | str | emails | Attachment extensions, lower-case, no dot |
| `attachment.name` | str | emails | Attachment file names |
| `attachment.present` | bool | emails | Has at least one attachment |
| `attachment.risky` | bool | emails | Any attachment flagged risky by extension |
| `body.domain` | str | emails | Domains found in the body |
| `campaign.id` | str | emails | Unified Campaign Timeline campaign id |
| `campaign.strong_matches` | num | emails | Number of strong Attack DNA matches |
| `domain.any` | str | emails | Any domain the message references |
| `email.date` | str | emails | Date header text (sender-controlled) |
| `email.hash` | str | emails | SHA-256 evidence hash |
| `email.name` | str | emails | File / message name |
| `email.scan_id` | str | emails | Scan identifier (SC-...) |
| `entity.shared_count` | num | emails | Entities this message shares with other analysed messages |
| `intel.category` | str | memory | Stored category |
| `intel.first_seen` | str | memory | First seen |
| `intel.indicator` | str | memory | Stored indicator |
| `intel.last_seen` | str | memory | Last seen |
| `intel.observations` | num | memory | Observation count |
| `intel.reputation` | num | memory | Stored reputation |
| `intel.source` | str | memory | Source of the stored indicator |
| `intel.type` | str | memory | domain / ip / url |
| `ip.any` | str | emails | Any IP the message references |
| `ip.body` | str | emails | IPs written in the body |
| `ip.relay` | str | emails | Relay-hop IPs |
| `ip.resolved` | str | emails | IPs that referenced domains resolve to |
| `ml.probability` | num | emails | ML phishing probability |
| `recipient.address` | str | emails | To addresses |
| `recipient.domain` | str | emails | To domains |
| `reply_to.domain` | str | emails | Reply-To domain |
| `sender.address` | str | emails | From address |
| `sender.domain` | str | emails | From domain |
| `sender.ip` | str | emails | Estimated origin IP |
| `subject` | str | emails | Subject |
| `threat.level` | str | emails | Verdict level (as shown in the dossier) |
| `threat.score` | num | emails | Final score (as shown in the dossier) |
| `url.domain` | str | emails | Hosts of links in the message |

Fields are limited to what the existing result and threat-memory schemas actually contain. QR-code and HTML-smuggling findings are not exposed as fields yet (their result shapes are not stable enough to query reliably).

### Examples
```text
sender.domain = "example.com"
```

```text
subject contains "invoice" AND attachment.present = true
```

```text
sender.ip IN ("192.0.2.10", "198.51.100.20")
```

```text
attachment.extension IN ("html", "htm") AND attachment.risky = true
```

```text
campaign.id EXISTS AND threat.score >= 70
```

```text
sender.domain = "example.com" OR url.domain = "example.net"
```

```text
reply_to.domain EXISTS AND NOT reply_to.domain = "example.com"
```

```text
intel.type = "domain" AND intel.observations >= 3
```

### Execution architecture
query text → tokenizer → recursive-descent parser → AST → field / operator / type validation → bounded in-memory execution → structured results with provenance (record id, matching field, condition, matched value, source field, Date header or `last_seen`, campaign id, shared-entity labels). Email artifacts reuse `retro_hunt._case_artifacts` so domain/IP fields mean exactly what Retro-Hunt means. Threat memory is read with one fixed, parameterised `SELECT ... ORDER BY id DESC LIMIT ?` (newest rows first) over connections that the panel opens for the run and always closes; `PRAGMA query_only` is set on them and cursors are closed. Rows are then filtered in Python; query text is never placed in SQL. An unreadable or locked database is reported as a notice rather than as an empty result.

### Security safeguards
No `eval`/`exec`, no regular expressions, no SQL built from input, allow-listed fields and operators, type checking, results sorted deterministically. Central limits in `thql.py`: 1000 characters, 200 tokens, nesting 8, 20 conditions, 50 IN items, 256-character strings, 500 emails, 5000 memory rows per connection, 200 results, 200 values per field, 2-second execution budget. Errors are returned as short messages; the panel is fail-soft and cannot break the dossier.

### Reporting
Results can be downloaded as Markdown containing the query, the normalised query, bounds and every hit with its evidence references (`thql.to_markdown`). The existing investigation-report builders are not modified.

### Known limitations
Session scope only (no global database); timestamps shown are sender-controlled Date headers or stored `last_seen`; the time budget covers threat-memory loading (a progress handler aborts a running statement, rows are fetched in bounded batches) and record evaluation (checked between records and before each field is read), but a single extractor call (including `retro_hunt._case_artifacts`) is not interruptible and a very slow SQLite step is only interrupted at the next progress callback; there is one execution deadline that is never reset: a timeout while loading memory is reported separately from an unreadable database (`memory_load_timed_out`, with `memory_rows_loaded`), and because the same deadline then applies to evaluation, the rows that were loaded may be only partly evaluated — the panel states how many were loaded and how many were actually evaluated (`examined`), and never implies that unevaluated rows were searched; a timeout during evaluation is reported separately (`evaluation_timed_out`), and `timed_out` is true if either occurred; only the newest threat-memory rows (up to the cap per database) are searched; campaign ids appear only when the cached timeline matches the analysed emails; results are capped and flagged when truncated; positive matches on text longer than 4096 characters are limited to its first 4096 characters; an empty result means no stored evidence matched, not that activity did not occur. Independent verification is pending.

### Implementation files
`thql.py` (language and execution), `thql_ui.py` (panel), `app.py` (dossier integration).

## Phase 8.9 — Threat Hunting Automation & Scheduled Retro-Hunt

> **Leads, not conclusions.** Saved hunts are THQL queries that can be re-run on demand or on an opt-in schedule, with a comparison against the previous run. Nothing here changes a score or verdict, blocks an address, deletes mail or takes any incident-response action; the analyst reviews and acknowledges.

### Where it appears
Analysed-email dossier → **Threat Hunting Automation** (section 12, directly after THQL and before the evidence-hash caption). It offers a dashboard, analyst notifications, a saved-hunt table, create/edit/duplicate/enable-disable/delete (delete needs an explicit confirmation), **Run now**, execution history, per-run findings and Markdown/JSON export of one run.

### Reuse of THQL
Every query is validated by `thql.parse()` and executed by `thql.run()` with all THQL limits and read-only memory access; Phase 8.9 does not modify THQL. Only documented result keys are read (`ok`, `dataset`, `results`, `examined`, `matched`, `timed_out`, `truncated`, `records_capped`, `records_undecided`, the `records_with_*` counters and `memory_sources`). Memory connections are opened only for memory hunts and closed in a `finally`. No SQL is built from query text; no `eval`/`exec`.

### Execution states
`success` (complete; **zero matches is still success**), `timed_out`, `incomplete` (THQL reported capped, truncated, undecided or unreadable data), `failed` (nothing was recorded about the data; a memory hunt that could read no database is failed, not an empty success), `abandoned` (the run was interrupted, or its claim expired and another session took over; no findings, nothing implied) and `skipped` (an email hunt with no analysed emails was not executed; recorded once, not repeatedly). **Running** is not stored: it is shown while a fresh claim exists. Only success, timed_out and incomplete produce a finding set that later runs compare against.

### Scheduling, locking and recovery
No threads, timers or loops. A hunt is **due** when it is enabled, its frequency is not manual (hourly, 6 h, 12 h, daily, weekly) and its next-due time has passed. Due hunts run only while the page is open and the analyst ticked *Run due scheduled hunts automatically while this page is open* (off by default); a session checks at most every 30 s and runs at most 2 hunts per check. A run must win an atomic compare-and-swap claim in SQLite (`UPDATE ... WHERE lock_token IS <token just read>`), so reruns and other sessions cannot run the same hunt twice. A claim older than 300 s, or dated in the future (clock moved back), is stale: the next claimer takes it over and records the unfinished run as `abandoned`. A script interruption during a run is recorded as `abandoned` and the claim is released. After a failed or interrupted scheduled run the hunt is retried after the shorter of its interval and one hour; otherwise next-due is set from the completion time (UTC). An edit made while a run is in progress takes effect for scheduling when the run finishes recording. Deleting a hunt is a compare-and-swap on its claim and is refused while it runs.

### Change detection
Identity = `sha256(dataset|record_id)`; the attribute digest covers matched evidence (field, condition, value), score and level, never timestamps, labels, ordering, source text or campaign id (campaign ids exist only when a timeline is cached, so their absence must not look like a change). A run is compared only with the newest earlier run that has the same dataset, normalised query and compatibility key (emails: `emails`; memory: `memory:<databases queried>`, because THQL numbers memory rows per connection). Runs stored before the key existed are never used as a baseline. Editing a query so its normalised form changes starts a new baseline. The first run of a baseline is not reported as new.

**Statuses.** `baseline`, `new`, `possibly_new` (the earlier run was incomplete, so it may simply have missed the record), `changed`, `unchanged`, `uncertain` (no stable record id, or the id repeated), `gone` and `unverified`. **Corrected disappearance behaviour:** a confirmed `gone` requires both runs to be complete **and** both to be proven to cover identical input. Only email hunts can prove that (same set of unique, stable analysed-email ids). If any searched email lacks a stable id or ids repeat, its signature is unavailable and disappearance is `unverified`. Threat memory has no safe, consistent dataset signature here, so a memory-hunt signature is `None` and never matches anything, including another `None`; a memory hunt therefore **never** reports `gone`. Records that stop matching are reported as `unverified` (not confirmed), with their last-seen evidence kept for provenance. `new`, `possibly_new` and `changed` remain available for memory hunts.

### Persistence and retention (additive)
Tables `ha_hunts`, `ha_runs`, `ha_findings`, `ha_notifications` are created lazily with `CREATE TABLE IF NOT EXISTS` in the visitor's own threat-memory database, with CHECK constraints, indexes and partial unique indexes (one finding per record per run; one notification per run and kind). Tables created by the first revision are kept: the nullable column `ha_runs.compat_key` is added with `ALTER TABLE ... ADD COLUMN`; nothing is dropped or rewritten, and no existing Algorithmistic table is touched. Initialisation runs once per database per process. A run's summary, findings, notifications, hunt bookkeeping and pruning are written in one transaction.

Retention: 50 hunts; 200 run summaries per hunt (oldest deleted first); complete finding sets for the newest 3 comparable runs per hunt; **alert evidence (`new`, `possibly_new`, `changed`, `gone`) is kept beyond that, up to 1000 rows per hunt**; at most 200 acknowledged notifications are kept and unread ones are dropped only beyond 1000. Pruning is scoped to the hunt whose claim the writer holds, so it cannot remove records of another hunt's active run. Notifications are deduplicated (a repeated failed/incomplete/abandoned alert refreshes the unread one) and carry counts, the hunt name and a run id, never email content; uncertain comparisons are worded as not confirmed.

### Known limitations
Scheduling needs an open page and the opt-in. In single-user mode the hunt tables are shared by every session on that database; email hunts compare analysed-email sets, so a confirmed `gone` is possible only when two runs saw the same emails with unique stable ids (scan id or evidence hash). A file-name fallback, missing id or repeated id cannot prove identical input. Memory hunts never confirm disappearance and search only the newest rows per database; if the number of readable memory databases changes, the next run starts a new baseline. A run cannot be interrupted inside a single THQL call beyond THQL's own limits. Independent verification is pending.

### Implementation files
`hunt_automation.py` (store, scheduler, execution, comparison, export), `hunt_automation_ui.py` (panel), `app.py` (import and section 12, unchanged in this pass).


## Phase 9 - Production-readiness review (documentation, manifest, upload-limit consistency)

### Verification status (read this before relying on any claim)

| Level | Phase 9 status |
| --- | --- |
| Implementation completed | Yes, for the changes listed in `REVIEW.md` (Phase 9): upload-limit wording, manifest generator and regenerated manifest, documentation. No scoring formula, schema, hunt or evidence logic was changed. |
| Static review completed | Partial, read-only: hunt-panel wiring and connection closing, `oauth_state.py` / `google_oauth.py` state handling, literal Streamlit widget keys, upload entry point, archive-parsing call sites, deserialization and code-execution patterns, manifest coverage. The ~1.2 MB `app.py` was **not** reviewed line by line. |
| Locally tested | **No** test run by the Phase 9 author. Earlier owner-reported results recorded in `REVIEW.md` refer to earlier commits and are not re-established for the current head. |
| GitHub CI verified | **Not established** here. `.github/workflows/security.yml` exists; no CI result is claimed. |
| Private-corpus verified | **Not established** for Phases 8.7-8.9 or Phase 9. |
| Live integration verified | **Not established** (Supabase, Google/Microsoft OAuth, Ollama). |

Phase 8.9 remains implemented but not independently verified; the older Phase 8.9 wording in `REVIEW.md` is unchanged in substance and still applies.

### Integrity manifest (`MANIFEST.sha256`)

`MANIFEST.sha256` lists a SHA-256 for every Git-tracked file except itself. Regenerate it with the standard-library script `tools/generate_manifest.py` (run from the repository root after staging new files with `git add`; `--check` reports whether it is current without writing).

- **Text files**: CRLF and lone CR are normalised to LF before hashing, so Windows and Linux checkouts produce identical hashes.
- **Binary files** (`.eml` evidence samples, `.joblib`, GeoLite2 `.mmdb`, and any file containing a NUL byte or invalid UTF-8) are hashed as raw bytes and never normalised.
- Format: header line `sha256  bytes  path`, then one line per file sorted by path in byte order, POSIX relative paths, LF endings. `bytes` is the length of the hashed content.
- Untracked local data (`data/*` not committed, credentials, `supabase/.temp`, private exports) is never listed.
- The manifest detects accidental drift between a checkout and the recorded state. It is not a signature: anyone who can edit the repository can regenerate it.

### Offline operation and optional services

Core analysis, scoring, THQL and hunt automation run locally on SQLite. Ollama/Qwen, nomic-embed, Supabase, live geolocation and threat-feed refresh are optional; they are designed to degrade rather than block analysis when unavailable (not re-verified in Phase 9). Supabase and OAuth features need their own configuration (see the configuration table above). When running more than one app worker, set `SIH26106_OAUTH_STATE_SECRET` (at least 32 bytes) so Google and Microsoft callbacks verify across workers. This does **not** help Yandex, whose transactions are process-local (see Phase 9.1).

### Known limitations added or clarified in Phase 9

- Uploads are limited to **25 MB per file** by `maxUploadSize = 25` in `.streamlit/config.toml` (earlier text said 50 MB; the effective limit was already 25 MB). Raising it is a deliberate resource decision, not a documentation fix.
- The OAuth `state` value is HMAC-signed and expires after 10 minutes, but it is not encrypted and carries the PKCE `code_verifier` and nonce. It therefore travels in the callback URL (browser history, proxy logs). Keeping the verifier server-side would be an architectural change and is proposed in `REVIEW.md`, not implemented.
- Without `SIH26106_OAUTH_STATE_SECRET`, the signing key is process-local; an app restart invalidates in-flight sign-ins.
- Memory hunts never confirm that a finding disappeared (unchanged from Phase 8.9).


### Phase 9 corrective pass - collaborative intelligence, OAuth and manifest

**Verification status:** implemented for the items below; static review partial; locally tested: **no**; GitHub CI: **not established**; private corpus: **not established**; live integration (Supabase, Google, Microsoft, Yandex, Ollama): **not established**. See `REVIEW.md` for the full account.

**Collaborative threat intelligence (design, unchanged by this pass).** Users may opt in to contribute indicators. Contributions are quarantined as `pending`; an authorised reviewer approves or rejects them; approval promotes the indicator to the shared tables, recording the number of distinct contributors, so repeated reports from one contributor are not counted as independent confirmation. Submission limits and a rejection block reduce spam and poisoning. Other users' scans then see approved shared indicators as historical intelligence next to exact-match and correlation results.

**Shared versus private.** The contribution path reads only indicator type, normalised value and a claimed verdict from the client. Raw email content, mailbox data, OAuth tokens, session state and private reports are private. Threat memory, Attack DNA, Entity Graph and semantic origin embeddings are stored in the installation's own SQLite databases (per visitor in multi-user mode; the exact sharing scope of each store was not fully traced in this pass). The Supabase migrations contain no embedding storage, so centrally shared semantic embeddings and campaign fingerprints are **not implemented** (proposal in `REVIEW.md`). Missing or dimension-mismatched embeddings score 0 similarity instead of failing. Semantic similarity is a lead, never proof.

**Confidence.** The base model probability, the threat score and verdict are unchanged. No separate community-confidence score is implemented; shared records carry `status`, `confidence` and `contributor_count`. A defined community-confidence layer is a proposal.

**OAuth boundaries.** Yandex now validates its callback against a server-side, opaque, expiring, provider-bound, single-use transaction with PKCE and keeps tokens in the visitor's session only (sign-in no longer survives an app restart). Google and Microsoft still use signed, expiring state that carries the PKCE verifier (readable). No provider binds the transaction to the initiating browser yet; see `SECURITY.md` and `REVIEW.md`.

**Manifest.** `tools/generate_manifest.py` now fails closed: a tracked file missing from the working tree is listed on stderr, nothing is written and the exit status is 2. The hashing policy above is unchanged.


### Phase 9.1 - OAuth hardening (implementation delivered, not verified)

**Verification status:** implemented; static review of the OAuth code paths only; locally tested: **no**; GitHub CI: **not established**; private corpus: **not established**; live OAuth, Supabase and production integration: **not established**.

**Implemented**
- Yandex: server-side, opaque, expiring (10 min), provider-bound, single-use transaction with a server-side PKCE verifier; callback validated before any token request; tokens kept in the visitor's session state only. The pending transaction is reused per browser session for up to 5 minutes so page reruns do not fill the store.
- Error handling (Yandex and Microsoft): token-endpoint failures expose only the HTTP status and a provider `error` code from a strict allowlist (`oauth_errors.py`); `error_description`, response bodies, tokens, codes and verifiers are never echoed. Provider `?error=` callback parameters are no longer shown (fixed text instead). Unexpected exceptions are logged to the server console by class name only. Google already behaved this way and is unchanged.
- Legacy Yandex token file: `.yandex_oauth_token_cache.json` is never read. It is deleted (never opened, symlinks unlinked not followed, directories left alone) whenever Yandex sign-in starts, completes or is cleared.
- Manifest generator fails closed on missing tracked files.

**One-time operator cleanup.** The legacy file is removed only when one of the Yandex actions above runs. On an existing deployment that never uses Yandex again it can remain on disk as an unused credential at rest, and an older copy of the app may still read it. Run `python yandex_oauth.py` once from the repository directory (or delete `.yandex_oauth_token_cache.json` and revoke the affected Yandex tokens), on every host that ran an older version.

**Deployment behaviour of the OAuth transaction store**
- Single process (default local run, Streamlit Community Cloud): supported.
- Restart: an in-flight Yandex sign-in (at most 10 minutes) fails with "start sign-in again". Google/Microsoft signed state survives a restart only if `SIH26106_OAUTH_STATE_SECRET` is set.
- Multiple workers or instances: **not supported for Yandex** (a callback reaching another process finds no transaction and fails closed). Google and Microsoft work if all workers share `SIH26106_OAUTH_STATE_SECRET`.
- Full store: at most 256 live transactions; when full, the oldest is evicted, which can interrupt a login still in progress. A shared backend is a proposal, not implemented.

**Outstanding (not implemented)**
- Browser binding for all providers (login-CSRF protection is **not** complete). Design and requirements are in `REVIEW.md`.
- Opaque server-side transactions for Google and Microsoft; both still carry the PKCE verifier inside signed, readable state.
- Central semantic-embedding storage and the community-confidence layer.
- Live verification of Yandex PKCE acceptance and of all OAuth flows.


### Phase 9.3 - Browser-bound OAuth: design only (no code change, not verified)

Browser binding and multi-worker OAuth are **not implemented**; login-CSRF protection is **not** complete. Streamlit cannot set an `HttpOnly` cookie, so secure binding needs a same-origin gateway in front of it. The proposed routes, cookie profiles (hosted HTTPS versus local HTTP), callback sequence and cookie lifecycle (no callback or redemption outcome deletes a cookie: the 60-second ticket cookie and 600-second binding cookie simply expire, and consumed records cannot be replayed, so leftover cookies are inert), a single atomic transaction-store contract (`create`, `consume`, `redeem_ticket`, `purge_expired`) covering transactions and one-time tickets (no claim of overall constant-time behaviour), one-sign-in-per-browser behaviour, multi-worker requirements (a shared transaction store **and** WebSocket session affinity), the encryption-at-rest gate for any persisted store, and the Google/Microsoft migration plan are in [`docs/OAUTH_BROWSER_BINDING_DESIGN.md`](docs/OAUTH_BROWSER_BINDING_DESIGN.md). Local development keeps working without any gateway, Redis or cloud service. Any gateway deployment would need a store reachable by both the gateway and Streamlit; persisted stores are not production-ready until encryption at rest and the other gates in the design are met. Status: implemented - none; static review - done; locally tested, CI, private corpus, live - not established.
