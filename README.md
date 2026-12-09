# 🔐 QuantumSafeScan

**Lightweight Cryptographic Discovery & Quantum Risk Analyzer**

A BMSIT&M Semester 5 CSE mini project addressing SIH 2026 Problem Statement **SIH26164** — *Enterprise Cryptographic Discovery & Analysis Tool (ECDAT)* by the National Technical Research Organisation (NTRO).

---

## 📋 SIH Problem Statement

**SIH26164**: Build a tool that can discover cryptographic artefacts in software projects, catalogue them, assess their quantum-related security risk, and recommend post-quantum or hybrid alternatives.

**Our interpretation**: A small academic prototype that demonstrates the core idea — scan source code for cryptographic usage, build an inventory, classify quantum risk, and recommend PQC migration paths.

---

## 🎯 Objectives

1. Scan project directories for cryptographic artefacts in source code and configuration files.
2. Build a structured cryptographic inventory with location, algorithm, and usage metadata.
3. Classify each finding's quantum risk using transparent, rule-based analysis.
4. Provide usage-aware post-quantum cryptography (PQC) recommendations.
5. Generate CBOM-style (Cryptographic Bill of Materials) reports.
6. Present results through a simple Streamlit dashboard.
7. Maintain scan history for comparison.

---

## 🏗️ System Architecture

```
Project Folder
      ↓
File Scanner (file_scanner.py)
  — Recursive directory walk, skip irrelevant dirs
      ↓
Cryptographic Detection
  ├── Regex Detector (crypto_detector.py) — keyword/pattern matching
  └── AST Detector (ast_detector.py) — Python AST analysis (high confidence)
      ↓
Cryptographic Inventory
  — Structured records: file, line, algorithm, key_size, category, usage, confidence
      ↓
Quantum Risk Engine (risk_engine.py)
  — Rule-based: HIGH / LOW / REVIEW with human-readable explanations
      ↓
PQC Recommendation Engine (recommendation_engine.py)
  — Usage-aware: ML-KEM for key establishment, ML-DSA for signatures
      ↓
CBOM-style Report (report_generator.py)
  — JSON / CSV / HTML export
      ↓
Streamlit Dashboard (app.py)
  — Visual presentation, charts, export, history
```

---

## 📁 Project Structure

```
quantumsafescan/
├── app.py                    # Streamlit dashboard
├── scanner/
│   ├── file_scanner.py       # Recursive file discovery
│   ├── crypto_detector.py    # Regex/keyword detection
│   └── ast_detector.py       # Python AST-based detection
├── analysis/
│   ├── risk_engine.py        # Quantum risk classification
│   └── recommendation_engine.py  # PQC recommendation mapper
├── reports/
│   └── report_generator.py   # JSON/CSV/HTML CBOM reports
├── database/
│   └── db.py                 # SQLite scan history
├── config/
│   └── crypto_patterns.json  # Detection patterns (configurable)
├── sample_project/           # Demo project for testing
├── tests/                    # pytest test suite
├── reports_output/           # Generated reports
├── requirements.txt
└── README.md
```

---

## 🛠️ Technology Stack

| Component | Technology | Justification |
|-----------|-----------|---------------|
| Language | Python 3.10+ | Simple, taught in curriculum |
| UI | Streamlit | No frontend framework needed |
| Data | Pandas | Table manipulation and display |
| Charts | Plotly | Interactive visualisation |
| Database | SQLite | Built-in, no server required |
| Detection | `re` + `ast` | Python standard library |
| Config | JSON | Human-readable, easy to edit |
| Testing | pytest | Standard Python test framework |

---

## 🚀 Installation

```bash
# Clone the repository
git clone <repository-url>
cd quantumsafescan

# Create a virtual environment (recommended)
python3 -m venv .venv
source .venv/bin/activate    # macOS/Linux
# .venv\Scripts\activate     # Windows

# Install dependencies
pip install -r requirements.txt
```

---

## ▶️ How to Run

```bash
# Run the Streamlit dashboard
streamlit run app.py

# Run tests
python3 -m pytest tests/ -v
```

### Quick Demo

1. Open the app in your browser (Streamlit opens it automatically).
2. The default path points to `sample_project/`.
3. Click **🔍 Scan Project**.
4. Navigate through the sidebar to explore:
   - Inventory, Risk Analysis, PQC Recommendations, CBOM Report
5. Export reports as JSON/CSV/HTML.

---

## 🔍 How Detection Works

### Regex/Keyword Detection
- Each line of every supported file is tested against regex patterns from `config/crypto_patterns.json`.
- **API patterns** (e.g., `rsa.generate_private_key`) → **high confidence**.
- **Keyword patterns** (e.g., bare `RSA` in a comment) → **low confidence**.

### AST Detection (Python only)
- Python files are parsed into an Abstract Syntax Tree.
- Function calls to known cryptographic APIs are detected directly.
- AST findings always have **high confidence**.

### Confidence Levels
| Level | Meaning | Example |
|-------|---------|---------|
| high | API call or AST-confirmed usage | `hashlib.sha256(data)` |
| low | Keyword mention only | `# Use RSA for auth` |

---

## ⚠️ Risk Classification

Three tiers: **HIGH**, **LOW**, **REVIEW**.

| Category | Risk | Reason |
|----------|------|--------|
| RSA, ECDSA, ECDH, DH, Ed25519 | HIGH | Vulnerable to Shor's algorithm on a sufficiently capable quantum computer |
| DES, 3DES, SHA-1, MD5 | HIGH | Broken classically; deprecated by NIST |
| AES-128/192/256, SHA-256/384/512 | LOW | Grover's algorithm provides only quadratic speedup; remains secure |
| TLS/SSL (generic), HMAC (hash unknown), KDFs | REVIEW | Risk depends on configuration/parameters; manual review needed |

---

## 🔐 PQC Recommendation Logic

Recommendations depend on **detected usage**:

| Algorithm | Usage | Recommendation | Standard |
|-----------|-------|---------------|----------|
| RSA | Key establishment | ML-KEM + symmetric encryption | FIPS 203 |
| RSA | Digital signature | ML-DSA | FIPS 204 |
| RSA | Unknown | Manual review — determine usage first | — |
| ECDSA | Signing | ML-DSA (or SLH-DSA as alternative) | FIPS 204 |
| ECDH / DH | Key exchange | ML-KEM | FIPS 203 |
| DES / 3DES | Any | Replace with AES-256 | — |
| SHA-1 / MD5 | Any | Replace with SHA-256 or SHA-3 | — |

---

## 📊 Example Output

After scanning `sample_project/`:

```
Project:           sample_project
Files Scanned:     4
Assets Found:      ~15
HIGH Risk:         ~6
LOW Risk:          ~6
REVIEW:            ~3
```

---

## ⚠️ Limitations

1. **Text files only** — no binary analysis, no certificate parsing.
2. **Regex-based** — may produce false positives from keyword mentions (mitigated by confidence levels).
3. **Python AST only** — AST analysis limited to `.py` files.
4. **~23 algorithms** — not an exhaustive cryptographic catalogue.
5. **No actual cryptographic operations** — analysis and recommendation only.
6. **Single user, local** — no authentication, no cloud.

---

## 🔮 Future Enhancements

1. AST analysis for Java, JavaScript, and Go.
2. Certificate (X.509) and key file parsing.
3. Integration with CI/CD pipelines.
4. Confidence scoring refinement using data-flow analysis.
5. Support for additional PQC algorithms as NIST standards evolve.

---

## 📚 References

1. NIST Post-Quantum Cryptography Standards — FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA)
2. NIST SP 800-131A Rev. 2 — Transitioning the Use of Cryptographic Algorithms
3. Shor, P.W. (1994) — Algorithms for quantum computation
4. Grover, L.K. (1996) — A fast quantum mechanical algorithm for database search
5. NSA CNSA 2.0 — Commercial National Security Algorithm Suite guidance

### Prior Art Acknowledgement

The following repositories were studied for **conceptual understanding only**. No code was copied:
- [csnp/cryptoscan](https://github.com/csnp/cryptoscan) — QRAMM Toolkit for cryptographic discovery
- [mbennett-labs/crypto-scanner](https://github.com/mbennett-labs/crypto-scanner) — CLI quantum vulnerability scanner

Our implementation is an independent, simplified academic prototype.

---

## 👨‍💻 Team

BMSIT&M — Department of Computer Science & Engineering — Semester 5 Mini Project

---

*Built for SIH 2026 Problem Statement SIH26164*
