# 📊 QuantumSafeScan — Project Flow

## Problem

Cryptographic algorithms are embedded throughout software projects. Many of these — especially public-key algorithms like RSA and ECDSA — will be broken by sufficiently capable quantum computers. Organisations need to **discover**, **catalogue**, and **assess** their cryptographic usage before migration becomes urgent.

**SIH26164** asks for an Enterprise Cryptographic Discovery & Analysis Tool.

---

## Proposed Solution

**QuantumSafeScan** — a lightweight Python tool that:

1. **Scans** project directories for cryptographic artefacts.
2. **Builds** a structured cryptographic inventory.
3. **Classifies** quantum risk using transparent rules.
4. **Recommends** post-quantum alternatives based on usage.
5. **Generates** CBOM-style reports.
6. **Displays** results in a Streamlit dashboard.

---

## System Workflow

```
┌─────────────────────┐
│  Input Project       │
│  (folder path)       │
└──────────┬──────────┘
           ↓
┌─────────────────────┐
│  File Scanner        │
│  (recursive walk,    │
│   skip .git, etc.)   │
└──────────┬──────────┘
           ↓
┌─────────────────────┐
│  Crypto Detection    │
│  ├─ Regex patterns   │
│  └─ Python AST       │
└──────────┬──────────┘
           ↓
┌─────────────────────┐
│  Inventory           │
│  (file, line, algo,  │
│   usage, confidence) │
└──────────┬──────────┘
           ↓
┌─────────────────────┐
│  Risk Analysis       │
│  (HIGH/LOW/REVIEW    │
│   + explanation)     │
└──────────┬──────────┘
           ↓
┌─────────────────────┐
│  PQC Recommendation  │
│  (ML-KEM, ML-DSA,    │
│   or manual review)  │
└──────────┬──────────┘
           ↓
┌─────────────────────┐
│  CBOM-style Report   │
│  (JSON / CSV / HTML) │
└──────────┬──────────┘
           ↓
┌─────────────────────┐
│  Dashboard           │
│  (Streamlit UI)      │
└─────────────────────┘
```

---

## Objectives

1. Demonstrate cryptographic discovery in source code.
2. Build a structured cryptographic inventory.
3. Classify quantum risk with transparent, defensible rules.
4. Provide usage-aware PQC migration recommendations.
5. Generate exportable CBOM reports.
6. Present findings through an interactive dashboard.

---

## Expected Outcome

- A working prototype that scans any Python/text project.
- Detection of ~23 cryptographic algorithms.
- Correct risk classification (verified by 53 automated tests).
- CBOM reports in JSON, CSV, and HTML.
- Scan history persisted in SQLite.
- A system that a 5th-semester student can fully explain and modify.

---

## Limitations

1. Text-based detection only (no binary analysis).
2. AST detection limited to Python files.
3. ~23 algorithms (not exhaustive).
4. No actual cryptographic operations performed.
5. Local single-user tool (no cloud, no auth).

---

## Future Scope

1. Multi-language AST support (Java, JavaScript, Go).
2. Certificate and key file analysis.
3. CI/CD pipeline integration.
4. Data-flow analysis for higher-precision detection.
5. Compliance mapping (CNSA 2.0 timeline tracking).
