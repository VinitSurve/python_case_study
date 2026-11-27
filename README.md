# Python Programming Industry Case Studies

**Course:** Python Programming Industry Case Study  
**Student Name:** Vinit Surve  
**Institution:** ITM  

This repository contains academic case studies and practical implementations in Python.

---

## Projects Directory

### [Case Study 03: Digital Evidence Intake and Chain-of-Custody Register](./DigitalEvidenceSystem)

An administrative digital forensics intake register and evidence verification system in Python.

- **Directory:** [`DigitalEvidenceSystem/`](./DigitalEvidenceSystem)
- **Features:**
  - Case registration with unique non-colliding Case IDs (`CASE-001`, `CASE-002`).
  - Evidence registration with SHA-256 baseline hashing (`hashlib`).
  - Bit-level file integrity verification (MATCH vs. MISMATCH tamper detection).
  - Append-only chain-of-custody logging in JSON Lines (`custody.jsonl`).
  - Search by Case ID and Evidence ID.
  - Formatted text custody report generation (`reports/`).
  - Fact-checking log of forensic memo claims ([`AI_Verification_Log.md`](./DigitalEvidenceSystem/AI_Verification_Log.md)).
  - Automated unit test suite with 100% pass rate (15 test scenarios) ([`tests/test_application.py`](./DigitalEvidenceSystem/tests/test_application.py)).

---

## Quick Start

### 1. Run the Digital Evidence System CLI
```bash
cd DigitalEvidenceSystem
python3 src/main.py
```

### 2. Run the Automated Test Suite
```bash
cd DigitalEvidenceSystem
python3 -m unittest discover tests -v
```
*(Or from the repository root: `python3 -m unittest discover -s DigitalEvidenceSystem/tests -v`)*

---

## Detailed Documentation

Please refer to the comprehensive project documentation in [DigitalEvidenceSystem/README.md](./DigitalEvidenceSystem/README.md) for architectural details, viva explanations, legal caveats, and algorithm specifications.
