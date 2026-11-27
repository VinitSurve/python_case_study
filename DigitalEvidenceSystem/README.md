# Digital Evidence Intake & Chain-of-Custody Register

**Course Assignment:** Python Programming Industry Case Study 03  
**Target Audience:** BCA / MCA / B.Tech Computer Science Students & Examiners  
**Type:** Administrative Forensic Prototype (Terminal CLI Application)  

---

## 1. Project Title & Aim

### Title
**Digital Evidence Intake and Chain-of-Custody Register**

### Aim
To design, implement, and test an administrative digital evidence management system in Python that registers cases, tracks digital evidence items, verifies bit-level integrity using SHA-256 cryptographic hashing, logs chronological chain-of-custody transfers in an append-only register, and generates formal chain-of-custody audit reports.

---

## 2. Problem Statement & Scenario

In digital forensics investigations, when physical storage media (hard drives, flash drives, smartphones) or exported digital files are delivered to a laboratory, an administrative intake log is required to:
1. Assign unique case identifiers and intake timestamps.
2. Record the source description, submitter details, and investigative purpose.
3. Establish a baseline cryptographic hash (SHA-256) of received digital items.
4. Log every custody transfer between intake officers, examiners, and analysts in an append-only register without application edit/delete functions.
5. Provide instant searching and generate printable chain-of-custody transfer reports.

This application acts as a clean, reliable administrative register prototype. It uses sample text files to simulate real-world forensic intake workflows.

> **IMPORTANT FORENSIC NOTICE:**  
> This system is strictly an **administrative prototype** for educational demonstration. It is **NOT** a certified forensic acquisition tool (such as EnCase, FTK Imager, or Guymager). It does not perform hardware write-blocking and does not replace statutory evidence laws or judicial procedural rules.

---

## 3. Key Features

- **Automated Case Registration:** Automatically assigns non-colliding Case IDs (`CASE-001`, `CASE-002`, ...), records intake timestamps, submitter information, and case descriptions in persistent JSON format.
- **Evidence Registration & Hashing:** Links evidence files to existing cases, reads evidence files in 64 KB binary chunks, computes SHA-256 digests using standard Python `hashlib`, measures file sizes, and assigns unique Evidence IDs (`EVD-001`, `EVD-002`, ...).
- **Integrity Verification:** Recomputes current SHA-256 digests of stored files and compares them against baseline records. Accurately reports MATCH (intact) or MISMATCH (tampered/modified), accompanied by a formal legal disclaimer.
- **Append-Only Chain-of-Custody Logging:** Records custody transfers (Evidence ID, Giver, Receiver, Timestamp, Purpose) into a `custody.jsonl` file. The application appends custody events and does not provide functions to edit or delete existing events. However, the JSONL file itself is not cryptographically immutable and can be externally modified by someone with filesystem access.
- **Multi-Angle Search:**
  - *Search Case:* Displays case details and lists all associated evidence items.
  - *Search Evidence:* Displays evidence metadata, associated case details, and the complete chronological custody history.
- **Custody Audit Report Generation:** Compiles a formatted text report (`reports/custody_report_<id>.txt`) containing evidence metadata, case details, custody timeline, and forensic caveats.
- **Graceful Error Handling:** Robustly handles missing files, permission errors, malformed/empty JSON files, duplicate ID scenarios, and invalid user inputs.

---

## 4. Technologies & Standard Library Modules Used

The project strictly uses **Python 3 Standard Library** modules without requiring external third-party dependencies (`pip install` is not needed):

| Module | Purpose in Project |
| :--- | :--- |
| `hashlib` | Computes standard SHA-256 cryptographic digests in binary mode. |
| `json` | Parses and serializes structured records (`cases.json`, `evidence.json`, and `custody.jsonl`). |
| `pathlib.Path` | Object-oriented filesystem path manipulation and resolution. |
| `datetime` | Generates ISO-8601 timestamps with local timezone awareness. |
| `tempfile` | Creates isolated temporary workspaces during automated `unittest` runs. |
| `unittest` | Standard testing framework executing all 15 validation test cases. |

---

## 5. Project Directory Structure

```text
DigitalEvidenceSystem/
├── data/
│   ├── cases.json              # Persistent JSON array of registered cases
│   ├── custody.jsonl           # Append-only JSON Lines tracking custody events
│   └── evidence.json           # Persistent JSON array of registered evidence files
├── evidence/
│   ├── sample_evidence.txt     # Clean baseline evidence file (58 bytes)
│   └── tampered_evidence.txt   # Modified evidence file for mismatch testing
├── reports/
│   └── custody_report_EVD-001.txt # Generated chain-of-custody text reports
├── src/
│   └── main.py                 # Core application logic & menu-driven CLI
├── tests/
│   └── test_application.py     # Automated unittest suite (15 test scenarios)
├── AI_Verification_Log.md      # Fact-check analysis of 9 forensic memo claims
└── README.md                   # Comprehensive project documentation
```

---

## 6. How to Run the Application

Ensure Python 3 (version 3.10+ recommended, tested on 3.11–3.14) is installed.

Open your terminal, navigate to the project directory, and run:

```bash
python3 src/main.py
```

### Main Menu Interface

```text
========================================
     DIGITAL EVIDENCE INTAKE SYSTEM
========================================
1. Register New Case
2. Register Evidence
3. Record Custody Transfer
4. Verify Evidence File
5. Search Case
6. Search Evidence
7. Generate Custody Report
8. Exit
========================================
Enter your choice: 
```

---

## 7. How to Run the Automated Tests

The test suite uses Python's built-in `unittest` framework and creates self-contained temporary directories using `tempfile.TemporaryDirectory()`. This guarantees that **production data in `data/` and `evidence/` is never modified or destroyed**.

Run all 15 tests using:

```bash
python3 -m unittest discover tests -v
```

### Expected Test Output

```text
test_01_case_registration (test_application.TestDigitalEvidenceSystem.test_01_case_registration) ... ok
test_02_evidence_registration (test_application.TestDigitalEvidenceSystem.test_02_evidence_registration) ... ok
test_03_sha256_calculation (test_application.TestDigitalEvidenceSystem.test_03_sha256_calculation) ... ok
test_04_successful_integrity_verification (test_application.TestDigitalEvidenceSystem.test_04_successful_integrity_verification) ... ok
test_05_changed_file_hash_mismatch (test_application.TestDigitalEvidenceSystem.test_05_changed_file_hash_mismatch) ... ok
test_06_missing_evidence_file (test_application.TestDigitalEvidenceSystem.test_06_missing_evidence_file) ... ok
test_07_invalid_case_id (test_application.TestDigitalEvidenceSystem.test_07_invalid_case_id) ... ok
test_08_invalid_evidence_id (test_application.TestDigitalEvidenceSystem.test_08_invalid_evidence_id) ... ok
test_09_duplicate_id_prevention (test_application.TestDigitalEvidenceSystem.test_09_duplicate_id_prevention) ... ok
test_10_custody_append_only_behavior (test_application.TestDigitalEvidenceSystem.test_10_custody_append_only_behavior) ... ok
test_11_custody_report_generation (test_application.TestDigitalEvidenceSystem.test_11_custody_report_generation) ... ok
test_12_malformed_data_handling (test_application.TestDigitalEvidenceSystem.test_12_malformed_data_handling) ... ok
test_13_verify_path_containment (test_application.TestDigitalEvidenceSystem.test_13_verify_path_containment) ... ok
test_14_search_case (test_application.TestDigitalEvidenceSystem.test_14_search_case) ... ok
test_15_search_evidence (test_application.TestDigitalEvidenceSystem.test_15_search_evidence) ... ok

----------------------------------------------------------------------
Ran 15 tests in 0.015s

OK
```

---

## 8. Example Workflow

Here is a step-by-step example of how an intake officer and forensic examiner use the system:

1. **Register a Case (Option 1):**
   - Submitter: `Officer Alice / Cyber Crime Unit`
   - Description: `Seized storage media from Case Study 03 investigation`
   - Output: Generates `CASE-002` with timestamp.
2. **Register Evidence (Option 2):**
   - Case ID: `CASE-002`
   - File Path: `evidence/sample_evidence.txt`
   - Output: Computes SHA-256 (`78d2938146141c52557a714cadd29c9d351957272cfa0691bb9e27d24a2819ad`), stores size (`58 bytes`), and assigns `EVD-002`.
3. **Verify Evidence (Option 4):**
   - Evidence ID: `EVD-001` or `EVD-002`
   - Output: Recomputes hash, compares with recorded hash, and displays:  
     `RESULT: Evidence integrity check PASSED. No content change detected.`
4. **Demonstrate Tamper Detection (Option 4):**
   - If an evidence file is registered pointing to `evidence/tampered_evidence.txt`, verification reports:  
     `RESULT: WARNING - HASH MISMATCH! Evidence content may have been modified.`
5. **Record Custody Transfer (Option 3):**
   - Evidence ID: `EVD-001`
   - Giver: `Priya Shah`
   - Receiver: `Dr. Vikram Malhotra (Senior Examiner)`
   - Purpose: `Advanced forensic data carving and memory dump analysis`
   - Output: Appends transfer record to `data/custody.jsonl`.
6. **Search Evidence (Option 6):**
   - Enter `EVD-001`: Instantly shows the file size, path, original hash, associated case submitter, and chronological custody trail.
7. **Generate Report (Option 7):**
   - Generates `reports/custody_report_EVD-001.txt` and displays a preview in the terminal.

---

## 9. Key Concepts Explained for Viva / Exam

### A. What is SHA-256 and Why is it Used?
- **Definition:** Secure Hash Algorithm 256-bit (SHA-256) is a cryptographic hash function standardized by NIST under FIPS PUB 180-4.
- **One-Way Function:** It maps an arbitrary sequence of bytes to a fixed 64-character hexadecimal string (256 bits). It is **not encryption**; it cannot be "decrypted" or reversed back into the original file.
- **Avalanche Effect:** Changing even a single bit or trailing space in the input file completely alters the resulting hash.
- **Forensic Use:** In digital forensics, computing a hash upon intake creates a mathematical baseline. Re-hashing the file later proves that the data has not been modified, corrupted, or tampered with while in police or lab custody.
- **Why Not MD5 Alone?** MD5 was broken in 2004 due to collision attacks (two distinct files producing identical hashes). NIST SP 800-131A disallows MD5 for integrity protection. Modern standards require SHA-256.

### B. What is Chain of Custody?
- **Definition:** Chain of custody is the chronological documentation recording the seizure, custody, transfer, analysis, and disposition of physical or digital evidence.
- **Why Append-Only at Application Level?** In law, an evidence log that allows editing or deleting historical entries is legally suspect. If historical transfer entries could be altered casually within software, the record could be falsified. The application enforces append-only custody logging by only appending new events and exposing no editing or deletion functions. However, during viva you should note: the flat JSONL file itself is not cryptographically immutable or tamper-proof; anyone with direct operating system filesystem access could modify or delete the file externally. True cryptographic immutability requires digital signatures, append-only hardware (WORM media), or tamper-evident Merkle logs.
- **The Golden Rule of Forensics:** A matching hash proves **bit-level data integrity**, but it **does NOT prove**:
  1. Who physically held the device.
  2. Whether the evidence was collected lawfully under legal search warrants.
  3. Whether the evidence is legally admissible in court.
  Attribution requires physical custody logs, tamper-evident seals, and sworn witness testimony.

---

## 10. System Limitations

1. **Administrative Prototype Only:** Designed as a classroom demonstration of Python file handling, JSON serialization, and `hashlib`.
2. **No Hardware Write-Blocking:** Does not interact with forensic hardware write-blockers (e.g. Tableau/WiebeTech) to physically prevent write operations to USB drives.
3. **No Forensic Container Packaging:** Does not generate proprietary forensic disk images (such as Expert Witness Format `.E01` or Advanced Forensic Format `.AFF4`) with embedded acquisition metadata.
4. **Local File Storage:** Uses local JSON/JSONL flat files instead of an enterprise database server or distributed ledger.

---

## 11. Author & Academic Declaration

This project was developed strictly for academic purposes as part of the **Python Programming Industry Case Study 03**. All data records and names used (`Rahul Sharma`, `Amit Verma`, `Priya Shah`) are fictional.
