"""Automated unit test suite for Digital Evidence Intake & Chain-of-Custody Register.

Uses Python's standard-library unittest and isolated temporary directories
to ensure real sample records are never modified or destroyed.
"""

import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest

# Ensure project root and src directory are in sys.path for both runtime and IDEs
PROJECT_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = PROJECT_ROOT / "src"

for p in (str(PROJECT_ROOT), str(SRC_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

try:
    from src.main import (
        add_case,
        add_evidence,
        calculate_sha256,
        generate_custody_report,
        load_custody_records,
        load_json_records,
        record_custody_transfer,
        search_case,
        search_evidence,
        verify_evidence_integrity,
    )
except ImportError:
    from main import (
        add_case,
        add_evidence,
        calculate_sha256,
        generate_custody_report,
        load_custody_records,
        load_json_records,
        record_custody_transfer,
        search_case,
        search_evidence,
        verify_evidence_integrity,
    )


class TestDigitalEvidenceSystem(unittest.TestCase):
    """Test suite covering all 15 core functional, search, and error-handling requirements."""

    def setUp(self):
        """Create an isolated temporary environment for each test."""
        self.temp_dir = tempfile.TemporaryDirectory()
        self.base_dir = Path(self.temp_dir.name).resolve()

        self.data_dir = self.base_dir / "data"
        self.data_dir.mkdir(parents=True, exist_ok=True)

        self.cases_file = self.data_dir / "cases.json"
        self.evidence_file = self.data_dir / "evidence.json"
        self.custody_file = self.data_dir / "custody.jsonl"
        self.reports_dir = self.base_dir / "reports"
        self.reports_dir.mkdir(parents=True, exist_ok=True)

        # Initialize empty files
        with open(self.cases_file, "w", encoding="utf-8") as f:
            json.dump([], f)
        with open(self.evidence_file, "w", encoding="utf-8") as f:
            json.dump([], f)
        with open(self.custody_file, "w", encoding="utf-8") as f:
            f.write("")

        # Create a sample evidence file inside base_dir
        self.evidence_folder = self.base_dir / "evidence"
        self.evidence_folder.mkdir(parents=True, exist_ok=True)
        self.sample_file = self.evidence_folder / "test_sample.txt"
        self.sample_content = b"Sample digital forensics evidence file for testing.\n"
        self.sample_file.write_bytes(self.sample_content)

    def tearDown(self):
        """Clean up the isolated temporary environment."""
        self.temp_dir.cleanup()

    # 1. Case Registration
    def test_01_case_registration(self):
        """Test registering a new case and persistent JSON storage."""
        success, case = add_case(
            "Officer Alice",
            "Investigation of unauthorized system access",
            cases_file=self.cases_file,
        )
        self.assertTrue(success)
        self.assertEqual(case["case_id"], "CASE-001")
        self.assertEqual(case["submitter"], "Officer Alice")
        self.assertIn("CASE-001", self.cases_file.read_text(encoding="utf-8"))

        # Second case auto-increments
        success2, case2 = add_case(
            "Cyber Cell",
            "Phishing campaign inquiry",
            cases_file=self.cases_file,
        )
        self.assertTrue(success2)
        self.assertEqual(case2["case_id"], "CASE-002")

    # 2. Evidence Registration
    def test_02_evidence_registration(self):
        """Test registering evidence linked to an existing case."""
        add_case("Submitting Officer", "Case for evidence", cases_file=self.cases_file)
        rel_path = "evidence/test_sample.txt"

        success, evidence = add_evidence(
            "CASE-001",
            rel_path,
            cases_file=self.cases_file,
            evidence_file=self.evidence_file,
            base_dir=self.base_dir,
        )
        self.assertTrue(success)
        self.assertEqual(evidence["evidence_id"], "EVD-001")
        self.assertEqual(evidence["case_id"], "CASE-001")
        self.assertEqual(evidence["original_filename"], "test_sample.txt")
        self.assertEqual(evidence["file_size"], len(self.sample_content))
        self.assertEqual(
            evidence["sha256_hash"],
            hashlib.sha256(self.sample_content).hexdigest(),
        )

    # 3. SHA-256 Calculation
    def test_03_sha256_calculation(self):
        """Test SHA-256 calculation matches hashlib on known payload."""
        payload = b"Forensic Cryptographic Hashing Verification Payload"
        test_file = self.evidence_folder / "hash_payload.bin"
        test_file.write_bytes(payload)

        calculated = calculate_sha256(test_file)
        expected = hashlib.sha256(payload).hexdigest()
        self.assertEqual(calculated, expected)

    # 4. Successful Integrity Verification
    def test_04_successful_integrity_verification(self):
        """Test verification passes when file content is unmodified."""
        add_case("Officer", "Integrity test case", cases_file=self.cases_file)
        add_evidence(
            "CASE-001",
            "evidence/test_sample.txt",
            cases_file=self.cases_file,
            evidence_file=self.evidence_file,
            base_dir=self.base_dir,
        )

        success, msg, details = verify_evidence_integrity(
            "EVD-001",
            evidence_file=self.evidence_file,
            base_dir=self.base_dir,
        )
        self.assertTrue(success)
        self.assertTrue(details["is_match"])
        self.assertEqual(details["original_hash"], details["current_hash"])

    # 5. Changed-File Hash Mismatch
    def test_05_changed_file_hash_mismatch(self):
        """Test verification fails and reports mismatch when file is altered."""
        add_case("Officer", "Tamper test case", cases_file=self.cases_file)
        add_evidence(
            "CASE-001",
            "evidence/test_sample.txt",
            cases_file=self.cases_file,
            evidence_file=self.evidence_file,
            base_dir=self.base_dir,
        )

        # Alter the file content on disk
        self.sample_file.write_bytes(b"MALICIOUS ALTERATION OF EVIDENCE FILE")

        success, msg, details = verify_evidence_integrity(
            "EVD-001",
            evidence_file=self.evidence_file,
            base_dir=self.base_dir,
        )
        self.assertTrue(success)
        self.assertFalse(details["is_match"])
        self.assertNotEqual(details["original_hash"], details["current_hash"])

    # 6. Missing Evidence File Handling
    def test_06_missing_evidence_file(self):
        """Test verification gracefully handles physical deletion of evidence."""
        add_case("Officer", "Missing file test", cases_file=self.cases_file)
        add_evidence(
            "CASE-001",
            "evidence/test_sample.txt",
            cases_file=self.cases_file,
            evidence_file=self.evidence_file,
            base_dir=self.base_dir,
        )

        # Delete the file
        self.sample_file.unlink()

        success, msg, details = verify_evidence_integrity(
            "EVD-001",
            evidence_file=self.evidence_file,
            base_dir=self.base_dir,
        )
        self.assertFalse(success)
        self.assertIn("missing", msg.lower())

    # 7. Invalid Case ID Handling
    def test_07_invalid_case_id(self):
        """Test registering evidence or searching with non-existent Case ID."""
        success, msg = add_evidence(
            "CASE-999",
            "evidence/test_sample.txt",
            cases_file=self.cases_file,
            evidence_file=self.evidence_file,
            base_dir=self.base_dir,
        )
        self.assertFalse(success)
        self.assertIn("does not exist", msg)

        # Search for invalid case
        found, msg, case, evidence_list = search_case(
            "CASE-999",
            cases_file=self.cases_file,
            evidence_file=self.evidence_file,
        )
        self.assertFalse(found)
        self.assertIsNone(case)

    # 8. Invalid Evidence ID Handling
    def test_08_invalid_evidence_id(self):
        """Test verification, custody transfer, and search with invalid Evidence ID."""
        v_ok, v_msg, _ = verify_evidence_integrity(
            "EVD-999",
            evidence_file=self.evidence_file,
            base_dir=self.base_dir,
        )
        self.assertFalse(v_ok)
        self.assertIn("not found", v_msg.lower())

        c_ok, c_msg = record_custody_transfer(
            "EVD-999",
            "Giver",
            "Receiver",
            "Purpose",
            evidence_file=self.evidence_file,
            custody_file=self.custody_file,
        )
        self.assertFalse(c_ok)
        self.assertIn("does not exist", c_msg)

        r_ok, r_msg, _ = generate_custody_report(
            "EVD-999",
            reports_dir=self.reports_dir,
            evidence_file=self.evidence_file,
            cases_file=self.cases_file,
            custody_file=self.custody_file,
        )
        self.assertFalse(r_ok)

    # 9. Duplicate ID Prevention
    def test_09_duplicate_id_prevention(self):
        """Test duplicate IDs are prevented even with pre-existing or gap IDs."""
        # Pre-seed non-contiguous case records
        existing_cases = [
            {"case_id": "CASE-001", "submitter": "A", "description": "D1"},
            {"case_id": "CASE-002", "submitter": "B", "description": "D2"},
        ]
        with open(self.cases_file, "w", encoding="utf-8") as f:
            json.dump(existing_cases, f)

        success, new_case = add_case("C", "D3", cases_file=self.cases_file)
        self.assertTrue(success)
        self.assertEqual(new_case["case_id"], "CASE-003")

        # Pre-seed gap: CASE-001 and CASE-003
        gap_cases = [
            {"case_id": "CASE-001", "submitter": "A", "description": "D1"},
            {"case_id": "CASE-003", "submitter": "C", "description": "D3"},
        ]
        with open(self.cases_file, "w", encoding="utf-8") as f:
            json.dump(gap_cases, f)

        success2, next_case = add_case("D", "D4", cases_file=self.cases_file)
        self.assertTrue(success2)
        # Should not collide with CASE-001 or CASE-003, and should be CASE-004
        self.assertEqual(next_case["case_id"], "CASE-004")

    # 10. Custody Event Append-Only Behavior
    def test_10_custody_append_only_behavior(self):
        """Test custody events are strictly appended and historical entries are not overwritten."""
        add_case("Officer", "Custody test", cases_file=self.cases_file)
        add_evidence(
            "CASE-001",
            "evidence/test_sample.txt",
            cases_file=self.cases_file,
            evidence_file=self.evidence_file,
            base_dir=self.base_dir,
        )

        # First transfer
        ok1, event1 = record_custody_transfer(
            "EVD-001",
            "Officer Alice",
            "Examiner Bob",
            "Intake transfer to lab",
            evidence_file=self.evidence_file,
            custody_file=self.custody_file,
        )
        self.assertTrue(ok1)

        # Second transfer
        ok2, event2 = record_custody_transfer(
            "EVD-001",
            "Examiner Bob",
            "Analyst Carol",
            "Forensic extraction",
            evidence_file=self.evidence_file,
            custody_file=self.custody_file,
        )
        self.assertTrue(ok2)

        # Prevent same giver and receiver
        fail_same, msg_same = record_custody_transfer(
            "EVD-001",
            "Examiner Bob",
            "Examiner Bob",
            "Self transfer",
            evidence_file=self.evidence_file,
            custody_file=self.custody_file,
        )
        self.assertFalse(fail_same)

        # Read JSONL directly and verify append-only state
        records = load_custody_records(self.custody_file)
        self.assertEqual(len(records), 2)
        self.assertEqual(records[0]["giver"], "Officer Alice")
        self.assertEqual(records[0]["receiver"], "Examiner Bob")
        self.assertEqual(records[1]["giver"], "Examiner Bob")
        self.assertEqual(records[1]["receiver"], "Analyst Carol")

    # 11. Custody Report Generation
    def test_11_custody_report_generation(self):
        """Test generating and saving a readable custody report in reports/."""
        add_case("Inspector Roy", "Corporate Espionage", cases_file=self.cases_file)
        add_evidence(
            "CASE-001",
            "evidence/test_sample.txt",
            cases_file=self.cases_file,
            evidence_file=self.evidence_file,
            base_dir=self.base_dir,
        )
        record_custody_transfer(
            "EVD-001",
            "Inspector Roy",
            "Forensic Specialist Dave",
            "Device triage",
            evidence_file=self.evidence_file,
            custody_file=self.custody_file,
        )

        ok, msg, report_path = generate_custody_report(
            "EVD-001",
            reports_dir=self.reports_dir,
            evidence_file=self.evidence_file,
            cases_file=self.cases_file,
            custody_file=self.custody_file,
        )
        self.assertTrue(ok)
        self.assertTrue(report_path.exists())

        report_text = report_path.read_text(encoding="utf-8")
        self.assertIn("EVD-001", report_text)
        self.assertIn("CASE-001", report_text)
        self.assertIn("test_sample.txt", report_text)
        self.assertIn("Inspector Roy", report_text)
        self.assertIn("Forensic Specialist Dave", report_text)
        self.assertIn("Device triage", report_text)
        self.assertIn("LEGAL & FORENSIC CAVEAT", report_text)

    # 12. Malformed Data Handling
    def test_12_malformed_data_handling(self):
        """Test graceful recovery when encountering malformed JSON or JSONL records."""
        # Corrupt cases.json with broken syntax
        corrupt_cases = self.data_dir / "corrupt_cases.json"
        corrupt_cases.write_text("{this is not valid json", encoding="utf-8")
        records = load_json_records(corrupt_cases)
        self.assertEqual(records, [])

        # Empty 0-byte file
        empty_file = self.data_dir / "empty.json"
        empty_file.write_text("", encoding="utf-8")
        empty_records = load_json_records(empty_file)
        self.assertEqual(empty_records, [])

        # Path traversal prevention test
        add_case("Officer", "Case for traversal test", cases_file=self.cases_file)
        success_esc, msg_esc = add_evidence(
            "CASE-001",
            "../../etc/passwd",
            cases_file=self.cases_file,
            evidence_file=self.evidence_file,
            base_dir=self.base_dir,
        )
        self.assertFalse(success_esc)
        self.assertIn("escape", msg_esc.lower())

        # Prevent overwriting corrupted register on case registration
        add_fail, add_msg = add_case("Officer", "Test", cases_file=corrupt_cases)
        self.assertFalse(add_fail)
        self.assertIn("malformed", add_msg.lower())
        self.assertEqual(corrupt_cases.read_text(encoding="utf-8"), "{this is not valid json")

        # Corrupt lines in JSONL
        corrupt_jsonl = self.data_dir / "corrupt_custody.jsonl"
        corrupt_jsonl.write_text(
            '{"evidence_id": "EVD-001", "giver": "A", "receiver": "B"}\n'
            'MALFORMED_LINE_HERE\n'
            '{"evidence_id": "EVD-001", "giver": "B", "receiver": "C"}\n',
            encoding="utf-8",
        )
        custody_list = load_custody_records(corrupt_jsonl)
        # Should gracefully salvage the two valid records and skip the bad line
        self.assertEqual(len(custody_list), 2)
        self.assertEqual(custody_list[0]["giver"], "A")
        self.assertEqual(custody_list[1]["giver"], "B")

    # 13. Path Containment in Evidence Verification
    def test_13_verify_path_containment(self):
        """Test verification rejects records with paths pointing outside base directory without reading."""
        # Pre-seed a malicious or manually altered evidence record pointing outside base_dir
        malicious_records = [
            {
                "evidence_id": "EVD-MALICIOUS",
                "case_id": "CASE-001",
                "original_filename": "passwd",
                "file_path": "../../etc/passwd",
                "file_size": 100,
                "sha256_hash": "dummyhash123",
            }
        ]
        with open(self.evidence_file, "w", encoding="utf-8") as f:
            json.dump(malicious_records, f)

        success, msg, details = verify_evidence_integrity(
            "EVD-MALICIOUS",
            evidence_file=self.evidence_file,
            base_dir=self.base_dir,
        )
        self.assertFalse(success)
        self.assertIn("escapes", msg.lower())
        self.assertIsNone(details)

    # 14. Search Case
    def test_14_search_case(self):
        """Test search_case returns case details and all associated evidence."""
        add_case("Inspector Sharma", "Financial fraud inquiry", cases_file=self.cases_file)
        add_evidence(
            "CASE-001",
            "evidence/test_sample.txt",
            cases_file=self.cases_file,
            evidence_file=self.evidence_file,
            base_dir=self.base_dir,
        )

        found, msg, case_data, evidence_list = search_case(
            "CASE-001",
            cases_file=self.cases_file,
            evidence_file=self.evidence_file,
        )
        self.assertTrue(found)
        self.assertEqual(case_data["case_id"], "CASE-001")
        self.assertEqual(case_data["submitter"], "Inspector Sharma")
        self.assertEqual(len(evidence_list), 1)
        self.assertEqual(evidence_list[0]["evidence_id"], "EVD-001")

    # 15. Search Evidence
    def test_15_search_evidence(self):
        """Test search_evidence returns evidence, associated case, and custody history."""
        add_case("Inspector Sharma", "Financial fraud inquiry", cases_file=self.cases_file)
        add_evidence(
            "CASE-001",
            "evidence/test_sample.txt",
            cases_file=self.cases_file,
            evidence_file=self.evidence_file,
            base_dir=self.base_dir,
        )
        record_custody_transfer(
            "EVD-001",
            "Inspector Sharma",
            "Examiner Gupta",
            "Device extraction",
            evidence_file=self.evidence_file,
            custody_file=self.custody_file,
        )

        found, msg, evidence_data, case_data, custody_events = search_evidence(
            "EVD-001",
            evidence_file=self.evidence_file,
            cases_file=self.cases_file,
            custody_file=self.custody_file,
        )
        self.assertTrue(found)
        self.assertEqual(evidence_data["evidence_id"], "EVD-001")
        self.assertIsNotNone(case_data)
        self.assertEqual(case_data["case_id"], "CASE-001")
        self.assertEqual(len(custody_events), 1)
        self.assertEqual(custody_events[0]["giver"], "Inspector Sharma")
        self.assertEqual(custody_events[0]["receiver"], "Examiner Gupta")


if __name__ == "__main__":
    unittest.main()
