"""Digital Evidence Intake & Chain-of-Custody Register.

Administrative prototype for digital forensics intake, evidence tracking,
hash verification, and chain-of-custody logging.
"""

import hashlib
import json
from datetime import datetime
from pathlib import Path

# Base Paths
BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
CASES_FILE = DATA_DIR / "cases.json"
EVIDENCE_FILE = DATA_DIR / "evidence.json"
CUSTODY_FILE = DATA_DIR / "custody.jsonl"
REPORTS_DIR = BASE_DIR / "reports"

# Standard Legal & Forensic Caveat
LEGAL_CAVEAT = (
    "LEGAL & FORENSIC CAVEAT: A matching SHA-256 hash confirms bit-level content\n"
    "consistency between registration and current state. However, cryptographic hashing\n"
    "alone does not prove the identity of the person handling the evidence, lawful\n"
    "collection, or legal admissibility in a court of law.\n"
    "Note on Custody Records: The application appends custody events and does not provide\n"
    "functions to edit or delete existing events. However, the JSONL file itself is not\n"
    "cryptographically immutable and can be externally modified by someone with filesystem access."
)


# ==============================================================================
# Helper Functions: Data Storage and Hashing
# ==============================================================================


def load_json_records(file_path):
    """Safely loads a list of records from a JSON file using UTF-8."""
    path = Path(file_path)
    if not path.exists():
        return []
    try:
        with open(path, "r", encoding="utf-8") as file:
            content = file.read().strip()
            if not content:
                return []
            data = json.loads(content)
            if isinstance(data, list):
                return data
            return []
    except (json.JSONDecodeError, OSError):
        return []


def save_json_records(file_path, records):
    """Saves records to a JSON file with formatting and UTF-8 encoding."""
    path = Path(file_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as file:
        json.dump(records, file, indent=4)


def load_custody_records(file_path=CUSTODY_FILE):
    """Safely loads custody transfer events from a JSONL file."""
    path = Path(file_path)
    if not path.exists():
        return []
    events = []
    try:
        with open(path, "r", encoding="utf-8") as file:
            for line in file:
                line_str = line.strip()
                if line_str:
                    try:
                        record = json.loads(line_str)
                        if isinstance(record, dict):
                            events.append(record)
                    except json.JSONDecodeError:
                        continue  # Skip malformed lines gracefully
    except OSError:
        pass
    return events


def append_custody_record(file_path, event):
    """Appends a custody transfer event to a JSONL file (append-only)."""
    path = Path(file_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a", encoding="utf-8") as file:
        file.write(json.dumps(event) + "\n")


def calculate_sha256(file_path):
    """Calculates the SHA-256 hash of a file by reading chunks."""
    path = Path(file_path)
    sha256 = hashlib.sha256()
    with open(path, "rb") as file:
        for chunk in iter(lambda: file.read(65536), b""):
            sha256.update(chunk)
    return sha256.hexdigest()


# ==============================================================================
# Core Business Logic Functions (Procedural & Beginner-Friendly)
# ==============================================================================


def add_case(submitter, description, cases_file=CASES_FILE):
    """Registers a new case and saves it persistently to the cases JSON file."""
    submitter = submitter.strip()
    description = description.strip()

    if not submitter or not description:
        return False, "All fields (submitter and description) are required."

    try:
        cases_path = Path(cases_file)
        if cases_path.exists():
            content = cases_path.read_text(encoding="utf-8").strip()
            if content:
                try:
                    raw_data = json.loads(content)
                    if not isinstance(raw_data, list):
                        return False, "Error: Case register is not a valid list. Aborting to prevent data loss."
                except json.JSONDecodeError:
                    return False, "Error: Case register contains malformed JSON. Aborting to prevent data loss."

        cases = load_json_records(cases_file)

        # Generate unique Case ID, preventing duplicates even if IDs are non-sequential or deleted
        existing_ids = {
            c.get("case_id")
            for c in cases
            if isinstance(c, dict) and "case_id" in c
        }
        existing_nums = [
            int(c["case_id"].split("-")[1])
            for c in cases
            if isinstance(c, dict)
            and isinstance(c.get("case_id"), str)
            and c["case_id"].startswith("CASE-")
            and len(c["case_id"].split("-")) > 1
            and c["case_id"].split("-")[1].isdigit()
        ]
        max_num = max(existing_nums, default=0)
        case_number = max(max_num + 1, len(cases) + 1)
        case_id = f"CASE-{case_number:03d}"
        while case_id in existing_ids:
            case_number += 1
            case_id = f"CASE-{case_number:03d}"

        case = {
            "case_id": case_id,
            "received_datetime": datetime.now().astimezone().isoformat(timespec="seconds"),
            "submitter": submitter,
            "description": description,
        }

        cases.append(case)
        save_json_records(cases_file, cases)
        return True, case

    except PermissionError:
        return False, "Permission denied while writing case register."
    except OSError as err:
        return False, f"File system error: {err}"


def add_evidence(
    case_id,
    file_path_str,
    cases_file=CASES_FILE,
    evidence_file=EVIDENCE_FILE,
    base_dir=BASE_DIR,
):
    """Registers an evidence file, computes its SHA-256 hash, and saves the record."""
    case_id = case_id.strip()
    file_path_str = file_path_str.strip()

    if not case_id or not file_path_str:
        return False, "Case ID and evidence file path are required."

    try:
        # Check if evidence register is corrupt to prevent accidental data loss
        ev_path = Path(evidence_file)
        if ev_path.exists():
            content = ev_path.read_text(encoding="utf-8").strip()
            if content:
                try:
                    raw_data = json.loads(content)
                    if not isinstance(raw_data, list):
                        return False, "Error: Evidence register is not a valid list. Aborting to prevent data loss."
                except json.JSONDecodeError:
                    return False, "Error: Evidence register contains malformed JSON. Aborting to prevent data loss."

        # Verify associated Case ID exists
        cases = load_json_records(cases_file)
        case_exists = any(
            isinstance(c, dict) and c.get("case_id") == case_id for c in cases
        )
        if not case_exists:
            return False, f"Case ID '{case_id}' does not exist."

        # Resolve target evidence file path
        resolved_base = Path(base_dir).resolve()
        target_path = Path(file_path_str)
        if not target_path.is_absolute():
            resolved_file = (resolved_base / target_path).resolve()
        else:
            resolved_file = target_path.resolve()

        # Check path containment before checking file existence to prevent directory traversal
        if not resolved_file.is_relative_to(resolved_base):
            return False, "Error: Evidence file path cannot escape the project directory."

        # Check if file exists and is a regular file
        if not resolved_file.is_file():
            return False, f"Evidence file not found: {file_path_str}"

        rel_path = str(resolved_file.relative_to(resolved_base))

        # Compute SHA-256 hash and size
        file_hash = calculate_sha256(resolved_file)
        file_size = resolved_file.stat().st_size

        evidence_records = load_json_records(evidence_file)

        # Generate unique Evidence ID preventing collisions and reusing deleted IDs
        existing_ids = {
            e.get("evidence_id")
            for e in evidence_records
            if isinstance(e, dict) and "evidence_id" in e
        }
        existing_nums = [
            int(e["evidence_id"].split("-")[1])
            for e in evidence_records
            if isinstance(e, dict)
            and isinstance(e.get("evidence_id"), str)
            and e["evidence_id"].startswith("EVD-")
            and len(e["evidence_id"].split("-")) > 1
            and e["evidence_id"].split("-")[1].isdigit()
        ]
        max_num = max(existing_nums, default=0)
        evidence_num = max(max_num + 1, len(evidence_records) + 1)
        evidence_id = f"EVD-{evidence_num:03d}"
        while evidence_id in existing_ids:
            evidence_num += 1
            evidence_id = f"EVD-{evidence_num:03d}"

        evidence = {
            "evidence_id": evidence_id,
            "case_id": case_id,
            "original_filename": resolved_file.name,
            "file_path": rel_path,
            "file_size": file_size,
            "sha256_hash": file_hash,
        }

        evidence_records.append(evidence)
        save_json_records(evidence_file, evidence_records)
        return True, evidence

    except PermissionError:
        return False, "Permission denied accessing evidence or register files."
    except OSError as err:
        return False, f"File system error: {err}"


def record_custody_transfer(
    evidence_id,
    giver,
    receiver,
    purpose,
    evidence_file=EVIDENCE_FILE,
    custody_file=CUSTODY_FILE,
):
    """Records a custody transfer event in append-only custody.jsonl."""
    evidence_id = evidence_id.strip()
    giver = giver.strip()
    receiver = receiver.strip()
    purpose = purpose.strip()

    if not all([evidence_id, giver, receiver, purpose]):
        return False, "All fields (Evidence ID, giver, receiver, purpose) are required."

    if giver.casefold() == receiver.casefold():
        return False, "Giver and receiver cannot be the same person."

    try:
        # Validate that Evidence ID exists
        evidence_records = load_json_records(evidence_file)
        evidence_exists = any(
            isinstance(e, dict) and e.get("evidence_id") == evidence_id
            for e in evidence_records
        )
        if not evidence_exists:
            return False, f"Evidence ID '{evidence_id}' does not exist."

        event = {
            "evidence_id": evidence_id,
            "giver": giver,
            "receiver": receiver,
            "timestamp": datetime.now().astimezone().isoformat(timespec="seconds"),
            "purpose": purpose,
        }

        # Append-only write
        append_custody_record(custody_file, event)
        return True, event

    except PermissionError:
        return False, "Permission denied writing custody record."
    except OSError as err:
        return False, f"File system error: {err}"


def verify_evidence_integrity(
    evidence_id, evidence_file=EVIDENCE_FILE, base_dir=BASE_DIR
):
    """Verifies the integrity of an evidence file against its recorded SHA-256 hash."""
    evidence_id = evidence_id.strip()
    if not evidence_id:
        return False, "Evidence ID is required.", None

    try:
        evidence_records = load_json_records(evidence_file)
        record = next(
            (
                e
                for e in evidence_records
                if isinstance(e, dict) and e.get("evidence_id") == evidence_id
            ),
            None,
        )

        if not record:
            return False, f"Evidence ID '{evidence_id}' not found.", None

        registered_path = record.get("file_path", "")
        resolved_base = Path(base_dir).resolve()
        target_path = Path(registered_path)
        if not target_path.is_absolute():
            file_path = (resolved_base / target_path).resolve()
        else:
            file_path = target_path.resolve()

        # Check path containment before checking file existence to prevent directory traversal
        if not file_path.is_relative_to(resolved_base):
            return (
                False,
                f"Error: Evidence file path '{registered_path}' escapes the project directory.",
                None,
            )

        if not file_path.is_file():
            return False, f"Evidence file missing on disk: {registered_path}", record

        current_hash = calculate_sha256(file_path)
        original_hash = record.get("sha256_hash", "")

        is_match = current_hash.lower() == original_hash.lower()
        details = {
            "evidence_id": evidence_id,
            "filename": record.get("original_filename"),
            "file_path": registered_path,
            "original_hash": original_hash,
            "current_hash": current_hash,
            "is_match": is_match,
        }
        return True, "Verification completed.", details

    except PermissionError:
        return False, "Permission denied accessing evidence file.", None
    except OSError as err:
        return False, f"File system error: {err}", None


def search_case(case_id, cases_file=CASES_FILE, evidence_file=EVIDENCE_FILE):
    """Searches for a case by Case ID and returns case details and associated evidence."""
    case_id = case_id.strip()
    if not case_id:
        return False, "Case ID is required.", None, []

    cases = load_json_records(cases_file)
    case_record = next(
        (
            c
            for c in cases
            if isinstance(c, dict) and c.get("case_id") == case_id
        ),
        None,
    )

    if not case_record:
        return False, f"Case ID '{case_id}' not found.", None, []

    evidence_records = load_json_records(evidence_file)
    associated_evidence = [
        e
        for e in evidence_records
        if isinstance(e, dict) and e.get("case_id") == case_id
    ]

    return True, "Case found.", case_record, associated_evidence


def search_evidence(
    evidence_id,
    evidence_file=EVIDENCE_FILE,
    cases_file=CASES_FILE,
    custody_file=CUSTODY_FILE,
):
    """Searches for evidence by Evidence ID and returns details, case info, and custody history."""
    evidence_id = evidence_id.strip()
    if not evidence_id:
        return False, "Evidence ID is required.", None, None, []

    evidence_records = load_json_records(evidence_file)
    evidence_record = next(
        (
            e
            for e in evidence_records
            if isinstance(e, dict) and e.get("evidence_id") == evidence_id
        ),
        None,
    )

    if not evidence_record:
        return False, f"Evidence ID '{evidence_id}' not found.", None, None, []

    case_id = evidence_record.get("case_id")
    cases = load_json_records(cases_file)
    case_record = next(
        (
            c
            for c in cases
            if isinstance(c, dict) and c.get("case_id") == case_id
        ),
        None,
    )

    all_custody = load_custody_records(custody_file)
    custody_events = [
        event
        for event in all_custody
        if isinstance(event, dict) and event.get("evidence_id") == evidence_id
    ]

    return True, "Evidence found.", evidence_record, case_record, custody_events


def generate_custody_report(
    evidence_id,
    reports_dir=REPORTS_DIR,
    evidence_file=EVIDENCE_FILE,
    cases_file=CASES_FILE,
    custody_file=CUSTODY_FILE,
):
    """Generates a formatted text chain-of-custody report and saves it in reports/."""
    success, msg, evidence, case, custody_events = search_evidence(
        evidence_id, evidence_file, cases_file, custody_file
    )
    if not success:
        return False, msg, None

    reports_path = Path(reports_dir)
    try:
        reports_path.mkdir(parents=True, exist_ok=True)
    except PermissionError:
        return False, "Permission denied creating reports directory.", None
    except OSError as err:
        return False, f"File system error creating reports directory: {err}", None

    report_file = reports_path / f"custody_report_{evidence_id}.txt"

    now_str = datetime.now().astimezone().isoformat(timespec="seconds")

    lines = [
        "=" * 80,
        "             DIGITAL EVIDENCE CHAIN-OF-CUSTODY REPORT",
        "=" * 80,
        f"Report Generated: {now_str}",
        "Application:      Digital Evidence Intake Register (Administrative Prototype)",
        "-" * 80,
        "EVIDENCE METADATA",
        "-" * 80,
        f"Evidence ID:        {evidence.get('evidence_id', 'N/A')}",
        f"Associated Case ID: {evidence.get('case_id', 'N/A')}",
        f"Original Filename:  {evidence.get('original_filename', 'N/A')}",
        f"File Path:          {evidence.get('file_path', 'N/A')}",
        f"File Size:          {evidence.get('file_size', 0)} bytes",
        f"Recorded SHA-256:   {evidence.get('sha256_hash', 'N/A')}",
        "-" * 80,
        "ASSOCIATED CASE DETAILS",
        "-" * 80,
    ]

    if case:
        lines.extend([
            f"Case ID:            {case.get('case_id', 'N/A')}",
            f"Received Date/Time: {case.get('received_datetime', 'N/A')}",
            f"Submitter:          {case.get('submitter', 'N/A')}",
            f"Description:        {case.get('description', 'N/A')}",
        ])
    else:
        lines.append("Case information not found.")

    lines.extend([
        "-" * 80,
        f"CHAIN-OF-CUSTODY HISTORY ({len(custody_events)} Event(s))",
        "-" * 80,
    ])

    if not custody_events:
        lines.append("No custody transfer events recorded for this evidence item.")
    else:
        for idx, event in enumerate(custody_events, start=1):
            lines.extend([
                f"Transfer #{idx}:",
                f"  Timestamp: {event.get('timestamp', 'N/A')}",
                f"  Giver:     {event.get('giver', 'N/A')}",
                f"  Receiver:  {event.get('receiver', 'N/A')}",
                f"  Purpose:   {event.get('purpose', 'N/A')}",
                "",
            ])

    lines.extend([
        "-" * 80,
        "LEGAL & FORENSIC CAVEAT / DISCLAIMER",
        "-" * 80,
        LEGAL_CAVEAT,
        "=" * 80,
        "",
    ])

    report_content = "\n".join(lines)

    try:
        with open(report_file, "w", encoding="utf-8") as file:
            file.write(report_content)
        return True, f"Report saved successfully: {report_file}", report_file
    except PermissionError:
        return False, "Permission denied writing report file.", None
    except OSError as err:
        return False, f"File system error saving report: {err}", None


# ==============================================================================
# Interactive Menu & CLI Presentation Functions
# ==============================================================================


def show_menu():
    """Displays the main terminal menu."""
    print("\n========================================")
    print("     DIGITAL EVIDENCE INTAKE SYSTEM")
    print("========================================")
    print("1. Register New Case")
    print("2. Register Evidence")
    print("3. Record Custody Transfer")
    print("4. Verify Evidence File")
    print("5. Search Case")
    print("6. Search Evidence")
    print("7. Generate Custody Report")
    print("8. Exit")
    print("========================================")


def register_case():
    """CLI wrapper for Case Registration."""
    print("\n========== REGISTER NEW CASE ==========")
    submitter = input("Enter submitter name/department: ").strip()
    description = input("Enter case description: ").strip()

    success, result = add_case(submitter, description)
    if success:
        print("\nCase registered successfully!")
        print("Generated Case ID:", result["case_id"])
        print("Received Date/Time:", result["received_datetime"])
    else:
        print(f"Error: {result}")


def register_evidence():
    """CLI wrapper for Evidence Registration."""
    print("\n========== REGISTER EVIDENCE ==========")
    case_id = input("Enter Case ID: ").strip()
    file_path = input("Enter evidence file path (e.g. evidence/sample_evidence.txt): ").strip()

    success, result = add_evidence(case_id, file_path)
    if success:
        print("\nEvidence registered successfully!")
        print("Evidence ID:", result["evidence_id"])
        print("Case ID:    ", result["case_id"])
        print("Filename:   ", result["original_filename"])
        print("File Size:  ", result["file_size"], "bytes")
        print("SHA-256:    ", result["sha256_hash"])
    else:
        print(f"Error: {result}")


def record_custody():
    """CLI wrapper for Recording Custody Transfer."""
    print("\n========== RECORD CUSTODY TRANSFER ==========")
    evidence_id = input("Enter Evidence ID: ").strip()
    giver = input("Enter giver name: ").strip()
    receiver = input("Enter receiver name: ").strip()
    purpose = input("Enter transfer purpose: ").strip()

    success, result = record_custody_transfer(evidence_id, giver, receiver, purpose)
    if success:
        print("\nCustody transfer recorded successfully!")
        print("Evidence ID:", result["evidence_id"])
        print("Giver:      ", result["giver"])
        print("Receiver:   ", result["receiver"])
        print("Purpose:    ", result["purpose"])
        print("Timestamp:  ", result["timestamp"])
    else:
        print(f"Error: {result}")


def verify_evidence():
    """CLI wrapper for Evidence File Verification."""
    print("\n========== VERIFY EVIDENCE ==========")
    evidence_id = input("Enter Evidence ID: ").strip()

    success, msg, details = verify_evidence_integrity(evidence_id)
    if not success:
        print(f"Error: {msg}")
        return

    print("\nOriginal Hash:", details["original_hash"])
    print("Current Hash: ", details["current_hash"])

    if details["is_match"]:
        print("\nRESULT: Evidence integrity check PASSED.")
        print("No content change detected.")
    else:
        print("\nRESULT: WARNING - HASH MISMATCH!")
        print("Evidence content may have been modified.")

    print("\n" + LEGAL_CAVEAT)


def search_case_menu():
    """CLI wrapper for searching cases."""
    print("\n========== SEARCH CASE ==========")
    case_id = input("Enter Case ID (e.g. CASE-001): ").strip()

    success, msg, case, evidence_list = search_case(case_id)
    if not success:
        print(f"Error: {msg}")
        return

    print("\n---------------- CASE DETAILS ----------------")
    print(f"Case ID:           {case.get('case_id')}")
    print(f"Received Date/Time:{case.get('received_datetime')}")
    print(f"Submitter:         {case.get('submitter')}")
    print(f"Description:       {case.get('description')}")

    print(f"\nAssociated Evidence Items ({len(evidence_list)} found):")
    if not evidence_list:
        print("  No evidence items registered for this case.")
    else:
        for item in evidence_list:
            print(f"  - [{item.get('evidence_id')}] {item.get('original_filename')} "
                  f"({item.get('file_size')} bytes) | SHA-256: {item.get('sha256_hash')[:16]}...")


def search_evidence_menu():
    """CLI wrapper for searching evidence items."""
    print("\n========== SEARCH EVIDENCE ==========")
    evidence_id = input("Enter Evidence ID (e.g. EVD-001): ").strip()

    success, msg, evidence, case, custody_events = search_evidence(evidence_id)
    if not success:
        print(f"Error: {msg}")
        return

    print("\n---------------- EVIDENCE DETAILS ----------------")
    print(f"Evidence ID:       {evidence.get('evidence_id')}")
    print(f"Case ID:           {evidence.get('case_id')}")
    print(f"Original Filename: {evidence.get('original_filename')}")
    print(f"File Path:         {evidence.get('file_path')}")
    print(f"File Size:         {evidence.get('file_size')} bytes")
    print(f"Recorded SHA-256:  {evidence.get('sha256_hash')}")

    if case:
        print("\n---------------- ASSOCIATED CASE ----------------")
        print(f"Submitter:         {case.get('submitter')}")
        print(f"Description:       {case.get('description')}")

    print(f"\n---------------- CUSTODY HISTORY ({len(custody_events)} transfers) ----------------")
    if not custody_events:
        print("  No custody transfers logged for this evidence.")
    else:
        for idx, event in enumerate(custody_events, start=1):
            print(f"  {idx}. [{event.get('timestamp')}] {event.get('giver')} -> {event.get('receiver')}")
            print(f"     Purpose: {event.get('purpose')}")


def generate_custody_report_menu():
    """CLI wrapper for generating custody reports."""
    print("\n========== GENERATE CUSTODY REPORT ==========")
    evidence_id = input("Enter Evidence ID (e.g. EVD-001): ").strip()

    success, msg, report_path = generate_custody_report(evidence_id)
    if success:
        print("\n" + msg)
        try:
            with open(report_path, "r", encoding="utf-8") as file:
                print("\n--- REPORT PREVIEW ---")
                print(file.read())
        except OSError:
            pass
    else:
        print(f"Error: {msg}")


def main():
    """Main CLI event loop."""
    while True:
        show_menu()
        choice = input("Enter your choice: ").strip()

        if choice == "1":
            register_case()
        elif choice == "2":
            register_evidence()
        elif choice == "3":
            record_custody()
        elif choice == "4":
            verify_evidence()
        elif choice == "5":
            search_case_menu()
        elif choice == "6":
            search_evidence_menu()
        elif choice == "7":
            generate_custody_report_menu()
        elif choice == "8":
            print("Exiting Application. Goodbye!")
            break
        else:
            print("Invalid choice! Please try again.")


if __name__ == "__main__":
    main()
