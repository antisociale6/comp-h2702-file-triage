import argparse
import csv
import hashlib
import stat
from datetime import datetime, timezone
from pathlib import Path
from tempfile import NamedTemporaryFile


REPORT_FIELDS = (
    "filename", "extension", "size_bytes", "last_modified_utc", "sha256",
    "status", "reference_label", "duplicate_group", "error",
)


def validate_input_folder(path):
    """List the folder once, raising an actionable error if it cannot be read."""
    folder = Path(path)
    try:
        return sorted(folder.iterdir(), key=lambda entry: entry.name)
    except FileNotFoundError as error:
        raise ValueError(f"Folder does not exist: {folder}") from error
    except NotADirectoryError as error:
        raise ValueError(f"Expected a folder, but received a file: {folder}") from error
    except PermissionError as error:
        raise ValueError(f"No permission to list folder: {folder}") from error


def collect_metadata(path):
    """Read the filename, extension, byte count and modification time."""
    path = Path(path)
    info = path.stat()
    modified = datetime.fromtimestamp(info.st_mtime, tz=timezone.utc)
    return {
        "filename": path.name,
        "extension": path.suffix,
        "size_bytes": info.st_size,
        "last_modified_utc": modified.isoformat(timespec="seconds"),
    }


def load_references(path):
    """Read the supplied CSV into a dictionary keyed by SHA-256 hash."""
    references = {}
    with path.open(encoding="utf-8-sig", newline="") as csv_file:
        reader = csv.DictReader(csv_file)
        if not {"sha256", "label"}.issubset(reader.fieldnames or []):
            raise ValueError("The CSV must contain sha256 and label columns.")
        for row in reader:
            digest = (row["sha256"] or "").strip().lower()
            label = (row["label"] or "").strip()
            if len(digest) != 64 or any(char not in "0123456789abcdef" for char in digest):
                raise ValueError(f"Invalid SHA-256 on CSV line {reader.line_num}.")
            if not label:
                raise ValueError(f"Missing label on CSV line {reader.line_num}.")
            references[digest] = label
    if not references:
        raise ValueError("The CSV contains no reference hashes.")
    return references


def hash_file(path):
    """Return the SHA-256 of the file's bytes, reading 64 KiB at a time."""
    hasher = hashlib.sha256()
    with Path(path).open("rb") as source:
        while chunk := source.read(64 * 1024):
            hasher.update(chunk)
    return hasher.hexdigest()


def classify_file(digest, references):
    """Return the match status and the reference label, if available."""
    digest = digest.lower()
    if digest in references:
        return "REFERENCE MATCH", references[digest]
    return "UNKNOWN", ""


def find_duplicates(results):
    """Group filenames by shared SHA-256, ignoring records without a hash."""
    groups = {}
    for result in results:
        digest = result.get("sha256")
        if not digest:
            continue
        if digest not in groups:
            groups[digest] = []
        groups[digest].append(result["filename"])
    return {digest: names for digest, names in groups.items() if len(names) > 1}


def export_csv(results, output_path):
    """Write a complete report before replacing the previous successful export."""
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    temp_path = None
    try:
        with NamedTemporaryFile(mode="w", encoding="utf-8", newline="", delete=False,
                                dir=output_path.parent, suffix=".tmp") as stream:
            temp_path = Path(stream.name)
            writer = csv.DictWriter(stream, fieldnames=REPORT_FIELDS)
            writer.writeheader()
            writer.writerows(results)
        temp_path.replace(output_path)
    finally:
        if temp_path is not None:
            temp_path.unlink(missing_ok=True)


def main():
    project = Path(__file__).resolve().parent
    parser = argparse.ArgumentParser(description="Hash safe files and export a triage report.")
    parser.add_argument("folder", nargs="?", type=Path, default=project,
                        help="Folder of safe files. Defaults to the bundled sample_* files.")
    args = parser.parse_args()
    output_path = project / "reports" / "triage_report.csv"
    try:
        folder = args.folder.resolve()
        entries = validate_input_folder(folder)
    except (OSError, ValueError) as error:
        print(f"Could not open input folder: {error}")
        return 1
    try:
        references = load_references(project / "hashes_reference.csv")
    except (OSError, ValueError, csv.Error) as error:
        print(f"Could not load references: {error}")
        return 1

    print(f"Loaded {len(references)} reference hashes.")
    for label in references.values():
        print(f"  {label}")

    results = []
    match_count = 0
    error_count = 0
    for sample in entries:
        # In the flat teaching archive, only sample_* entries are evidence.
        if folder == project and not sample.name.startswith("sample_"):
            continue
        if sample == output_path:
            continue
        row = {"filename": sample.name, "extension": sample.suffix}
        try:
            if not stat.S_ISREG(sample.lstat().st_mode):
                continue
            row.update(collect_metadata(sample))
            digest = hash_file(sample)
        except OSError as error:
            row.update(status="READ ERROR", error=error.strerror or str(error))
            results.append(row)
            print(f"Could not read {sample.name}: {row['error']}")
            error_count += 1
            continue
        status, label = classify_file(digest, references)
        if status == "REFERENCE MATCH":
            match_count += 1
        row.update(sha256=digest, status=status, reference_label=label)
        results.append(row)
        print(f"\n{sample.name}  {status}" + (f"  ({label})" if label else ""))
        print(f"  SHA-256: {digest}")

    if not results:
        print(f"No sample files found in {folder}.")
        return 1
    duplicates = find_duplicates(results)
    print(f"\nDuplicate groups: {len(duplicates)}")
    group_ids = {}
    for number, (digest, names) in enumerate(duplicates.items(), start=1):
        group_ids[digest] = number
        print(f"  Group {number}: " + ", ".join(names))
    for row in results:
        row["duplicate_group"] = group_ids.get(row.get("sha256"), "")

    hashed_count = len(results) - error_count
    print(f"Files hashed: {hashed_count} | Reference matches: {match_count} | "
          f"Unknown: {hashed_count - match_count} | Read errors: {error_count}")
    try:
        export_csv(results, output_path)
    except (OSError, csv.Error) as error:
        print(f"Could not save report: {error}")
        return 1
    print(f"Saved report: {output_path}")
    return 1 if error_count else 0


if __name__ == "__main__":
    raise SystemExit(main())
