# File Triage & Hash Analysis

COMP H2702 · Scenario C

`triage.py` inventories a folder of safe teaching samples, calculates a SHA-256 hash for each file, compares it with the supplied reference list and groups files that share a hash. It prints an investigation summary and writes a CSV for closer inspection.

## Run the supplied investigation

1. Download or clone the repository and open a terminal in the folder containing `triage.py`.
2. Extract the course package `COMP_H2702_File_Triage_Student_Package.zip` from Brightspace. Copy `hashes_reference.csv`, `sample_a.txt`, `sample_b.txt`, `sample_c.txt`, `sample_d.bin` and `sample_e.bin` into the same folder as `triage.py`. The original teaching inputs are distributed separately through Brightspace. Copy the files directly to preserve the bytes and line endings used for hashing.
3. Run the following command in PowerShell. The project was tested with Python 3.14.3 and uses only the Python standard library.

   ```powershell
   py triage.py
   ```

4. Open [the CSV report](reports/triage_report.csv). Each run that reaches export replaces this report. Copy it elsewhere first if you want to compare investigations.

If your Python launcher is called `python` or `python3`, substitute that name for `py`.

## Check a different folder

Pass a folder containing safe files as the first argument. Replace the example path with your own.

```powershell
py triage.py "C:\path\to\safe-files"
```

In the script's own folder, the tool selects only names beginning with `sample_`. In another folder, it checks regular files at the top level and skips subdirectories and symbolic links. It continues to use the reference CSV beside the script and writes the report beneath that same script folder.

## Results from the supplied files

| File | Size in bytes | Reference result | Duplicate group |
| --- | ---: | --- | --- |
| `sample_a.txt` | 153 | REFERENCE MATCH · Known Baseline Text | 1 |
| `sample_b.txt` | 153 | REFERENCE MATCH · Known Baseline Text | 1 |
| `sample_c.txt` | 154 | UNKNOWN | — |
| `sample_d.bin` | 2,048 | REFERENCE MATCH · Known Baseline Binary | — |
| `sample_e.bin` | 537 | UNKNOWN | — |

Five files produced three matches to two reference hashes. The two matching text files share one digest, so an analyst can review their content once and keep both filenames in the investigation record. An unknown file has no match in this two-entry reference list. Its behaviour and safety require other evidence.

[View the terminal run on the five supplied samples](evidence/terminal-output.png).

The CSV retains the filename, extension, size in bytes, last-modified time in UTC, full SHA-256, status, reference label, duplicate group and any read error. Copying or extracting files can change filesystem timestamps. The hash depends on the file's bytes.

## Demonstrate error handling

From the project folder, use a folder name that does not exist:

```powershell
py triage.py ".\missing-demo-folder"
```

The terminal reports `Folder does not exist` and the previous report remains in place. A different failure, such as one unreadable file in a valid folder, creates a `READ ERROR` row and lets the other files finish. Exit code `0` indicates a successful run. Input, read or export errors return `1`.
