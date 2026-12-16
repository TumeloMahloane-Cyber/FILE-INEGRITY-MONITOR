# File Integrity Monitor (FIM) & Baseline Drift Detector

A lightweight, zero-dependency Python CLI tool that creates SHA-256 baseline snapshots of critical files and detects unauthorized modifications, additions, or deletions during integrity checks.

## Features

- **SHA-256 Baseline Snapshots (`init`):** Hashes target files in chunks and records file sizes and UTC timestamps in `baseline/baseline.json`.
- **Drift Detection (`check`):** Identifies modified files (hash mismatch), newly added files, and deleted files.
- **Markdown & JSON Reporting:** Exports human-readable reports (`reports/fim_report.md`) or structured JSON (`reports/fim_report.json`).
- **Automated Unit Tests:** Includes `unittest` coverage for hash comparison and file state changes.

## Usage (PowerShell)

Initialize a baseline snapshot:

'''powershell
python .\fim.py init --target sample_target --baseline baseline\baseline.json
'''
