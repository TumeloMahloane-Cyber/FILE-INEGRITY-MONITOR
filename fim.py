import argparse
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path


def compute_sha256(file_path: Path) -> str:
    """Compute the SHA-256 hex digest of a file in chunks."""
    hasher = hashlib.sha256()
    with file_path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def scan_directory(target_dir: Path) -> dict[str, dict]:
    """Scan all files under target_dir and return a relative-path -> metadata map."""
    if not target_dir.exists() or not target_dir.is_dir():
        raise FileNotFoundError(f"Target directory not found: {target_dir}")

    records: dict[str, dict] = {}
    for path in sorted(target_dir.rglob("*")):
        if path.is_file():
            rel_key = path.relative_to(target_dir).as_posix()
            stat = path.stat()
            records[rel_key] = {
                "sha256": compute_sha256(path),
                "size_bytes": stat.st_size,
                "modified_utc": datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).isoformat(),
            }
    return records


def save_baseline(baseline_path: Path, target_dir: Path, files: dict[str, dict]) -> None:
    """Write a baseline JSON snapshot to disk."""
    payload = {
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "target_directory": str(target_dir),
        "file_count": len(files),
        "files": files,
    }
    baseline_path.parent.mkdir(parents=True, exist_ok=True)
    baseline_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def load_baseline(baseline_path: Path) -> dict:
    """Load an existing baseline JSON file."""
    if not baseline_path.exists():
        raise FileNotFoundError(f"Baseline file not found: {baseline_path}. Run 'init' first.")
    return json.loads(baseline_path.read_text(encoding="utf-8"))


def compare_state(baseline_files: dict[str, dict], current_files: dict[str, dict]) -> dict:
    """Compare baseline file hashes against current directory state."""
    base_keys = set(baseline_files.keys())
    curr_keys = set(current_files.keys())

    added = sorted(curr_keys - base_keys)
    deleted = sorted(base_keys - curr_keys)
    common = sorted(base_keys & curr_keys)

    modified = []
    unchanged = []

    for rel_path in common:
        old_hash = baseline_files[rel_path]["sha256"]
        new_hash = current_files[rel_path]["sha256"]
        if old_hash != new_hash:
            modified.append(
                {
                    "path": rel_path,
                    "old_sha256": old_hash,
                    "new_sha256": new_hash,
                    "old_size": baseline_files[rel_path]["size_bytes"],
                    "new_size": current_files[rel_path]["size_bytes"],
                }
            )
        else:
            unchanged.append(rel_path)

    drift_detected = bool(added or deleted or modified)
    return {
        "checked_utc": datetime.now(timezone.utc).isoformat(),
        "drift_detected": drift_detected,
        "summary": {
            "baseline_files": len(baseline_files),
            "current_files": len(current_files),
            "modified": len(modified),
            "added": len(added),
            "deleted": len(deleted),
            "unchanged": len(unchanged),
        },
        "modified": modified,
        "added": added,
        "deleted": deleted,
        "unchanged": unchanged,
    }


def render_markdown(report: dict, target_dir: Path) -> str:
    """Render a human-readable integrity check report in Markdown."""
    s = report["summary"]
    status = "ALERT — DRIFT DETECTED" if report["drift_detected"] else "CLEAN — NO DRIFT"
    lines = [
        "# File Integrity Monitor Report",
        "",
        f"- **Status:** **{status}**",
        f"- **Target Directory:** `{target_dir}`",
        f"- **Checked (UTC):** `{report['checked_utc']}`",
        f"- **Baseline Files:** {s['baseline_files']} | **Current Files:** {s['current_files']}",
        f"- **Modified:** {s['modified']} | **Added:** {s['added']} | **Deleted:** {s['deleted']} | **Unchanged:** {s['unchanged']}",
        "",
        "## Modified Files (Hash Mismatch)",
        "",
    ]

    if not report["modified"]:
        lines.extend(["No modified files detected.", ""])
    else:
        for item in report["modified"]:
            lines.extend(
                [
                    f"- **`{item['path']}`** (size: {item['old_size']}B -> {item['new_size']}B)",
                    f"  - Old SHA-256: `{item['old_sha256']}`",
                    f"  - New SHA-256: `{item['new_sha256']}`",
                ]
            )
        lines.append("")

    lines.extend(["## Added Files", ""])
    if not report["added"]:
        lines.extend(["No new files detected.", ""])
    else:
        for path in report["added"]:
            lines.append(f"- **`{path}`**")
        lines.append("")

    lines.extend(["## Deleted Files", ""])
    if not report["deleted"]:
        lines.extend(["No deleted files detected.", ""])
    else:
        for path in report["deleted"]:
            lines.append(f"- **`{path}`**")
        lines.append("")

    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description="File Integrity Monitor (FIM) using SHA-256 baseline snapshots.")
    subparsers = parser.add_subparsers(dest="command", required=True)

    init_parser = subparsers.add_parser("init", help="Create a SHA-256 baseline snapshot")
    init_parser.add_argument("--target", type=Path, default=Path("sample_target"), help="Directory to baseline")
    init_parser.add_argument("--baseline", type=Path, default=Path("baseline/baseline.json"), help="Baseline output path")

    check_parser = subparsers.add_parser("check", help="Compare current directory state against baseline")
    check_parser.add_argument("--target", type=Path, default=Path("sample_target"), help="Directory to check")
    check_parser.add_argument("--baseline", type=Path, default=Path("baseline/baseline.json"), help="Baseline input path")
    check_parser.add_argument("--format", choices=["md", "json"], default="md", help="Report output format")
    check_parser.add_argument("--out", type=Path, default=None, help="Output report path")

    args = parser.parse_args()

    if args.command == "init":
        files = scan_directory(args.target)
        save_baseline(args.baseline, args.target, files)
        print(f"Baseline created at {args.baseline} with {len(files)} file(s) from {args.target}.")

    elif args.command == "check":
        baseline_data = load_baseline(args.baseline)
        current_files = scan_directory(args.target)
        report = compare_state(baseline_data.get("files", {}), current_files)

        default_out = Path("reports/fim_report.json") if args.format == "json" else Path("reports/fim_report.md")
        out_path = args.out or default_out

        content = json.dumps(report, indent=2) if args.format == "json" else render_markdown(report, args.target)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(content, encoding="utf-8")

        s = report["summary"]
        print(
            f"Check complete ({'DRIFT DETECTED' if report['drift_detected'] else 'CLEAN'}): "
            f"{s['modified']} modified, {s['added']} added, {s['deleted']} deleted, {s['unchanged']} unchanged."
        )
        print(f"Report saved to {out_path}")


if __name__ == "__main__":
    main()