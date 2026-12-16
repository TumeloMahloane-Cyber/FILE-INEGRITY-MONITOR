import tempfile
import unittest
from pathlib import Path

from fim import compare_state, compute_sha256, scan_directory


class TestFileIntegrityMonitor(unittest.TestCase):
    def test_detects_modified_added_and_deleted_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            base_dir = root / "base"
            curr_dir = root / "curr"
            base_dir.mkdir()
            curr_dir.mkdir()

            (base_dir / "keep.conf").write_text("port=443\n", encoding="utf-8")
            (base_dir / "change.conf").write_text("debug=false\n", encoding="utf-8")
            (base_dir / "remove.conf").write_text("legacy=true\n", encoding="utf-8")

            (curr_dir / "keep.conf").write_text("port=443\n", encoding="utf-8")
            (curr_dir / "change.conf").write_text("debug=true\n", encoding="utf-8")
            (curr_dir / "backdoor.sh").write_text("echo pwn\n", encoding="utf-8")

            baseline_files = scan_directory(base_dir)
            current_files = scan_directory(curr_dir)
            diff = compare_state(baseline_files, current_files)

            self.assertTrue(diff["drift_detected"])
            self.assertEqual([m["path"] for m in diff["modified"]], ["change.conf"])
            self.assertEqual(diff["added"], ["backdoor.sh"])
            self.assertEqual(diff["deleted"], ["remove.conf"])
            self.assertEqual(diff["unchanged"], ["keep.conf"])
            self.assertEqual(len(compute_sha256(curr_dir / "keep.conf")), 64)


if __name__ == "__main__":
    unittest.main()