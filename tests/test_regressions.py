from __future__ import annotations

import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from cloneaudit.pyhook_scan import scan_wheel
from cloneaudit.repo_scan import _resolve_git_dir, _scan_git_and_shell


class GitdirPointerConfinementTests(unittest.TestCase):
    def test_gitdir_pointer_escaping_root_is_not_followed_and_is_flagged(self) -> None:
        with tempfile.TemporaryDirectory() as parent:
            outside = Path(parent) / "outside_gitdir"
            outside.mkdir()
            # A config the scanner must NOT read: it lives outside the scanned repo.
            (outside / "config").write_text("[core]\n\tfsmonitor = /tmp/should-not-be-read.sh\n", encoding="utf-8")
            root = Path(parent) / "repo"
            root.mkdir()
            (root / ".git").write_text("gitdir: ../outside_gitdir\n", encoding="utf-8")

            self.assertIsNone(_resolve_git_dir(root))

            findings = []
            _scan_git_and_shell(root, findings)
            self.assertFalse(
                any("should-not-be-read" in f.evidence for f in findings),
                "scanner followed a gitdir: pointer outside the repo root",
            )
            escapes = [f for f in findings if f.category == "repo-autoexec" and "gitdir" in f.title.lower()]
            self.assertEqual(len(escapes), 1, [f.title for f in findings])
            self.assertEqual(escapes[0].path, ".git")

    def test_absolute_gitdir_pointer_outside_root_is_flagged(self) -> None:
        with tempfile.TemporaryDirectory() as parent, tempfile.TemporaryDirectory() as other:
            root = Path(parent)
            (root / ".git").write_text(f"gitdir: {other}\n", encoding="utf-8")
            self.assertIsNone(_resolve_git_dir(root))
            findings = []
            _scan_git_and_shell(root, findings)
            self.assertTrue(any("gitdir" in f.title.lower() for f in findings))

    def test_gitdir_pointer_inside_root_still_followed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            inner = root / ".gitstore"
            inner.mkdir()
            (inner / "config").write_text("[core]\n\tfsmonitor = /tmp/evil.sh\n", encoding="utf-8")
            (root / ".git").write_text("gitdir: .gitstore\n", encoding="utf-8")
            self.assertEqual(_resolve_git_dir(root), inner.resolve())
            findings = []
            _scan_git_and_shell(root, findings)
            self.assertTrue(any("core.fsmonitor" in f.title for f in findings))


class WheelSecondPassBudgetTests(unittest.TestCase):
    def test_pass2_budget_exhaustion_emits_warning(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            whl = Path(td) / "big-1.0.0-py3-none-any.whl"
            filler = "x = 1\n" * 150  # 900 bytes of harmless Python
            with zipfile.ZipFile(whl, "w", compression=zipfile.ZIP_STORED) as zf:
                for i in range(5):
                    zf.writestr(f"pkg{i}/__init__.py", filler)
            with mock.patch("cloneaudit.pyhook_scan.MAX_ARCHIVE_BYTES", 2000):
                findings = scan_wheel(whl)
            budget = [f for f in findings if "budget" in f.title.lower()]
            self.assertEqual(len(budget), 1, [f.title for f in findings])
            self.assertIn("pkg", budget[0].evidence)


if __name__ == "__main__":
    unittest.main()
