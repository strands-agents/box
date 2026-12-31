#!/usr/bin/env python3
"""Tests for check-comments.py. Run: python3 -I .agents/skills/diff-reviewer/scripts/test_check_comments.py"""
import json
import os
import subprocess
import sys
import tempfile
import unittest

SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "check-comments.py")

DIFF = """diff --git a/src/a.rs b/src/a.rs
--- a/src/a.rs
+++ b/src/a.rs
@@ -1,5 +1,5 @@
 fn main() {
-    let x = 1;
+    let x = 2;
 
     x
 }
diff --git a/notes.md b/notes.md
--- a/notes.md
+++ b/notes.md
@@ -1,2 +1,2 @@
----- old rule
+++++ new heading
 tail
"""


def run(comments):
    with tempfile.TemporaryDirectory() as d:
        diff, cj = os.path.join(d, "diff.txt"), os.path.join(d, "c.json")
        open(diff, "w").write(DIFF)
        json.dump(comments, open(cj, "w"))
        p = subprocess.run([sys.executable, "-I", SCRIPT, diff, cj], capture_output=True, text=True)
        return p.returncode, json.loads(p.stdout)


def one(code_context, file_path="src/a.rs"):
    return run([{"id": "c1", "file_path": file_path, "code_context": code_context}])


class CheckComments(unittest.TestCase):
    def test_context_without_markers_passes(self):
        self.assertEqual(one("let x = 1;\nlet x = 2;")[0], 0)

    def test_context_copied_with_markers_passes(self):
        self.assertEqual(one("-    let x = 1;\n+    let x = 2;")[0], 0)

    def test_mixed_markers_and_context_line_passes(self):
        self.assertEqual(one(" fn main() {\n-    let x = 1;")[0], 0)

    def test_content_line_starting_with_dashes_inside_hunk_passes(self):
        self.assertEqual(one("----- old rule", "notes.md")[0], 0)

    def test_content_line_starting_with_pluses_inside_hunk_passes(self):
        self.assertEqual(one("+++++ new heading\ntail", "notes.md")[0], 0)

    def test_file_header_is_not_hunk_content(self):
        code, out = one("+++ b/src/a.rs")
        self.assertEqual(code, 1)
        self.assertIn("does not match", out["rejected"][0]["reason"])

    def test_context_across_a_blank_line_passes(self):
        self.assertEqual(one("    let x = 2;\n\n    x")[0], 0)

    def test_context_across_a_blank_line_with_markers_passes(self):
        self.assertEqual(one("+    let x = 2;\n \n     x")[0], 0)

    def test_non_consecutive_lines_rejected(self):
        self.assertEqual(one("fn main() {\n}")[0], 1)

    def test_file_not_in_diff_rejected(self):
        code, out = one("let x = 2;", "src/b.rs")
        self.assertEqual(code, 1)
        self.assertIn("not in the diff", out["rejected"][0]["reason"])

    def test_empty_context_rejected(self):
        self.assertIn("empty", one("  \n")[1]["rejected"][0]["reason"])


if __name__ == "__main__":
    unittest.main()
