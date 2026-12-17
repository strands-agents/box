"""Unit tests for scrub.py: what a scrubber masks in text, and what a pass over an output folder does."""
import base64
import tempfile
import unittest
import urllib.parse
from pathlib import Path

import scrub

KEY = "bedrock-api-key-c3RhbmQtaW4tZm9yLWEta2V5"
TOKEN = "ghs_0123456789abcdefghij"


class Text(unittest.TestCase):
    def setUp(self):
        self.scrub = scrub.Scrubber([KEY, f"x-access-token:{TOKEN}"])

    def test_a_secret_and_the_password_half_of_a_user_password_secret_are_masked(self):
        said = self.scrub(f"key {KEY} basic x-access-token:{TOKEN} bearer {TOKEN}")
        self.assertEqual(said, "key *** basic *** bearer ***")

    def test_base64_forms_are_masked_wherever_the_secret_sits_in_the_encoded_text(self):
        for prefix in ("", "K", "KE", "KEY=", 'env.KEY = "'):
            for encode in (base64.b64encode, base64.urlsafe_b64encode):
                encoded = encode((prefix + KEY + '"').encode()).decode()
                with self.subTest(prefix=prefix, encode=encode.__name__):
                    self.assertNotIn(encoded, self.scrub(encoded))
                    self.assertIn("***", self.scrub(encoded))
                    self.assertFalse(scrub.contains_core(self.scrub(encoded), KEY))

    def test_unpadded_base64_and_percent_encoding_are_masked(self):
        for encoded in (base64.b64encode(KEY.encode()).decode().rstrip("="),
                        urllib.parse.quote(f"{KEY}/x", safe=""), urllib.parse.quote_plus(KEY + " x")):
            with self.subTest(encoded=encoded):
                self.assertNotIn(KEY, urllib.parse.unquote_plus(self.scrub(encoded)))

    def test_a_secret_split_by_whitespace_is_a_leak_the_text_cannot_be_masked_for(self):
        split = KEY[:10] + "\n" + KEY[10:]
        self.assertTrue(self.scrub.leaks(self.scrub(split)))
        self.assertFalse(self.scrub.leaks(self.scrub(f"the key is {KEY}")))

    def test_a_secret_split_by_an_escaped_line_break_in_json_is_a_leak(self):
        for escape in ("\\n", "\\r\\n", "\\t", "\\\\n"):
            self.assertTrue(self.scrub.leaks(self.scrub(KEY[:10] + escape + KEY[10:])), escape)
        self.assertFalse(self.scrub.leaks(self.scrub(f"the key is {KEY}\\n")))

    def test_an_empty_or_blank_secret_masks_nothing(self):
        self.assertEqual(scrub.Scrubber(["", "  ", None])("any text"), "any text")


class Tree(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(self.root, ignore_errors=True))
        self.scrub = scrub.Scrubber([KEY])

    def test_every_uploaded_file_is_masked_including_one_no_writer_knew_about(self):
        (self.root / "cell").mkdir()
        (self.root / "results.tsv").write_text(f"id\tverdict\treasons\nc\tFAIL\tchanged {KEY}.txt\n")
        (self.root / "cell" / "new.log").write_text(base64.b64encode(KEY.encode()).decode())
        scrub.scrub_tree(self.root, self.scrub)
        self.assertEqual((self.root / "results.tsv").read_text(),
                         "id\tverdict\treasons\nc\tFAIL\tchanged ***.txt\n")
        self.assertNotIn(base64.b64encode(KEY.encode()).decode()[:20],
                         (self.root / "cell" / "new.log").read_text())

    def test_a_file_whose_secret_cannot_be_masked_is_withheld(self):
        (self.root / "agent.log").write_text(f"part one {KEY[:12]}\n{KEY[12:]} part two\n")
        withheld = scrub.scrub_tree(self.root, self.scrub)
        self.assertEqual(withheld, [self.root / "agent.log"])
        self.assertEqual((self.root / "agent.log").read_text(), scrub.WITHHELD)

    def test_a_name_that_holds_a_secret_is_renamed(self):
        (self.root / f"{KEY}.txt").write_text("x")
        scrub.scrub_tree(self.root, self.scrub)
        self.assertEqual([p.name for p in self.root.iterdir()], ["***.txt"])

    def test_a_link_is_not_followed(self):
        outside = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(outside, ignore_errors=True))
        (outside / "theirs.txt").write_text(KEY)
        (self.root / "link").symlink_to(outside / "theirs.txt")
        scrub.scrub_tree(self.root, self.scrub)
        self.assertEqual((outside / "theirs.txt").read_text(), KEY)

    def test_the_pass_reaches_one_folder_down_and_no_further(self):
        (self.root / "cell" / "node_modules" / "pkg").mkdir(parents=True)
        (self.root / "cell" / "serve.log").write_text(KEY)
        (self.root / "cell" / "node_modules" / "pkg" / "index.js").write_text(KEY)
        scrub.scrub_tree(self.root, self.scrub)
        self.assertEqual((self.root / "cell" / "serve.log").read_text(), "***")
        self.assertEqual((self.root / "cell" / "node_modules" / "pkg" / "index.js").read_text(), KEY)

    def test_a_missing_folder_is_not_an_error(self):
        self.assertEqual(scrub.scrub_tree(self.root / "absent", self.scrub), [])


if __name__ == "__main__":
    unittest.main()
