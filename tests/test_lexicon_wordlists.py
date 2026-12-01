import os
import string
import tempfile
import unittest

from ciphers.agrippa import INDEX_BY_RUNE, latin_to_rune
from ciphers.lexicon import (
    SACRED_CANONICAL_WORDS,
    WORDLISTS_DIR,
    dedupe_words_by_runes,
    get_extended_dictionary,
    get_extended_dictionary_set,
    get_master_dictionary,
    load_wordlist_vocabulary,
    word_to_rune_indices,
)
from trithemius import TerminalWorkstation


class TestLexiconWordlists(unittest.TestCase):
    """Verify installed extended wordlists and clean integration with master dictionary."""

    def test_wordlists_dir_and_files_exist(self):
        self.assertTrue(os.path.isdir(WORDLISTS_DIR))
        txt_files = [f for f in os.listdir(WORDLISTS_DIR) if f.endswith(".txt") and not f.startswith(".")]
        self.assertGreaterEqual(len(txt_files), 2)

    def test_load_wordlist_vocabulary_and_bounds(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            sample = os.path.join(tmpdir, "sample.txt")
            with open(sample, "w", encoding="utf-8") as f:
                f.write("# comment\nalpha\nAB\n0123456\nZXQWRTP\nCircumference\n")
            loaded = load_wordlist_vocabulary(wordlists_dir=tmpdir, min_len=3, max_len=24)
            self.assertEqual(loaded, ["ALPHA", "CIRCUMFERENCE"])

    def test_master_vs_extended_dictionary(self):
        master = get_master_dictionary()
        extended = get_extended_dictionary()
        extended_set = get_extended_dictionary_set()

        # Default master stays compact and preserves sacred-first ordering
        self.assertLess(len(master), 50000)
        self.assertEqual(master[0], "WELCOME")

        # Extended dictionary combines master + >1M installed wordlist entries without duplicates
        self.assertGreater(len(extended), 1_200_000)
        self.assertEqual(len(extended), len(extended_set))
        self.assertTrue(set(master).issubset(extended_set))
        self.assertIn("ZYMURGY", extended_set)

    def test_workstation_run_lexicon_extended(self):
        ws = TerminalWorkstation()
        res = ws.run_lexicon(action="extended", limit=5)
        self.assertEqual(res["action"], "extended")
        self.assertEqual(len(res["items"]), 5)
        self.assertGreater(res["total"], 1_200_000)

    def test_full_az_and_qu_orthography(self):
        for ch in string.ascii_uppercase:
            runes = latin_to_rune(ch)
            indices = word_to_rune_indices(ch)
            self.assertTrue(indices, f"Letter {ch!r} failed to map to GF(29) rune indices ({runes!r})")
        self.assertEqual(latin_to_rune("QUESTION"), latin_to_rune("CWESTIAN"))
        self.assertEqual(latin_to_rune("EQUATION"), "ᛖᚳᚹᚪᛏᛡᚾ")
        self.assertEqual(len(word_to_rune_indices("SQUARE")), 6)
        self.assertTrue(all(c in INDEX_BY_RUNE for c in latin_to_rune("SEQUENCE")))

    def test_curated_sacred_wordlist_and_typo_fix(self):
        self.assertEqual(SACRED_CANONICAL_WORDS[0], "WELCOME")
        self.assertEqual(len(SACRED_CANONICAL_WORDS), len(set(SACRED_CANONICAL_WORDS)))
        self.assertIn("OUTGUESS", SACRED_CANONICAL_WORDS)
        self.assertNotIn("OUTAGUES", SACRED_CANONICAL_WORDS)
        for tok in ("CWESTIAN", "BOOC", "TRVTH", "RIEMANN", "MABINOGION"):
            self.assertIn(tok, SACRED_CANONICAL_WORDS)

    def test_sacred_morphology_expansion_and_dedupe(self):
        master_set = set(get_master_dictionary())
        for expected in ("DIVINITIES", "DIVINING", "PARABLES", "SACREDNESS", "DECRYPT"):
            self.assertIn(expected, master_set)
        self.assertNotIn("DIVINITYS", master_set)

        deduped = dedupe_words_by_runes(["TRUTH", "TRVTH", "QUESTION", "CWESTIAN", "SACRED", "ZACRED"])
        self.assertEqual(deduped, ["TRUTH", "QUESTION", "SACRED"])

    def test_import_al_kindi_does_not_build_lexicon_eagerly(self):
        import subprocess
        import sys
        import os

        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        code = (
            "import ciphers.lexicon as lx, ciphers.al_kindi as ak; "
            "assert not lx.LEXICON_INDEX._built, 'FastLexiconIndex built eagerly at import!'; "
            "assert ak.kl_divergence_english('THE QUICK BROWN FOX') >= 0.0; "
            "print('OK')"
        )
        proc = subprocess.run([sys.executable, "-c", code], cwd=repo_root, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("OK", proc.stdout)


if __name__ == "__main__":
    unittest.main()
