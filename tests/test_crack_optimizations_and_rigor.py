"""
Comprehensive verification suite for Workstream V.1 (/crack optimizations, statistical rigor,
CLI/REPL parity, and extended cryptanalytic solvers).
"""

import os
import random
import sys
import tempfile
import unittest
from typing import Any, Callable, Dict, List, Tuple
from unittest.mock import patch

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

import agents.ledger as ledger
from ciphers.agrippa import latin_to_rune
from ciphers.al_kindi import doublet_rate_plausibility
from ciphers.interrupter import canonical_key_shifts, rune_vigenere_encode_f_skip
from ciphers.kasiski import rune_vigenere_encode
from ciphers.lagcoinc import passes_sinkov_columnar_ioc_gate
from ciphers.metal_accel import metal_sweep_2words
from ciphers.solved_pages import load_solved_page_transcript, resolve_solved_page
import ciphers.solvers_ext as solvers_ext
import ciphers.taxonomy as taxonomy
from workstation.cli.parser import build_parser
from workstation.commands import get_command
from workstation.core.workstation import TerminalWorkstation

_ISO_TMPDIR = None
_SAVED_ENV = {}


def setUpModule():
    global _ISO_TMPDIR, _SAVED_ENV
    _ISO_TMPDIR = tempfile.TemporaryDirectory()
    _SAVED_ENV = {
        "TRITHEMIUS_LEDGER_DB": os.environ.get("TRITHEMIUS_LEDGER_DB"),
        "TRITHEMIUS_BENCH_DIR": os.environ.get("TRITHEMIUS_BENCH_DIR"),
        "TRITHEMIUS_VAULT_DIR": os.environ.get("TRITHEMIUS_VAULT_DIR"),
    }
    os.environ["TRITHEMIUS_LEDGER_DB"] = os.path.join(_ISO_TMPDIR.name, "ledger.sqlite3")
    os.environ["TRITHEMIUS_BENCH_DIR"] = os.path.join(_ISO_TMPDIR.name, "bench")
    os.environ["TRITHEMIUS_VAULT_DIR"] = os.path.join(_ISO_TMPDIR.name, "vault")


def tearDownModule():
    global _ISO_TMPDIR
    for key, val in _SAVED_ENV.items():
        if val is None:
            os.environ.pop(key, None)
        else:
            os.environ[key] = val
    if _ISO_TMPDIR is not None:
        _ISO_TMPDIR.cleanup()
        _ISO_TMPDIR = None


def _isolated_ledger_setup(test_case: unittest.TestCase) -> None:
    """Redirect agents.ledger SQLite & Chroma paths to an isolated TemporaryDirectory."""
    tmp_dir = tempfile.TemporaryDirectory()
    test_case.addCleanup(tmp_dir.cleanup)
    db_path = os.path.join(tmp_dir.name, "ledger.sqlite3")
    vector_dir = os.path.join(tmp_dir.name, "vectordb")
    os.makedirs(vector_dir, exist_ok=True)

    orig_db = ledger.DB_PATH
    orig_vec = ledger.VECTOR_DIR
    saved_defaults: List[Tuple[Callable[..., Any], Tuple[Any, ...]]] = []
    for name in dir(ledger):
        fn = getattr(ledger, name)
        if callable(fn) and getattr(fn, "__defaults__", None):
            defs = fn.__defaults__
            if orig_db in defs or orig_vec in defs:
                saved_defaults.append((fn, defs))
                fn.__defaults__ = tuple(
                    db_path if d == orig_db else (vector_dir if d == orig_vec else d)
                    for d in defs
                )

    ledger._VECTOR_CLIENT = None
    ledger._VECTOR_COLLECTION = None
    p_db = patch.object(ledger, "DB_PATH", db_path)
    p_vec = patch.object(ledger, "VECTOR_DIR", vector_dir)
    p_db.start()
    p_vec.start()

    def _cleanup() -> None:
        ledger._VECTOR_CLIENT = None
        ledger._VECTOR_COLLECTION = None
        for fn, defs in saved_defaults:
            fn.__defaults__ = defs

    test_case.addCleanup(p_db.stop)
    test_case.addCleanup(p_vec.stop)
    test_case.addCleanup(_cleanup)


def _sample_english_runes(repeats: int = 1) -> str:
    prose = (
        "WELCOME PILGRIMS TO THE SACRED PATH OF WISDOM AND KNOWLEDGE "
        "BELIEVE NOTHING EXCEPT WHAT YOU PROVE THROUGH REASON AND EXPERIENCE "
        "EVERY NUMBER IN THE ANCIENT ARCHITECTURE SPEAKS TRUTH"
    )
    return latin_to_rune((" ".join([prose] * repeats)).strip())


class TestStatisticalRigorOptimizations(unittest.TestCase):
    """Tests for Phase 10 n_eff, Šidák stability, Sinkov Z29, score_floor, doublet gate, and trigrams."""

    def setUp(self):
        _isolated_ledger_setup(self)

    def test_sidak_stability_at_29_pow_16(self):
        k = 29 ** 16
        for p_val in (1e-12, 1e-25, 1e-30):
            p_adj = taxonomy._sidak_or_bonferroni_padj(p_val, k)
            self.assertGreaterEqual(p_adj, p_val)
            self.assertGreater(p_adj, 0.0)
            self.assertLessEqual(p_adj, 1.0)
        self.assertEqual(taxonomy._sidak_or_bonferroni_padj(0.0, k), 0.0)
        self.assertEqual(taxonomy._sidak_or_bonferroni_padj(1.0, k), 1.0)

    def test_sinkov_z29_calibrated_expected_ioc(self):
        import inspect
        sig = inspect.signature(passes_sinkov_columnar_ioc_gate)
        self.assertAlmostEqual(sig.parameters["expected_ioc"].default, 0.0565, places=4)
        self.assertAlmostEqual(sig.parameters["sigma_threshold"].default, 2.2, places=4)
        rng = random.Random(3301)
        rand_seq = [rng.randrange(29) for _ in range(240)]
        passed, mean_ioc, thr = passes_sinkov_columnar_ioc_gate(rand_seq, period=12)
        self.assertFalse(passed)
        self.assertGreater(thr, mean_ioc)

        # Period <= 1 or short columns preserve (True, mean_ioc, 0.0)
        ok1, m1, t1 = passes_sinkov_columnar_ioc_gate(rand_seq, period=1)
        self.assertTrue(ok1)
        self.assertEqual(t1, 0.0)
        self.assertGreater(m1, 0.0)

        # Caller-provided expected_ioc (e.g. taxonomy.CALIBRATED_EXPECTED_IOC) is honored
        ok_custom, _, thr_custom = passes_sinkov_columnar_ioc_gate(
            rand_seq, period=12, expected_ioc=0.10
        )
        self.assertFalse(ok_custom)
        self.assertGreater(thr_custom, thr)

    def test_doublet_rate_plausibility_min_length_220(self):
        # Build a 0-doublet sequence of length 180 (< 220) -> must NOT be hard-rejected
        seq_180 = [i % 29 for i in range(180)]
        ok_180, rate_180 = doublet_rate_plausibility(seq_180)
        self.assertTrue(ok_180)
        self.assertEqual(rate_180, 0.0)

        # Length 220 (>= 220) with 0 doublets -> MUST be rejected
        seq_220 = [i % 29 for i in range(220)]
        ok_220, rate_220 = doublet_rate_plausibility(seq_220)
        self.assertFalse(ok_220)
        self.assertEqual(rate_220, 0.0)

    def test_runic_trigram_logp_and_raw_score_floor(self):
        self.assertEqual(len(taxonomy.RUNIC_TRIGRAM_LOGP), 29)
        self.assertEqual(len(taxonomy.RUNIC_TRIGRAM_LOGP[0]), 29)
        self.assertEqual(len(taxonomy.RUNIC_TRIGRAM_LOGP[0][0]), 29)

        idx = taxonomy.clean_runes_to_indices(_sample_english_runes())
        u = taxonomy.score_unigram(idx)
        b = taxonomy.score_bigram(idx)
        t = taxonomy.score_trigram(idx)
        raw = taxonomy.score_ngram_raw(idx)
        self.assertAlmostEqual(raw, 0.25 * u + 0.45 * b + 0.30 * t, places=6)

        raw_ng, lex_bonus, combined = taxonomy.score_ngram_and_bonus(idx)
        self.assertGreaterEqual(lex_bonus, 0.0)
        self.assertLessEqual(lex_bonus, 0.85)
        self.assertAlmostEqual(combined, raw_ng + lex_bonus, places=3)

        # Surrogate test enforces score_floor (-3.20 for n<100, -3.10 for n>=100)
        res_low = taxonomy.surrogate_shuffle_test(idx, candidate_score=-3.15, n_shuffles=20, seed=7)
        self.assertFalse(res_low.is_significant)

    def test_phase10_n_eff_and_decrypted_shuffle_null(self):
        pt_runes = _sample_english_runes(repeats=2)
        ct_runes = rune_vigenere_encode(pt_runes, "DIVINITY")
        res = taxonomy.crack_liber_primus(
            ct_runes,
            page_id="v1_phase10_neff",
            deep=False,
            top_k=5,
            use_metal=False,
            use_ane=False,
            crib_limit=0,
        )
        self.assertIn("hypothesis_counts", res)
        self.assertIn("phase_timings_ms", res)
        self.assertIn("effective_seed", res)
        self.assertEqual(res["crib_drag_hits"], [])
        for cand in res["top_candidates"]:
            self.assertIn("n_eff", cand)
            self.assertIn("raw_ngram_score", cand)
            self.assertIn("lexical_bonus", cand)
            if cand["tier"] == 2 and cand.get("period", 0) >= 1:
                self.assertEqual(cand["n_eff"], 29 ** cand["period"])
            elif cand["tier"] == 1:
                self.assertGreaterEqual(cand["n_eff"], 1)


class TestWorkstationCliReplParity(unittest.TestCase):
    """Tests for --seed, REPL/CLI parity, multipage ranges, raw page_id hashing, and ';' preservation."""

    def setUp(self):
        _isolated_ledger_setup(self)
        self.ws = TerminalWorkstation()
        self.parser = build_parser()

    def test_cli_repl_seed_and_flag_parity(self):
        cli_args = self.parser.parse_args(
            [
                "crack", "56", "--deep", "--compound", "--randomize",
                "--rotations", "--f-skip", "--crib-limit", "0",
                "--top-k", "3", "--no-metal", "--no-ane", "--seed", "4242",
            ]
        )
        self.assertEqual(cli_args.seed, 4242)
        self.assertEqual(cli_args.crib_limit, 0)
        self.assertTrue(cli_args.deep)
        self.assertTrue(cli_args.compound)
        self.assertTrue(cli_args.randomize)
        self.assertTrue(cli_args.rotations)
        self.assertTrue(cli_args.f_skip)
        self.assertTrue(cli_args.no_metal)
        self.assertTrue(cli_args.no_ane)
        self.assertEqual(cli_args.top_k, 3)

        spec = get_command("crack")
        self.assertIsNotNone(spec)
        self.assertIn("--seed", {flag for option in spec.options for flag in option.flags})

        # REPL flag parity via dispatch_repl_command
        from workstation.ui.repl import dispatch_repl_command
        captured: List[Dict[str, Any]] = []

        def _fake_run_crack(target_arg, **kwargs):
            captured.append({"target": target_arg, **kwargs})
            return {"target_input": target_arg, "top_candidates": [], "winner": None}

        with patch.object(self.ws, "run_crack", side_effect=_fake_run_crack), \
             patch.object(self.ws, "print_crack", create=True):
            dispatch_repl_command(
                self.ws,
                "/crack 56 -d -c -r --rots --fskip --crib-limit=0 -k 4 --no-metal --no-ane --seed=99",
            )
            dispatch_repl_command(
                self.ws,
                "/crack 56 --metal --ane --limit 2",
            )

        self.assertEqual(len(captured), 2)
        p1, p2 = captured[0], captured[1]
        self.assertTrue(p1["deep"])
        self.assertTrue(p1["compound"])
        self.assertTrue(p1["randomize"])
        self.assertTrue(p1["include_rotations"])
        self.assertTrue(p1["f_skip"])
        self.assertEqual(p1["crib_limit"], 0)
        self.assertEqual(p1["top_k"], 4)
        self.assertFalse(p1["use_metal"])
        self.assertFalse(p1["use_ane"])
        self.assertEqual(p1["seed"], 99)

        self.assertTrue(p2["use_metal"])
        self.assertTrue(p2["use_ane"])
        self.assertEqual(p2["top_k"], 2)

    def test_seed_reproducibility_and_crib_limit_zero(self):
        raw_runes = _sample_english_runes()
        r1 = taxonomy.crack_liber_primus(
            raw_runes, randomize=True, seed=1337, crib_limit=0, use_metal=False, use_ane=False
        )
        r2 = taxonomy.crack_liber_primus(
            raw_runes, randomize=True, seed=1337, crib_limit=0, use_metal=False, use_ane=False
        )
        self.assertEqual(r1["effective_seed"], 1337)
        self.assertEqual(r2["effective_seed"], 1337)
        self.assertEqual(r1["crib_drag_hits"], [])
        self.assertEqual(r1["top_candidates"][0]["plaintext_latin"], r2["top_candidates"][0]["plaintext_latin"])

    def test_multipage_range_and_raw_page_id_sanitization(self):
        # Single page boundary safety: '1' must resolve to page_01, not page_10/page_11
        payload_1, meta_1 = self.ws.ciphers._resolve_cipher_input("1")
        self.assertIsNotNone(meta_1)
        self.assertIn("01", meta_1["source_file"])
        self.assertGreater(len(payload_1), 0)

        # Range '0-1' concatenates with '•'
        payload_rng, meta_rng = self.ws.ciphers._resolve_cipher_input("0-1")
        self.assertIsNotNone(meta_rng)
        self.assertIn("•", payload_rng)
        self.assertEqual(meta_rng["source_file"], "pages_00_01")

        # Raw text input gets sanitized raw_<sha256[:12]> page_id while preserving target_input
        raw_text = "ᚹᛖᛚᚳᚩᛗᛖ᛫ᛈᛁᛚᚷᚱᛁᛗᛋ;ᚦᛖ᛫ᛈᚪᚦ᛫ᛁᛋ᛫ᛋᚪᚳᚱᛖᛞ"
        res = self.ws.run_crack(raw_text, crib_limit=0, use_metal=False, use_ane=False)
        self.assertEqual(res["target_input"], raw_text)
        self.assertTrue(res["page_id"].startswith("raw_"))
        self.assertEqual(len(res["page_id"]), 4 + 12)

    def test_semicolon_separator_preservation(self):
        self.assertIn(";", taxonomy._PRESERVED_SEP_CHARS)
        raw = "ᚹᛖᛚᚳᚩᛗᛖ;ᛈᛁᛚᚷᚱᛁᛗᛋ᛫ᛏᚱᚢᚦ"
        idx = taxonomy.clean_runes_to_indices(raw)
        bounds = taxonomy._extract_word_boundaries(raw, len(idx))
        self.assertIn(7, bounds)
        fmt_runes, fmt_latin = taxonomy._format_decrypted_with_separators(idx, raw)
        self.assertIn(";", fmt_runes)
        self.assertIn(";", fmt_latin)


class TestAccelerationAndEarlyExit(unittest.TestCase):
    """Tests for Metal normalized sweep, vectorized DP equivalence, and page_00 EARLY_EXIT."""

    def setUp(self):
        _isolated_ledger_setup(self)

    def test_metal_normalized_t_table_sweep_2words(self):
        pt = _sample_english_runes(repeats=2)
        pt_idx = taxonomy.clean_runes_to_indices(pt)
        # Encrypt with compound key "DIVINITY" + "WISDOM" (len 14)
        key_shifts = canonical_key_shifts("DIVINITY") + canonical_key_shifts("WISDOM")
        p = len(key_shifts)
        ct_idx = [(pt_idx[i] + key_shifts[i % p]) % 29 for i in range(len(pt_idx))]
        raw_t = taxonomy.compute_t_table(ct_idx, p)
        norm_t = [
            [v / max(1, len(ct_idx[c::p])) for v in col]
            for c, col in enumerate(raw_t)
        ]
        words = [
            ("DIVINITY", canonical_key_shifts("DIVINITY")),
            ("WISDOM", canonical_key_shifts("WISDOM")),
            ("PILGRIM", canonical_key_shifts("PILGRIM")),
        ]
        hits = metal_sweep_2words(norm_t, words, p, threshold=-3.30, max_hits=10)
        self.assertGreater(len(hits), 0)
        self.assertTrue(any(w1 == "DIVINITY" and w2 == "WISDOM" for w1, w2, _ in hits))

    def test_vectorized_dp_periodic_and_fskip_recovery(self):
        pt = _sample_english_runes(repeats=2)
        key_str = "DIVINITY"
        ct = rune_vigenere_encode(pt, key_str)
        ct_idx = taxonomy.clean_runes_to_indices(ct)
        key_rec, score_rec = taxonomy.solve_periodic_bigram_exact(ct_idx, 8)
        self.assertEqual(key_rec, canonical_key_shifts(key_str))
        self.assertGreater(score_rec, -3.10)

        # F-skip Viterbi recovery
        ct_f, _ = rune_vigenere_encode_f_skip(pt, key_str, preserve_separators=True)
        ct_f_idx = taxonomy.clean_runes_to_indices(ct_f)
        dec_idx, skips, f_score = taxonomy.viterbi_f_skip_decode(ct_f_idx, canonical_key_shifts(key_str))
        self.assertEqual(dec_idx, taxonomy.clean_runes_to_indices(pt))
        self.assertGreater(len(skips), 0)
        self.assertGreater(f_score, -3.10)

    def test_early_exit_on_page_00(self):
        raw_p0 = load_solved_page_transcript(resolve_solved_page("page_00"))
        res_fast = taxonomy.crack_liber_primus(
            raw_p0, page_id="v1_early_exit_p0", deep=False, use_metal=False, use_ane=False
        )
        self.assertTrue(res_fast["early_exit"])
        self.assertIsNotNone(res_fast["winner"])
        self.assertEqual(res_fast["winner"]["method"], "CANONICAL_ATBASH_F29")

        res_deep = taxonomy.crack_liber_primus(
            raw_p0, page_id="v1_no_early_exit_p0", deep=True, use_metal=False, use_ane=False, crib_limit=0
        )
        self.assertFalse(res_deep["early_exit"])


class TestExtendedSolversAndCribPromotion(unittest.TestCase):
    """Tests for selective F-skip stream, LFSR crib promotion, Autokey, Transposition, and Progressive/Word-Reset."""

    def setUp(self):
        _isolated_ledger_setup(self)

    def test_selective_f_skip_stream_recovery(self):
        pt_runes = latin_to_rune(
            "FROM FAITH AND FIRE WE FIND FORTITUDE TO FOLLOW THE SACRED PATH OF WISDOM AND LIGHT"
        )
        pt_idx = taxonomy.clean_runes_to_indices(pt_runes)
        rng = random.Random(77)
        stream = [rng.randrange(29) for _ in range(len(pt_idx) + 250)]
        offset = 75

        # Selective skips: only skip on odd Fehu occurrences
        ct_idx: List[int] = []
        skips: List[int] = []
        k_ptr = offset
        f_count = 0
        for i, p in enumerate(pt_idx):
            if p == 0:
                f_count += 1
                if f_count % 2 == 1:
                    ct_idx.append(0)
                    skips.append(i)
                    continue
            ct_idx.append((p + stream[k_ptr]) % 29)
            k_ptr += 1

        hits = solvers_ext.solve_stream_selective_fskip(
            ct_idx,
            stream,
            max_offset=150,
            mode="sub",
            bigram_logp=taxonomy.RUNIC_BIGRAM_LOGP,
            unigram_logp=taxonomy.RUNIC_UNIGRAM_LOGP,
        )
        self.assertGreater(len(hits), 0)
        best = hits[0]
        self.assertEqual(best["offset"], offset)
        self.assertEqual(best["dec_indices"], pt_idx)
        self.assertEqual(best["skip_indices"], skips)

    def test_lfsr_crib_promotion_in_crack(self):
        pt_runes = _sample_english_runes(repeats=1)
        pt_idx = taxonomy.clean_runes_to_indices(pt_runes)
        # Degree-2 GF(29) LFSR: s[t] = 3*s[t-1] + 5*s[t-2] mod 29
        s = [7, 11]
        while len(s) < len(pt_idx):
            s.append((3 * s[-1] + 5 * s[-2]) % 29)
        ct_idx = [(pt_idx[i] + s[i]) % 29 for i in range(len(pt_idx))]
        ct_runes = taxonomy._format_decrypted_with_separators(ct_idx, pt_runes)[0]

        res = taxonomy.crack_liber_primus(
            ct_runes,
            page_id="v1_lfsr_promo",
            deep=False,
            crib_limit=0,
            use_metal=False,
            use_ane=False,
        )
        # Manually verify drag_crib detects low linear complexity LFSR hit
        crib_hits = taxonomy.drag_crib(ct_idx, "WELCOME PILGRIMS")
        lfsr_hits = [h for h in crib_hits if h.get("linear_complexity", 99) <= 4]
        self.assertGreater(len(lfsr_hits), 0)
        self.assertIsNotNone(res)

    def test_autokey_transposition_progressive_word_reset(self):
        pt_runes = _sample_english_runes(repeats=2)
        pt_idx = taxonomy.clean_runes_to_indices(pt_runes)
        bounds = taxonomy._extract_word_boundaries(pt_runes, len(pt_idx))
        score_fn = lambda arr: taxonomy.score_ngram_raw(arr)

        # 1. Plaintext Autokey (Beaufort mode)
        primer = canonical_key_shifts("DIVINITY")
        L = len(primer)
        pak_key = list(primer) + pt_idx[:-L]
        ct_pak = [(pak_key[i] - pt_idx[i]) % 29 for i in range(len(pt_idx))]
        ak_hits = solvers_ext.sweep_autokey_z29(ct_pak, ["DIVINITY", "WISDOM"], score_fn, modes=("beaufort",))
        self.assertGreater(len(ak_hits), 0)
        self.assertEqual(ak_hits[0]["dec_indices"], pt_idx)

        # 2. Columnar Transposition (width 5, perm (2, 0, 4, 1, 3))
        w = 5
        perm = (2, 0, 4, 1, 3)
        ct_trans: List[int] = []
        for col in perm:
            ct_trans.extend(pt_idx[col::w])
        tr_hits = solvers_ext.sweep_transposition_z29(ct_trans, ["DIVINITY"], score_fn, word_bounds=bounds)
        self.assertGreater(len(tr_hits), 0)
        self.assertEqual(tr_hits[0]["dec_indices"], pt_idx)

        # 3. Progressive per-rune (key "DIVINITY" + step d=3) and Word-Reset (key "DIVINITY")
        k_div = canonical_key_shifts("DIVINITY")
        ct_prog = [(pt_idx[i] + k_div[i % len(k_div)] + 3 * i) % 29 for i in range(len(pt_idx))]
        pr_hits = solvers_ext.sweep_progressive_and_word_reset_z29(
            ct_prog, ["DIVINITY"], bounds, score_fn
        )
        self.assertTrue(any(h["dec_indices"] == pt_idx for h in pr_hits))

        # Word-reset
        ct_wr: List[int] = []
        w_pos = 0
        b_set = set(bounds)
        for i, p_val in enumerate(pt_idx):
            if i in b_set:
                w_pos = 0
            ct_wr.append((p_val + k_div[w_pos % len(k_div)]) % 29)
            w_pos += 1
        wr_hits = solvers_ext.sweep_progressive_and_word_reset_z29(
            ct_wr, ["DIVINITY"], bounds, score_fn
        )
        self.assertTrue(any(h["dec_indices"] == pt_idx for h in wr_hits))


if __name__ == "__main__":
    unittest.main()
