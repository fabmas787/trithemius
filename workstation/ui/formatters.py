"""
Formatters & Terminal Presentation — Pure-Python ConsoleRenderer.
Encapsulates all ANSI styling, tables, banners, and telemetry displays.
Zero external dependencies.
"""

import textwrap
from typing import Optional, Dict, List, Any

from ciphers.agrippa import decode_runes, is_prime, to_wiki_reading
from ciphers.running_key import GATEKEEPER_THRESHOLD
from ciphers.opsec import CICADA_KEY_ID

from workstation.commands import COMMAND_SPECS, CommandSpec, build_command_docs, get_command


def _commands_by_category() -> Dict[str, List[CommandSpec]]:
    categories: Dict[str, List[CommandSpec]] = {}
    for spec in COMMAND_SPECS:
        categories.setdefault(spec.category, []).append(spec)
    return categories


class ConsoleRenderer:
    """Console UI formatter rendering deterministic cryptographic and telemetry presentations."""

    def __init__(self, stream: Optional[Any] = None):
        self.stream = stream
        if self.stream is not None:
            from contextlib import redirect_stdout
            for attr in dir(self):
                if attr.startswith("print_") and callable(getattr(self, attr)):
                    orig_method = getattr(self, attr)
                    def _make_wrapped(m):
                        def wrapped(*args, **kwargs):
                            with redirect_stdout(self.stream):
                                return m(*args, **kwargs)
                        return wrapped
                    setattr(self, attr, _make_wrapped(orig_method))

    COMMAND_DOCS = build_command_docs()

    def print_gematria(self, data: dict):
        print("\n+--- [GEMATRIA PRIMUS ARITHMETIC] -----------------------------------------")
        if data.get("source_file"):
            print(f"| Source File:     {data['source_file']} ({data.get('extraction_mode', '')})")
            if data.get("rune_count"):
                print(f"| Extracted Runes: {data['rune_count']}")
        print(f"| Input Text:      {data['input']}")
        print(f"| Futhorc Runes:   {data['runes']}")
        print(f"| Decoded Latin:   {data['decoded_latin']}")
        print(f"| Prime Sum:       {data['prime_sum']} (Euler Totient phi: {data['totient']}, Is Prime: {data['is_prime']})")
        print(f"| Prime Factors:   {data['prime_factors']}")
        print(f"| Atbash Runes:    {data['atbash_runes']}")
        print(f"| Atbash Latin:    {data['atbash_latin']}")
        if data['word_sums']:
            print("| Word Breakdown:")
            for word, w_sum in data['word_sums']:
                w_latin = decode_runes(word)
                w_prime = is_prime(w_sum)
                print(f"|   {word} ({w_latin}) -> Prime Sum: {w_sum} (Prime: {w_prime})")
        print("+--------------------------------------------------------------------------\n")


    def print_atbash(self, data: dict):
        m = data["metrics"]
        print("\n+--- [ATBASH REFLECTION (F_29)] -------------------------------------------")
        if data.get("source_file"):
            print(f"| Source File:     {data['source_file']} ({data.get('extraction_mode', '')})")
            if data.get("rune_count"):
                print(f"| Extracted Runes: {data['rune_count']}")
        print(f"| Method:          {data['method']}")
        if "\n" in data["result_runes"]:
            print("| Result Runes:")
            for line in data["result_runes"].splitlines():
                print(f"|   {line}")
        else:
            print(f"| Result Runes:    {data['result_runes']}")
        if "\n" in data["decoded_latin"]:
            print("| Decoded Latin:")
            for line in data["decoded_latin"].splitlines():
                print(f"|   {line}")
        else:
            print(f"| Decoded Latin:   {data['decoded_latin']}")
        print(f"| Index of Coinc:  {data['ioc']}")
        print(f"| Chi-Squared:     {m.get('chi_squared', 'N/A')} (English < 180)")
        print(f"| Ngram Score:     {m.get('ngram_score', 'N/A')} (0.0 to 1.0)")
        print(f"| English Words:   {m.get('word_ratio', 'N/A')} ({m.get('word_ratio', 0)*100:.1f}%)")
        print(f"| Gatekeeper:      [{m.get('verdict', 'UNKNOWN')}]")
        print("+--------------------------------------------------------------------------\n")


    def print_vigenere(self, data: dict):
        m = data["metrics"]
        print("\n+--- [VIGENERE CRYPTANALYSIS] ---------------------------------------------")
        if data.get("source_file"):
            print(f"| Source File:     {data['source_file']} ({data.get('extraction_mode', '')})")
            if data.get("rune_count"):
                print(f"| Extracted Runes: {data['rune_count']}")
        print(f"| Operation:       {data['mode']} via {data['alphabet']}")
        print(f"| Key:             {data['key']}")
        f_info = "ENABLED" if data.get("f_skip") or data.get("skip_indices") else "DISABLED"
        if data.get("skip_indices"):
            f_info += f" (Positions: {data['skip_indices']})"
        print(f"| Fehu (F) Skip:   {f_info}")
        if "\n" in data["result"]:
            print("| Result:")
            for line in data["result"].splitlines():
                print(f"|   {line}")
        else:
            print(f"| Result:          {data['result']}")
        if data["result"] != data["decoded_latin"]:
            if "\n" in data["decoded_latin"]:
                print("| Decoded Latin:")
                for line in data["decoded_latin"].splitlines():
                    print(f"|   {line}")
            else:
                print(f"| Decoded Latin:   {data['decoded_latin']}")
        print(f"| Index of Coinc:  {data['ioc']}")
        print(f"| Chi-Squared:     {m.get('chi_squared', 'N/A')} (English < 180)")
        print(f"| Ngram Score:     {m.get('ngram_score', 'N/A')} (0.0 to 1.0)")
        print(f"| English Words:   {m.get('word_ratio', 'N/A')} ({m.get('word_ratio', 0)*100:.1f}%)")
        print(f"| Gatekeeper:      [{m.get('verdict', 'UNKNOWN')}]")
        print("+--------------------------------------------------------------------------\n")


    def print_totient_stream(self, data: dict):
        m = data["metrics"]
        print("\n+--- [PRIME TOTIENT STREAM CIPHER] ---------------------------------------")
        if data.get("source_file"):
            print(f"| Source File:     {data['source_file']} ({data.get('extraction_mode', '')})")
            if data.get("rune_count"):
                print(f"| Extracted Runes: {data['rune_count']}")
        print(f"| Operation:       {data['mode']} (Keystream: phi(p_i) = p_i - 1 mod 29)")
        print(f"| Prime Offset:    {data['offset']}")
        f_info = "ENABLED" if data.get("f_skip") or data.get("skip_indices") else "DISABLED"
        if data.get("skip_indices"):
            f_info += f" (Positions: {data['skip_indices']})"
        print(f"| Fehu (F) Skip:   {f_info}")
        if "\n" in data["result_runes"]:
            print("| Result Runes:")
            for line in data["result_runes"].splitlines():
                print(f"|   {line}")
        else:
            print(f"| Result Runes:    {data['result_runes']}")
        if "\n" in data["decoded_latin"]:
            print("| Decoded Latin:")
            for line in data["decoded_latin"].splitlines():
                print(f"|   {line}")
        else:
            print(f"| Decoded Latin:   {data['decoded_latin']}")
        print(f"| Index of Coinc:  {data['ioc']}")
        print(f"| Chi-Squared:     {m.get('chi_squared', 'N/A')} (English < 180)")
        print(f"| Ngram Score:     {m.get('ngram_score', 'N/A')} (0.0 to 1.0)")
        print(f"| English Words:   {m.get('word_ratio', 'N/A')} ({m.get('word_ratio', 0)*100:.1f}%)")
        print(f"| Gatekeeper:      [{m.get('verdict', 'UNKNOWN')}]")
        print("+--------------------------------------------------------------------------\n")


    def print_solve(self, data: dict):
        if "results" in data:
            # Batch verification report
            print("\n+--- [CANONICAL SOLVED PAGES VERIFICATION SUITE] -------------------------")
            print(f"| Total Pages Tested: {data['total']} | Verified: {data['verified']} | Failed: {data['failed']}")
            print("|\n| Status  Page ID            Image           Method")
            for pid, res in data["results"].items():
                status = "[PASS]" if res["verified"] else "[FAIL]"
                print(f"| {status:<6s}  {pid:<18s} {res['original_image']:<15s} {res['method']}")
            print("|\n+--------------------------------------------------------------------------")
            overall = "ALL 9 PAGES VERIFIED (100% REPRODUCED)" if data["all_passed"] else f"{data['verified']}/{data['total']} VERIFIED"
            print(f"| Verification Result: {overall}")
            print("+--------------------------------------------------------------------------\n")
        else:
            # Single page report
            status = "[PASS]" if data.get("verified") else "[FAIL]"
            print(f"\n+--- [CANONICAL SOLVED PAGE: {data['title'].upper()}] -------------------------")
            print(f"| ID:              {data['id']}")
            print(f"| Original Image:  {data['original_image']}")
            print(f"| Chunks:          {data['chunks']}")
            print(f"| Method:          {data['method']}")
            print(f"| Description:     {data['method_description']}")
            if data.get("key"):
                print(f"| Key:             {data['key']}")
            if data.get("skip_indices"):
                print(f"| Fehu Skip Ptr:   {data['skip_indices']}")
            print(f"| Rune Count:      {data['rune_count']}")
            print(f"| Verification:    {status}")
            if data.get("matched_fragments"):
                print(f"| Matched Phrases: {len(data['matched_fragments'])}/{len(data['matched_fragments']) + len(data.get('missing_fragments', []))}")
            latin_preview = data.get("plaintext_latin", "").strip()
            if latin_preview:
                print("|\n| Decrypted Latin Plaintext Preview:")
                lines = latin_preview.splitlines()
                for line in lines[:8]:
                    print(f"|   {line}")
                if len(lines) > 8:
                    print(f"|   ... ({len(lines) - 8} more lines)")
                wiki_preview = data.get("plaintext_latin_wiki") or to_wiki_reading(latin_preview)
                if wiki_preview.strip() != latin_preview:
                    print("|\n| Wiki Orthography Reading (rune ᛡ as IO; e.g. INSTRUCTIAN -> INSTRUCTION):")
                    wiki_lines = wiki_preview.splitlines()
                    for wline in wiki_lines[:8]:
                        print(f"| {wline}")
                    if len(wiki_lines) > 8:
                        print(f"|   ... ({len(wiki_lines) - 8} more lines)")
            print("+--------------------------------------------------------------------------\n")


    def print_crack(self, data: dict):
        diag_tool = data.get("diagnostic_tool")
        if diag_tool:
            diag_status = data.get("diagnostic_status", "unknown")
            diag_id = data.get("diag_id")
            summary = data.get("diagnostic_summary") or {}
            print(f"\n+--- [LIBER PRIMUS DIAGNOSTIC: {str(diag_tool).upper()}] -----------------------")
            print(f"| Target Input:    {str(data.get('target_input', ''))[:55]}")
            print(f"| Status:          {diag_status} (diag_id={diag_id})")
            if isinstance(summary, dict):
                if summary.get("error"):
                    print(f"| Error:           {summary['error']}")
                for key in ("rank", "monomials", "keys_audited", "steps_used", "prime", "curves_tested", "best_score"):
                    if key in summary and summary[key] is not None:
                        print(f"| {key:<16} {summary[key]}")
                if summary.get("univariate_polys"):
                    print(f"| univariate_polys: {summary['univariate_polys']}")
                if summary.get("findings"):
                    print(f"| findings ({len(summary['findings'])}): {summary['findings'][:3]}")
                if summary.get("batch_gcd_factors"):
                    print(f"| batch_gcd:       {len(summary['batch_gcd_factors'])} shared factors")
                if summary.get("top_candidates"):
                    print("| top_candidates:")
                    for idx, cand in enumerate(summary["top_candidates"][:3], 1):
                        print(f"|   {idx}. [{cand.get('score', 0):+.4f}] {cand.get('coord')}/{cand.get('mode')} curve={cand.get('curve')} -> {cand.get('plaintext_latin', '')[:44]}")
            print("+--------------------------------------------------------------------------\n")
            return

        triage = data.get("triage", {})
        print("\n+--- [LIBER PRIMUS CRYPTANALYTIC SOLVER] ----------------------------------")
        if data.get("source_file"):
            print(f"| Source File:     {data['source_file']} ({data.get('extraction_mode', '')})")
            print(f"| Target Runes:    {data.get('rune_count', 0)}")
        else:
            print(f"| Target Input:    {data.get('target_input', '')[:45]}")
            print(f"| Target Runes:    {data.get('rune_count', 0)}")
        print(f"| Triage Status:   {triage.get('classification', 'N/A')} (Kappa: {triage.get('normalized_kappa', 0):.3f}, IC: {triage.get('ic', 0):.4f})")
        print(f"| Consensus Period: Top Period m = {data.get('top_period', 1)}")
        if data.get("unicity_status") == "UNDERDETERMINED":
            print("| Unicity:         UNDERDETERMINED")
        if data.get("interrupter_mode") and data.get("interrupter_mode") != "NONE":
            print(f"| Interrupter Mode: {data['interrupter_mode']}")

        candidates = data.get("top_candidates", [])
        if candidates:
            sort_note = "Z-Score Descending" if data.get("zlead") else "Calibrated GF(29) Fitness"
            print(f"|\n| TOP CANDIDATE DECRYPTIONS (Ranked by {sort_note}):")
            for idx, c in enumerate(candidates, 1):
                k_repr = str(c.get('key_latin') or c.get('stream', '') or "")
                score_str = f"Score: {c.get('score', 0):+.4f}"
                n_str = f" [ANE: {c.get('neural_score'):+.3f}]" if c.get("neural_score") is not None else ""
                acc_tag = f" [{c.get('accelerator')}]" if c.get("accelerator") else ""
                method_name = c.get("method", "UNKNOWN")

                single_line = f"| {idx}. [{score_str}]{n_str}{acc_tag} Method: {method_name} (Key: '{k_repr}')"
                if len(single_line) <= 75:
                    print(single_line)
                else:
                    print(f"| {idx}. [{score_str}]{n_str}{acc_tag} {method_name}")
                    if len(k_repr) > 56:
                        k_repr = k_repr[:53] + "..."
                    print(f"|    Key:     '{k_repr}'")

                preview = c.get("plaintext_latin", "").strip()
                if preview:
                    first_line = preview.splitlines()[0][:56]
                    print(f"|    Latin:   {first_line}...")
                    wiki_line = (c.get("plaintext_latin_wiki") or to_wiki_reading(preview)).strip()
                    if wiki_line and wiki_line != preview:
                        latin_lines = preview.splitlines()
                        wiki_lines = wiki_line.splitlines()
                        diff_line = next((w for w, l in zip(wiki_lines, latin_lines) if w != l), wiki_lines[-1])
                        print(f"| Wiki reading: {diff_line[:56]}...")
                sig = c.get("significance")
                if sig:
                    sig_str = "SIGNIFICANT" if sig.get("is_statistically_significant") else "BELOW_THRESHOLD"
                    print(f"|    Surrogate: Z-Score = {sig.get('z_score', 0):+.2f} (Null mean: {sig.get('null_mean', 0):.3f}, [{sig_str}])")

        cribs = data.get("crib_drag_hits", [])
        if cribs:
            print("|\n| CRIB DRAG MATCHES:")
            for h in cribs[:3]:
                match_desc = h.get("bank_match") or ("Lexicon Word" if h.get("is_lexicon_word") else f"Linear LC={h.get('linear_complexity')}")
                print(f"|    Pos {h.get('position'):3d}: Crib '{h.get('crib')}' -> Implied Key '{h.get('implied_key_runes')}' [{match_desc}]")

        rec_cnt = data.get("recorded_attempts_count", 0)
        tot_cnt = data.get("total_page_tested_words", 0)
        if rec_cnt or tot_cnt:
            page_id = data.get("page_id", "current target")
            print("|\n| SQLITE LEDGER TELEMETRY:")
            print(f"|    Attempts Recorded This Run: {rec_cnt}")
            print(f"|    Total Unique Words Tested on Page '{page_id}': {tot_cnt} (Deduplicated)")

        hw = data.get("hardware", {})
        if hw:
            metal_info = hw.get("metal_gpu", {})
            ane_info = hw.get("neural_engine", {})
            print("|\n| HARDWARE ACCELERATION TELEMETRY:")
            if metal_info.get("available"):
                print(f"|    Metal GPU:     {metal_info.get('device_name')} (UMA Zero-Copy, {metal_info.get('max_buffer_mb', 0):.0f} MB buffer)")
            else:
                print("|    Metal GPU:     Disabled / Multicore CPU Fallback")
            if ane_info.get("available"):
                print(f"|    Neural Engine: Active ({ane_info.get('cores', 16)}-Core ANE, {ane_info.get('tops_estimate', 0):.0f} TOPS via CoreML)")
            else:
                print("|    Neural Engine: Offline / CPU Heuristic")

        print("+--------------------------------------------------------------------------\n")


    def print_hardware(self, data: dict):
        if "error" in data:
            print(f"[!] Error inspecting hardware: {data['error']}\n")
            return
        print("\n+--- [APPLE SILICON HARDWARE ACCELERATION (M4 GPU & ANE)] -------------")
        mgpu = data.get("metal_gpu", {})
        ane = data.get("neural_engine", {})
        bm = data.get("benchmark", {})

        if mgpu.get("available"):
            print(f"| Metal Device:          {mgpu.get('device_name')}")
            print(f"| Unified Memory Buffer: {mgpu.get('max_buffer_mb', 0):.1f} MB")
            print("| Architecture:          Apple Silicon Unified Memory Architecture (UMA Zero-Copy)")
        else:
            print("| Metal Device:          Not Available (CPU Fallback)")

        if bm:
            print("|\n| GPU BENCHMARK (1,000,000 Key Combinations Sweep):")
            print(f"|    Evaluated Keys:     {bm.get('combinations_tested', 0):,}")
            print(f"|    Elapsed Time:       {bm.get('elapsed_seconds', 0):.4f} s")
            print(f"|    Throughput:         {bm.get('throughput_m_keys_per_sec', 0):.1f} Million keys/sec ({bm.get('combinations_per_second', 0):,.0f} ops/sec)")

        if ane.get("available"):
            print("|\n| APPLE NEURAL ENGINE (ANE):")
            print(f"|    Hardware Type:      {ane.get('hardware')}")
            print(f"|    Dedicated Cores:    {ane.get('cores')}")
            print(f"|    Compute Capacity:   {ane.get('tops_estimate', 0):.1f} TOPS")
            print(f"|    Execution Provider: {', '.join(ane.get('execution_providers', []))}")
            print("|    Neural Models:      Offline Local Cache Verified (Zero Network)")
        else:
            print("|\n| APPLE NEURAL ENGINE (ANE): Offline / CPU Fallback")
        print("+--------------------------------------------------------------------------\n")


    def print_ledger(self, data: dict):
        if "error" in data:
            print(f"[!] Error reading SQLite ledger: {data['error']}\n")
            return
        stats = data.get("stats", {})
        p = data.get("page") or "All Pages"
        print("\n+--- [CRYPTANALYTIC SQLITE LEDGER] ----------------------------------------")
        print(f"| Scope:               Page '{p}'")
        print(f"| Tested Words Count:  {stats.get('tested_words_count', 0)} unique words recorded")
        print(f"| Total Attempts:      {stats.get('total_attempts', 0)} cryptanalytic attempts stored")
        samples = stats.get("sample_words", [])
        if samples:
            print(f"| Sample Tested Words: {', '.join(samples[:8])}...")
        sim = data.get("similar_hypotheses", [])
        if sim:
            print("|\n| Matching Hypotheses in Ledger:")
            for h in sim:
                print(f"|    Word: '{h.get('word')}' | Method: {h.get('method')} | Match: {h.get('match_type', 'substring')} | Score: {h.get('score'):+.4f}")
        print("+--------------------------------------------------------------------------\n")


    def print_triage(self, data: dict):
        print("\n+--- [CRYPTANALYTIC STATISTICAL TRIAGE] -----------------------------------")
        if data.get("source_file"):
            print(f"| Source File:         {data['source_file']} ({data.get('extraction_mode', '')})")
        else:
            print(f"| Target:              {data.get('target_input', '')[:45]}")
        print(f"| Symbol Count:        {data.get('rune_count', 0)} runes")
        print(f"| Unigram IC:          {data.get('ic', 0):.5f} (Random Flat Noise = 0.03448)")
        print(f"| Normalized Kappa:    {data.get('normalized_kappa', 0):.4f} (Uniform = 1.0, English > 1.45)")
        print(f"| Bigram IC:           {data.get('bigram_ic', 0):.5f}")
        print(f"| Conditional Entropy: {data.get('conditional_entropy', 0):.4f} bits/rune")
        wl = data.get("word_lengths", {})
        if wl:
            top_lens = ", ".join(f"len {l}: {c}" for l, c in list(wl.items())[:6])
            print(f"| Word Lengths:        {top_lens}")
        print(f"| Cipher Diagnosis:    [{data.get('classification', 'UNKNOWN')}]")
        print(f"| Recommendation:      {data.get('recommendation', '')}")
        fals = data.get("falsification")
        if isinstance(fals, dict):
            pf = fals.get("playfair_parity") or {}
            qg = fals.get("quasigroup_slots") or {}
            ab = fals.get("absent_symbols") or {}
            print(f"| Playfair Parity:     {pf.get('verdict', 'n/a')} (compatible={pf.get('playfair_compatible')})")
            print(f"| Absent Symbols:      {ab.get('active_symbols', 29)}/29 active")
            print(f"| Quasigroup Slots:    {qg.get('verdict', 'n/a')} (doublets={qg.get('observed_doublets', 0)})")
        iso = data.get("isomorphs")
        if isinstance(iso, dict):
            print(f"| Pattern Isomorphs:   max_Z={iso.get('max_z_score', 0.0):+.3f} p_adj={iso.get('min_p_adj', 1.0):.6f} sig={iso.get('is_significant')}")
        print("+--------------------------------------------------------------------------\n")


    def print_period(self, data: dict):
        print("\n+--- [KEY LENGTH & PERIODOGRAM ESTIMATION] --------------------------------")
        if data.get("source_file"):
            print(f"| Source File:     {data['source_file']}")
        else:
            print(f"| Target:          {data.get('target_input', '')[:45]}")
        print(f"| Consensus Period: m = {data.get('top_period', 1)}")
        periods = data.get("periods", [])
        if periods:
            print("|\n| Period  Composite Score  Kasiski GCD  Comb Chi2  Column IoC")
            for m, score, meta in periods[:8]:
                print(f"| m = {m:<2d}    {score:<15.4f}  {meta.get('kasiski_score', 0):<11.3f}  {meta.get('diff_chi2', 0):<9.2f}  {meta.get('col_ioc', 0):.4f}")
        print("+--------------------------------------------------------------------------\n")


    def print_crib(self, data: dict):
        print("\n+--- [CRIB DRAGGING & ALGEBRAIC KEY ANALYSIS] ----------------------------")
        if data.get("source_file"):
            print(f"| Source File:     {data['source_file']}")
        print(f"| Crib Tested:     '{data.get('crib')}'")
        print(f"| Window Positions: {data.get('total_tested', 0)} offsets tested")
        hits = data.get("hits", [])
        if hits:
            print(f"| Significant Hits Found: {len(hits)}")
            print("|\n|  Pos  Implied Key  Lin Complex  Alg Order  Stream Bank Match")
            for h in hits[:10]:
                match_str = h.get("bank_match") or ("Lexicon Word" if h.get("is_lexicon_word") else "-")
                alg_str = f"Diff-deg {h.get('algebraic_order')}" if h.get('algebraic_order') is not None else "-"
                sk_str = f" skips={h.get('skips_used')}" if h.get("skips_used") else ""
                print(f"|  {h.get('position'):<4d} {h.get('implied_key_runes'):<12} LC={h.get('linear_complexity'):<8d} {alg_str:<10} {match_str}{sk_str}")
        else:
            print("| No significant linear recurrences or stream bank matches found for this crib.")
        print("+--------------------------------------------------------------------------\n")


    def print_running_key(self, data: dict):
        if "error" in data:
            print(f"\n[!] Error: {data['error']}\n")
            return

        print("\n+--- [GF(29) RUNNING-KEY CRYPTANALYSIS] -----------------------------------")
        if data.get("source_file"):
            print(f"| Target Cipher:   {data.get('page')} ({data.get('rune_count')} runes)")
            print(f"| Keystream File:  {data.get('source_file_basename', data.get('source_file'))} ({data.get('key_stream_len', 0)} key symbols)")
        print(f"| Decryption Mode: {data.get('mode', 'sub').upper()}")
        print(f"| Fehu (F) Skip:   {'ENABLED' if data.get('f_skip') else 'DISABLED'}")
        print(f"| Stream Offset:   {data.get('offset', 0)}")
        print(f"| Composite Score: {data.get('score', 0):+.4f} (Gatekeeper: >= {GATEKEEPER_THRESHOLD:.2f})")
        print(f"| Verdict:         [{'PLAUSIBLE' if data.get('passed') else 'REJECT'}]")
        runes_out = data.get("runes", "")
        latin_out = data.get("plain_latin", "")
        if runes_out:
            print(f"| Runes:           {runes_out[:80]}{'...' if len(runes_out) > 80 else ''}")
        if latin_out:
            print(f"| Decoded Latin:   {latin_out[:80]}{'...' if len(latin_out) > 80 else ''}")
        print("+--------------------------------------------------------------------------\n")


    def print_running_key_scan(self, data: dict):
        if "error" in data:
            print(f"\n[!] Error: {data['error']}\n")
            return

        if data.get("depth") and isinstance(data.get("depth_alignments"), dict):
            da = data["depth_alignments"]
            print("\n+--- [GF(29) SKIP-TOLERANT CROSS-PAGE DEPTH ALIGNMENT] --------------------")
            print(f"| Pages Analyzed:  {da.get('n_pages', 0)} ({da.get('n_pairs_tested', 0)} pairs, Z_crit={da.get('z_crit', 4.0):.4f})")
            print(f"| Significant:     {da.get('significant_count', 0)} | Clusters (m>=3): {len(da.get('clusters', []))}")
            for p in (da.get("pairs") or [])[:10]:
                print(
                    f"|   {p.get('page_a')} <-> {p.get('page_b')}: "
                    f"Z={p.get('z_score', 0):+.3f} sig={p.get('is_significant')} "
                    f"aligned={p.get('n_aligned', 0)} skips=({p.get('skips_a', 0)},{p.get('skips_b', 0)})"
                )
            print("+--------------------------------------------------------------------------\n")
            return

        print("\n+--- [GF(29) RUNNING-KEY REFERENCE SCAN] ----------------------------------")
        print(f"| Target Page:     {data.get('page')} ({data.get('rune_count')} runes)")
        print(f"| Reference Dir:   {data.get('ref_dir')}")
        print(f"| Scanning Step:   {data.get('step')}")
        candidates = data.get("candidates", [])
        if candidates:
            print(f"|\n| TOP {len(candidates)} CANDIDATE RUNNING KEYS (Ranked by GF(29) Fitness):")
            for idx, c in enumerate(candidates, 1):
                f_skip_str = "+f_skip" if c.get("f_skip") else "standard"
                verdict = "PLAUSIBLE" if c.get("passed") else "REJECT"
                print(f"| {idx}. [{c.get('score', 0):+.4f}] [{verdict}] File: {c.get('source_file')} | Mode: {c.get('mode')} ({f_skip_str}) | Offset: {c.get('offset')}")
                pt = c.get("plaintext", "")
                if pt:
                    print(f"|    Latin: {pt[:65]}...")
        else:
            print("| No viable candidate alignments found.")
        print("+--------------------------------------------------------------------------\n")

    def print_key_sweep(self, data: dict):
        if "error" in data:
            print(f"\n[!] Error: {data['error']}\n")
            return

        print("\n+--- [GF(29) BATCH KEY SWEEP (TestedKeySet DEDUP)] -------------------------")
        print(f"| Target Page:     {data.get('page')} ({data.get('rune_count')} runes)")
        print(f"| Mode / F-Skip:   {str(data.get('mode', 'sub')).upper()} | F-Skip={'ON' if data.get('f_skip') else 'OFF'}")
        print(f"| Periods Tested:  {data.get('periods', [])}")
        print(
            f"| Keys Summary:    total={data.get('total_keys', 0):,} | "
            f"skipped_dedup={data.get('skipped_dedup', 0):,} | "
            f"newly_tested={data.get('tested_count', 0):,} | "
            f"time={data.get('elapsed_ms', 0.0):.1f} ms"
        )
        candidates = data.get("candidates", [])
        if candidates:
            print("|\n| Top Survivors:")
            for idx, c in enumerate(candidates, 1):
                status = "PLAUSIBLE" if c.get("passed") else "REJECT"
                preview = str(c.get("plaintext", ""))[:54]
                print(
                    f"|   #{idx:<2d} [{status:<9}] score={c.get('score', 0):+.4f} "
                    f"(T={c.get('t_score', 0):+.4f}) p={c.get('period')} key={c.get('key')} | {preview}..."
                )
        else:
            print("| No untested keys remained (use --force to re-test) or no candidates scored.")
        print("+--------------------------------------------------------------------------\n")


    def print_lexicon(self, data: dict):
        action = data.get("action", "phrases")
        print("\n+--- [MASTER LEXICON & PHILOSOPHICAL PHRASE HARVESTER] -------------------")
        if action == "phrases":
            total = data.get("total", 0)
            items = data.get("items", [])
            print(f"| Harvested Philosophical Phrases: {total} total (showing first {len(items)}):")
            print("|")
            for i in range(0, len(items), 2):
                c1 = f"{items[i]:<34}"
                c2 = f"{items[i+1]:<34}" if i + 1 < len(items) else ""
                print(f"|   {c1} {c2}")
        elif action in ("words", "extended"):
            total = data.get("total", 0)
            items = data.get("items", [])
            label = "Extended Dictionary Vocabulary" if action == "extended" else "Master Keyword Vocabulary"
            print(f"| {label}: {total} words (showing first {len(items)}):")
            print("|")
            for i in range(0, len(items), 3):
                row = "  ".join(f"{items[j]:<22}" for j in range(i, min(i + 3, len(items))))
                print(f"|   {row}")
        else:
            print(f"| Total Phrases: {data.get('total_phrases', 0)} | Total Master Words: {data.get('total_words', 0)}")
        print("+--------------------------------------------------------------------------\n")


    def print_opsec(self, data: dict):
        if "error" in data:
            print(f"[!] OpSec Error: {data['error']}")
            return

        p = data["pgp"]
        f = data["features"]
        print("\n+--- [OPSEC & SIGNAL TELEMETRY] -------------------------------------------")
        if data["is_file"] and data["file_info"]:
            fi = data["file_info"]
            print(f"| File:            {data['target']} ({fi.get('size_bytes', 0)} bytes)")
            print(f"| Detected Type:   {fi.get('detected_type', 'Unknown')}")
            print(f"| Steg Target?     {fi.get('is_steg_candidate', False)}")

        print(f"| PGP Verdict:     [{p['verdict']}]")
        print(f"| Authentic 3301:  {p['is_official_key']} (Official Key: {CICADA_KEY_ID})")
        print(f"| Shannon Entropy: {f['entropy']} bits/char (High Entropy? {f.get('is_high_entropy', False)})")
        print(f"| Index of Coinc:  {f['ioc']}")
        print(f"| Signal Class:    [{f['classification'].upper()}]")
        print("+--------------------------------------------------------------------------\n")


    def print_layout_calibration(self, data: dict):
        print("\n+--- [LAYOUT SIDE-CHANNEL MUTUAL INFORMATION CALIBRATION] -----------------")
        print("| Family:          layout-carrier")
        print(f"| Total Tests:     {data.get('total_evaluations', 0)}")
        print("| Method:          Miller-Madow Bias Corrected MI + Sequential MC Permutation Null")
        print("|\n| Page  Title                N    Cipher          Key            Max I_MM (b)  Min p   Verdict")
        for p in data.get("pages", []):
            feats = p.get("features", {})
            max_mm = max((f["mi_mm"] for f in feats.values()), default=0.0)
            min_p = min((f["p_value"] for f in feats.values()), default=1.0)
            any_sig = any(f["is_significant"] for f in feats.values())
            verdict = "CARRIER" if any_sig else "EXCLUDED"
            key_display = p.get("key") or "-"
            title_trunc = (p.get("title") or "")[:20]
            cipher_trunc = (p.get("cipher") or "")[:14]
            print(f"| {p.get('page'):<4d}  {title_trunc:<20} {p.get('rune_count'):<4d} {cipher_trunc:<14}  {key_display:<14} {max_mm:<12.4f}  {min_p:<7.3f} {verdict}")

        print("|\n+--------------------------------------------------------------------------")
        print(f"| Overall Conclusion: [{data.get('overall_outcome', 'Outcome A')}]")
        print("+--------------------------------------------------------------------------\n")


    def print_layout_page(self, data: dict):
        stream = data["stream"]
        feats = data["features"]
        key_str = data.get("known_key")
        print(f"\n+--- [LAYOUT SIDE-CHANNEL TELEMETRY: {stream.page_id}] ----------------------")
        print(f"| Rune Count (N):    {len(stream)}")
        print(f"| Word Count:        {len(stream.words)}")
        print(f"| Line Count:        {len(stream.lines)}")
        print(f"| Fehu (ᚠ) Count:    {sum(stream.fehu_flags)}")
        sep_counts = {
            "᛫ (Word)": stream.separators.count("᛫"),
            "᛬ (Clause)": stream.separators.count("᛬"),
            "᛭ (Cross)": stream.separators.count("᛭"),
        }
        sep_str = " | ".join(f"{k}: {v}" for k, v in sep_counts.items())
        print(f"| Separators:        {sep_str}")
        if key_str:
            print(f"| Tested Keystream:  Key '{key_str}' (Canonical shifts)")
        else:
            print("| Tested Keystream:  Identity (shift 0)")
        print("|\n| Feature         I_raw (b)  Bias (b)   I_MM (b)   p-value  Trials  Verdict")
        for fname, r in feats.items():
            print(f"| {fname:<15} {r['mi_raw']:<10.4f} {r['bias']:<10.4f} {r['mi_mm']:<10.4f} {r['p_value']:<8.3f} {r['trials']:<7d} {r['outcome'][:15]}")
        print("+--------------------------------------------------------------------------\n")

    def print_explain(self, steps: Optional[List[dict]] = None):
        """Display mathematical calculation trace."""
        if not steps:
            print("\n[!] No calculation trace available. Run /crack first.\n")
            return
        print("\n+--- [MATHEMATICAL CALCULATION TRACE] -------------------------------------")
        for s in steps:
            print(f"| {s.get('stage')} ({s.get('module')}):")
            print(f"|   Formula: {s.get('formula')}")
            print(f"|   Result:  {s.get('result')} [{s.get('verdict')}]")
        print("+--------------------------------------------------------------------------\n")


    def print_command_list(self) -> None:
        """Display a compact list of commands and aliases by category."""
        print("-" * 78)
        print("COMMANDS REFERENCE: (Categorized by Type)")
        for category, specs in _commands_by_category().items():
            print(f"  [{category}]")
            names = "  ".join(f"/{name}" for spec in specs for name in (spec.name, *spec.aliases))
            print(textwrap.fill(names, width=78, initial_indent="    ", subsequent_indent="    ",
                                break_on_hyphens=False))
        print("-" * 78)

    def print_help(self, command: Optional[str] = None, include_advanced: bool = False) -> None:
        """Display the categorized manual or detailed help for one command."""
        if command:
            spec = get_command(command)
            if spec is None:
                print(f"[!] Unknown command '{command}'. Type '/help' for full command manual.\n")
                return

            doc = build_command_docs(include_advanced=True)[f"/{spec.name}"] if include_advanced else self.COMMAND_DOCS[f"/{spec.name}"]
            header = f"+--- [HELP: /{spec.name}] "
            print(f"\n{header.ljust(78, '-')}")
            print(f"| Summary:     {doc['summary']}")
            print(f"| Syntax:      {doc['syntax']}")
            if spec.aliases:
                print("| Aliases:     " + ", ".join(f"/{alias}" for alias in spec.aliases))
            print(f"| Description: {doc['description']}")
            if doc["options"]:
                print("|\n| Options / Flags:")
                for option in doc["options"]:
                    print(f"|   {option}")
            print("|\n| Examples:")
            for example in doc["examples"]:
                print(f"|   {example}")
            print("+" + "-" * 77 + "\n")
            return

        print("\n" + "=" * 78)
        print("TRITHEMIUS WORKSTATION — COMPLETE COMMAND REFERENCE MANUAL")
        print("=" * 78)
        for category, specs in _commands_by_category().items():
            print("\n" + f"--- {category} ".ljust(78, "-"))
            for spec in specs:
                names = ", ".join(f"/{name}" for name in (spec.name, *spec.aliases))
                print(textwrap.fill(spec.summary, width=78, initial_indent=f"  {names:<30}  ",
                                    subsequent_indent=" " * 34))
        print("\nTip: Type '/help <cmd>' (e.g. '/help gematria' or '/help crack') for details.")
        print("=" * 78 + "\n")

    def print_status(self, telemetry: dict):
        print("\n+--- [TRITHEMIUS SYSTEM TELEMETRY] ---------------------------------------")
        print(f"| Hardware Profile:{telemetry['profile_desc']}")
        print(f"| Corpus Files:    {telemetry['corpus_files']} files in corpus/")
        print(f"| Official PGP:    {telemetry['pgp_key_id']} ({telemetry['pgp_fingerprint']}...)")
        print(f"| Rust Kernels:    {telemetry.get('rust_status', 'unavailable')}")
        print("+--------------------------------------------------------------------------\n")

    def print_hill(self, data: dict):
        print("\n+--- [HILL GF(29) PROJECTIVE SOLVER] --------------------------------------")
        print(f"| Dim: {data.get('dim', 2)} | Tested Hypotheses: {data.get('n_tested_hypotheses', 0)}")
        for idx, c in enumerate(data.get("candidates", [])[:5], 1):
            print(f"| {idx}. [{c.get('score', 0):+.4f}] {c.get('method')} phase={c.get('phase')} -> {c.get('plaintext_latin', '')[:48]}")
        print("+--------------------------------------------------------------------------\n")

    def print_sbox(self, data: dict):
        print("\n+--- [NON-LINEAR GF(29) S-BOX SWEEP] --------------------------------------")
        print(f"| Tested Hypotheses: {data.get('n_tested_hypotheses', 0)} | Z_crit: {data.get('z_crit', 4.0):.4f}")
        for idx, c in enumerate(data.get("candidates", [])[:5], 1):
            print(f"| {idx}. [{c.get('score', 0):+.4f}] {c.get('family')} {c.get('params')} -> {c.get('plaintext_latin', '')[:44]}")
        print("+--------------------------------------------------------------------------\n")

    def print_stego_dct(self, data: dict):
        print("\n+--- [STEGANOGRAPHY DCT / CHANNEL INSPECTOR] -------------------------------")
        if data.get("error"):
            print(f"| Error: {data['error']}")
        elif data.get("is_jpeg"):
            og = data.get("outguess02") or {}
            pov = data.get("pov_jsteg") or {}
            f5 = data.get("f5_shrinkage") or {}
            print(f"| OutGuess 0.2 beta_hat: {og.get('beta_hat', 0):+.4f} (S={og.get('S')}, S0={og.get('S_0')}, backend={og.get('backend')})")
            print(f"| JSteg PoV chi2 p_val:  {pov.get('p_value', 1.0):.6f} | F5 excess zeros: {f5.get('excess_zero_shrinkage', 0):+.6f}")
            incompat = data.get("incompat_blocks")
            if isinstance(incompat, dict):
                if not incompat.get("applicable", False):
                    print("| Incompatible DCT blocks: N/A")
                else:
                    print(
                        f"| Incompatible DCT blocks: {incompat.get('unsolved_blocks', 0)}/{incompat.get('blocks_tested', 0)} "
                        f"(ratio={incompat.get('unsolved_ratio', 0.0):.4f}, LLR={incompat.get('llr_score', 0.0):.3f})"
                    )
        else:
            tc = data.get("text_channels") or {}
            print(f"| Trailing WS bits: {tc.get('trailing_ws_bit_count', 0)} | Zero-width: {tc.get('zero_width_count', 0)} | Mixed EOL: {tc.get('mixed_line_endings')}")
        print("+--------------------------------------------------------------------------\n")

    def print_nist_f29(self, data: dict):
        mr = data.get("matrix_rank", {})
        bn = data.get("spectral_blue_noise", {})
        print("\n+--- [NIST / GF(29) RANK & AR(1) BLUE-NOISE SUITE] ------------------------")
        print(f"| GF(29) Rank (d={mr.get('dim', 4)}): {mr.get('n_full_rank', 0)}/{mr.get('n_matrices', 0)} full (p={mr.get('p_value', 1.0):.6f})")
        print(f"| Blue-Noise FFT: rho_1={bn.get('rho_1', 0):+.5f} peak={bn.get('peak_ratio_whitened', 0):.3f} p={bn.get('p_value', 1.0):.6f}")
        print("+--------------------------------------------------------------------------\n")

    def print_oracle(self, data: dict):
        print("\n+--- [5-REGISTER STATISTICAL ORACLE] --------------------------------------")
        print(f"| Best Register: {data.get('best_register')} (Z={data.get('best_z_score', 0):+.4f}, Z_crit={data.get('z_crit', 4.0):.4f}, passes={data.get('passes_any')})")
        for reg, stats in (data.get("registers") or {}).items():
            print(f"|   {reg:<14}: score={stats.get('score', 0):+.4f} Z={stats.get('z_score', 0):+.2f} pass={stats.get('passes_z_crit')}")
        cal = data.get("calibrated_controls")
        if isinstance(cal, dict):
            cg = cal.get("control_gap") or {}
            sh = cal.get("split_half") or {}
            print(
                f"| Calibrated Controls: gap={cg.get('target_vs_shuffle_gap', 0.0):+.4f} "
                f"(exceeds_ceiling={cg.get('exceeds_nonlanguage_ceiling')}) | "
                f"split_half_gap={sh.get('generalization_gap', 0.0):+.4f}"
            )
        print("+--------------------------------------------------------------------------\n")

    def print_exact_cpsat(self, data: dict):
        print("\n+--- [OR-TOOLS EXACT CP-SAT CERTIFIER] -----------------------------------")
        if data.get("error"):
            print(f"| Status:          {data.get('status', 'unavailable')}")
            print(f"| Note:            {data['error']}")
            print("+--------------------------------------------------------------------------\n")
            return
        print(f"| Target:          {data.get('target_input', '')}")
        print(f"| Mode:            {data.get('mode')} (k_plain={data.get('k_plain')})")
        print(f"| Solver Status:   {data.get('status')}")
        if data.get("optimality_gap") is not None:
            print(f"| Optimality Gap:  {data.get('optimality_gap')} (obj={data.get('objective_value')}, bound={data.get('best_bound')})")
        if data.get("unsat_core_assumptions"):
            print(f"| UNSAT Core:      {', '.join(data['unsat_core_assumptions'][:10])}")
        if data.get("plaintext_latin"):
            print(f"| Preview:         {str(data['plaintext_latin'])[:56]}")
        print("+--------------------------------------------------------------------------\n")
