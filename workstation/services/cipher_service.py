"""
Cryptanalytic domain service.
Encapsulates all Liber Primus ciphers, cascaded solvers, statistical triage, and OpSec inspections.
"""

import glob
import hashlib
import os
import re
import time
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from ciphers.agrippa import (
    decode_runes, latin_to_rune, gematria_prime_sum,
    gematria_word_sums, rune_atbash, rune_atbash_shift,
    euler_totient, is_prime, prime_factors, index_to_rune,
    to_wiki_reading,
    INDEX_BY_RUNE,
)
from ciphers.kasiski import (
    rune_vigenere_decode, rune_vigenere_encode, vigenere_decode, vigenere_encode,
    rune_index_of_coincidence, index_of_coincidence,
    prime_totient_stream_decode, prime_totient_stream_encode,
)
from ciphers.interrupter import (
    rune_vigenere_decode_f_skip, rune_vigenere_encode_f_skip,
    resolve_canonical_f_skip_positions,
)
from ciphers.al_kindi import is_plausible_english
from ciphers.opsec import inspect_pgp_text, inspect_file_headers
from ciphers.entropy import is_high_entropy, extract_signal_features
from ciphers.running_key import (
    text_to_rune_indices,
    running_key_decrypt,
    scan_reference_directory,
    log_running_key_attempt_to_ledger,
    GATEKEEPER_THRESHOLD,
    REFERENCE_DIR as RUNNING_KEY_REFERENCE_DIR,
)
from ciphers.lexicon import (
    generate_philosophical_phrases,
    get_extended_dictionary,
    get_master_dictionary,
)
from workstation.core.results import (
    GematriaResult,
    AtbashResult,
    VigenereResult,
    TotientStreamResult,
    SolveResult,
    CrackResult,
    TriageResult,
    PeriodResult,
    CribResult,
    RunningKeyResult,
    RunningKeyScanResult,
    KeySweepResult,
    LexiconResult,
    OpsecResult,
    HillResult,
    SboxResult,
    OracleEvalResult,
    StegoDctResult,
    NistF29Result,
    ExactCpsatResult,
)

BASE_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CORPUS_DIR = os.path.join(BASE_DIR, "corpus")

solved_pages_module = None
taxonomy_module = None
layout_module = None


def _get_solved_pages():
    global solved_pages_module
    if solved_pages_module is None:
        import ciphers.solved_pages as solved_pages_module
    return solved_pages_module


def _get_taxonomy():
    global taxonomy_module
    if taxonomy_module is None:
        import ciphers.taxonomy as taxonomy_module
    return taxonomy_module


def _get_layout():
    global layout_module
    if layout_module is None:
        import ciphers.layout as layout_module
    return layout_module


def _decode_key_sweep_indices(
    cipher_indices: List[int],
    shifts: List[int],
    mode_norm: str,
    f_skip: bool,
    canonical_key_label: Optional[str] = None,
) -> List[int]:
    """Decode Z29 cipher indices using integer shifts, mode, and optional F-skip."""
    if not cipher_indices or not shifts:
        return []
    s_len = len(shifts)
    n_ciph = len(cipher_indices)
    if not f_skip:
        if mode_norm == "add":
            return [(cipher_indices[i] + shifts[i % s_len]) % 29 for i in range(n_ciph)]
        if mode_norm == "beaufort":
            return [(shifts[i % s_len] - cipher_indices[i]) % 29 for i in range(n_ciph)]
        return [(cipher_indices[i] - shifts[i % s_len]) % 29 for i in range(n_ciph)]

    skip_positions: Optional[Set[int]] = None
    if mode_norm == "sub" and canonical_key_label:
        clean_runes = [index_to_rune(c) for c in cipher_indices]
        skip_positions = resolve_canonical_f_skip_positions(clean_runes, canonical_key_label)

    dec: List[int] = []
    key_ptr = 0
    for i, c_val in enumerate(cipher_indices):
        is_skip = (i in skip_positions) if skip_positions is not None else (c_val == 0)
        if is_skip:
            dec.append(c_val)
            continue
        k_val = shifts[key_ptr % s_len]
        if mode_norm == "add":
            dec.append((c_val + k_val) % 29)
        elif mode_norm == "beaufort":
            dec.append((k_val - c_val) % 29)
        else:
            dec.append((c_val - k_val) % 29)
        key_ptr += 1
    return dec


class CipherService:
    """Service dedicated to classical and Liber Primus cryptanalytic operations."""

    def __init__(self, workstation: Optional[Any] = None) -> None:
        self.ws = workstation

    def _resolve_page_path(self, p_num: int) -> Optional[str]:
        """Resolve a corpus page number to its file path using exact matches before boundary-safe fallback."""
        norm = f"{p_num:02d}"
        for exact_name in (f"page_{norm}_runes.md", f"page_{norm}_runes.txt"):
            exact_path = os.path.join(CORPUS_DIR, exact_name)
            if os.path.isfile(exact_path):
                return exact_path

        rx = re.compile(rf"(?<!\d)0*{p_num}(?!\d)")
        for pattern in (f"page_{norm}_*.*", "*.*"):
            for cand in sorted(glob.glob(os.path.join(CORPUS_DIR, pattern))):
                if os.path.isfile(cand) and rx.search(os.path.basename(cand)):
                    return cand
        return None

    def _extract_file_runes(self, resolved_path: str) -> Optional[Tuple[str, dict]]:
        """Extract rune transcription and metadata from a corpus or target file."""
        try:
            with open(resolved_path, "r", encoding="utf-8", errors="ignore") as f:
                lines = f.readlines()
        except Exception:
            return None

        rune_lines = []
        in_rune_section = False
        for line in lines:
            line_s = line.strip()
            if line_s.lower().startswith("## rune transcription"):
                in_rune_section = True
                continue
            if in_rune_section:
                if line_s.startswith("##") or (line_s.startswith("```") and rune_lines):
                    break
                rune_lines.append(line)

        if rune_lines:
            extracted = "".join(rune_lines).strip()
            if any(c in INDEX_BY_RUNE for c in extracted):
                meta = {
                    "source_file": os.path.basename(resolved_path),
                    "source_path": resolved_path,
                    "extraction_mode": "Rune Transcription section",
                    "rune_count": sum(1 for c in extracted if c in INDEX_BY_RUNE),
                }
                return extracted, meta

        rune_only_lines = [l for l in lines if any(c in INDEX_BY_RUNE for c in l)]
        if rune_only_lines:
            extracted = "".join(rune_only_lines).strip()
            meta = {
                "source_file": os.path.basename(resolved_path),
                "source_path": resolved_path,
                "extraction_mode": "Direct Rune lines fallback",
                "rune_count": sum(1 for c in extracted if c in INDEX_BY_RUNE),
            }
            return extracted, meta

        extracted = "".join(lines).strip()
        meta = {
            "source_file": os.path.basename(resolved_path),
            "source_path": resolved_path,
            "extraction_mode": "Raw file content",
            "rune_count": sum(1 for c in extracted if c in INDEX_BY_RUNE),
        }
        return extracted, meta

    def _resolve_multi_page_input(
        self,
        page_nums: List[int],
        page_id: str,
        stripped: str,
    ) -> Tuple[str, Optional[dict]]:
        """Concatenate extracted transcriptions for multiple page numbers separated by '•'."""
        parts: List[str] = []
        paths: List[str] = []
        resolved_nums: List[int] = []
        for p_num in page_nums:
            fpath = self._resolve_page_path(p_num)
            if not fpath:
                continue
            extracted = self._extract_file_runes(fpath)
            if extracted and extracted[0]:
                parts.append(extracted[0].strip())
                paths.append(fpath)
                resolved_nums.append(p_num)

        if not parts:
            return stripped, None

        combined = "•".join(parts)
        meta = {
            "source_file": page_id,
            "page_id": page_id,
            "source_path": ", ".join(paths),
            "extraction_mode": f"Multi-page concatenation ({len(parts)} pages)",
            "rune_count": sum(1 for c in combined if c in INDEX_BY_RUNE),
            "pages": resolved_nums,
        }
        return combined, meta

    def _resolve_cipher_input(self, target: str) -> Tuple[str, Optional[dict]]:
        """Resolves input string, file path, single page, page range (A-B), or comma list (A,B,...)."""
        if not target or not isinstance(target, str):
            return target, None

        stripped = target.strip()
        if "\n" in stripped or len(stripped) > 260:
            return stripped, None

        resolved_path = None
        if os.path.isfile(stripped):
            resolved_path = os.path.abspath(stripped)
        elif os.path.isfile(os.path.join(CORPUS_DIR, stripped)):
            resolved_path = os.path.join(CORPUS_DIR, stripped)
        else:
            m_range = re.match(r"^(?:pages?[:_ ]?)?(\d+)\s*-\s*(\d+)$", stripped, flags=re.IGNORECASE)
            if m_range:
                a, b = int(m_range.group(1)), int(m_range.group(2))
                if 0 <= a <= b <= 73:
                    return self._resolve_multi_page_input(
                        list(range(a, b + 1)),
                        f"pages_{a:02d}_{b:02d}",
                        stripped,
                    )

            m_list = re.match(r"^(?:pages?[:_ ]?)?(\d+(?:\s*,\s*\d+)+)$", stripped, flags=re.IGNORECASE)
            if m_list:
                nums = [int(tok.strip()) for tok in m_list.group(1).split(",")]
                tag = "_".join(f"{n:02d}" for n in nums)
                return self._resolve_multi_page_input(nums, f"pages_{tag}", stripped)

            m = re.match(r"^(?:page[:_ ]?)?(\d+)$", stripped, flags=re.IGNORECASE)
            if m:
                resolved_path = self._resolve_page_path(int(m.group(1)))

        if not resolved_path:
            return stripped, None

        extracted = self._extract_file_runes(resolved_path)
        return extracted if extracted is not None else (stripped, None)

    def run_gematria(self, text: str) -> GematriaResult:
        """Run Gematria Primus prime sum, totient, prime check, word sums, and Atbash."""
        payload, file_meta = self._resolve_cipher_input(text)
        has_runes = any(c in INDEX_BY_RUNE for c in payload)
        runes = payload if has_runes else latin_to_rune(payload)
        latin = decode_runes(runes)
        p_sum = gematria_prime_sum(runes)
        tot = euler_totient(p_sum)
        prime_status = is_prime(p_sum)
        factors = prime_factors(p_sum)
        w_sums = gematria_word_sums(runes)
        atbash_runes = rune_atbash(runes)
        atbash_latin = decode_runes(atbash_runes)

        res = GematriaResult(
            input=text,
            text=text,
            has_runes=has_runes,
            runes=runes,
            decoded_latin=latin,
            direct_latin=latin,
            prime_sum=p_sum,
            totient=tot,
            is_prime=prime_status,
            prime_factors=factors,
            word_sums=w_sums,
            atbash_runes=atbash_runes,
            atbash_latin=atbash_latin,
        )
        if file_meta:
            res.update(file_meta)
        return res

    def run_atbash(self, text: str, shift: int = 0) -> AtbashResult:
        """Run Modulo-29 Atbash reflection or Atbash followed by Caesar shift."""
        payload, file_meta = self._resolve_cipher_input(text)
        has_runes = any(c in INDEX_BY_RUNE for c in payload)
        runes = payload if has_runes else latin_to_rune(payload)

        if shift == 0:
            res_runes = rune_atbash(runes, preserve_separators=True)
            method_desc = "Atbash in F_29: (28 - c) mod 29"
        else:
            res_runes = rune_atbash_shift(runes, shift=shift, preserve_separators=True)
            method_desc = f"Atbash + Caesar (+{shift}) in F_29: ((28 - c) + {shift}) mod 29"

        latin_res = decode_runes(res_runes)
        ioc = rune_index_of_coincidence(res_runes)
        _, metrics = is_plausible_english(latin_res)

        res = AtbashResult(
            input=text,
            shift=shift,
            method=method_desc,
            result_runes=res_runes,
            decoded_latin=latin_res,
            ioc=round(ioc, 4),
            metrics=metrics,
        )
        if file_meta:
            res.update(file_meta)
        return res

    def run_vigenere(
        self,
        mode: str,
        text: str,
        key: str,
        f_skip: bool = False,
        skip_indices: Optional[Set[int]] = None,
    ) -> VigenereResult:
        """Run Modulo-29 (runes) or Modulo-26 (Latin) Vigenère cipher."""
        payload, file_meta = self._resolve_cipher_input(text)
        has_runes = any(c in INDEX_BY_RUNE for c in payload)
        mode = mode.lower().strip()
        is_dec = mode in ("dec", "decode", "decrypt")

        if has_runes or f_skip or skip_indices:
            runes = payload if has_runes else latin_to_rune(payload)
            if is_dec:
                if f_skip or skip_indices:
                    res_text = rune_vigenere_decode_f_skip(
                        runes, key, skip_indices=skip_indices, preserve_separators=True
                    )
                else:
                    res_text = rune_vigenere_decode(runes, key, preserve_separators=True)
            else:
                if f_skip:
                    res_text, detected_skips = rune_vigenere_encode_f_skip(
                        runes, key, preserve_separators=True
                    )
                    if skip_indices is None:
                        skip_indices = detected_skips
                else:
                    res_text = rune_vigenere_encode(runes, key, preserve_separators=True)
            latin_res = decode_runes(res_text)
            ioc = rune_index_of_coincidence(res_text)
            _, metrics = is_plausible_english(latin_res)
            alphabet_type = "Modulo-29 (Futhorc Runes)"

            effective_skips = sorted(skip_indices) if skip_indices else None
            if is_dec and f_skip and effective_skips is None:
                clean_r = [c for c in runes if c in INDEX_BY_RUNE]
                canonical_skips = resolve_canonical_f_skip_positions(clean_r, key)
                if canonical_skips is not None:
                    effective_skips = sorted(canonical_skips)
                else:
                    effective_skips = sorted([i for i, c in enumerate(clean_r) if c == "ᚠ"])
        else:
            res_text = vigenere_decode(payload, key) if is_dec else vigenere_encode(payload, key)
            latin_res = res_text
            ioc = index_of_coincidence(res_text)
            _, metrics = is_plausible_english(latin_res)
            alphabet_type = "Modulo-26 (Classical Latin A-Z)"
            effective_skips = None

        res = VigenereResult(
            mode="DECODE" if is_dec else "ENCODE",
            alphabet=alphabet_type,
            input=text,
            key=key,
            f_skip=f_skip,
            skip_indices=effective_skips,
            result=res_text,
            decoded_latin=latin_res,
            ioc=round(ioc, 4),
            metrics=metrics,
        )
        if file_meta:
            res.update(file_meta)
        return res

    def run_totient_stream(
        self,
        mode: str,
        text: str,
        offset: int = 0,
        f_skip: bool = False,
        skip_indices: Optional[Set[int]] = None,
        preserve_separators: bool = True,
    ) -> TotientStreamResult:
        """Run Liber Primus Prime Totient Stream Cipher (phi(p_i) = p_i - 1 mod 29)."""
        payload, file_meta = self._resolve_cipher_input(text)
        has_runes = any(c in INDEX_BY_RUNE for c in payload)
        runes = payload if has_runes else latin_to_rune(payload)
        mode = mode.lower().strip()
        is_dec = mode in ("dec", "decode", "decrypt")

        if is_dec:
            res_runes = prime_totient_stream_decode(
                runes,
                offset=offset,
                preserve_separators=preserve_separators,
                skip_indices=skip_indices,
                f_skip=f_skip,
            )
        else:
            res_runes, detected_skips = prime_totient_stream_encode(
                runes,
                offset=offset,
                preserve_separators=preserve_separators,
                skip_indices=skip_indices,
                f_skip=f_skip,
            )
            if skip_indices is None and f_skip:
                skip_indices = detected_skips

        latin_res = decode_runes(res_runes, preserve_punctuation=preserve_separators)
        ioc = rune_index_of_coincidence(res_runes)
        _, metrics = is_plausible_english(latin_res)

        effective_skips = sorted(skip_indices) if skip_indices else ([56] if f_skip else None)

        res = TotientStreamResult(
            mode="DECODE" if is_dec else "ENCODE",
            input=text,
            offset=offset,
            f_skip=f_skip,
            skip_indices=effective_skips,
            result_runes=res_runes,
            decoded_latin=latin_res,
            ioc=round(ioc, 4),
            metrics=metrics,
        )
        if file_meta:
            res.update(file_meta)
        return res

    def run_totient(self, *args: Any, **kwargs: Any) -> TotientStreamResult:
        """Alias for run_totient_stream."""
        return self.run_totient_stream(*args, **kwargs)

    def run_solve(self, target: str = "all", verbose: bool = False) -> SolveResult:
        """Solve and verify canonical Liber Primus solved pages from official wiki."""
        sp = _get_solved_pages()
        t = (target or "all").strip().lower()
        if t in ("all", "*", ""):
            res = sp.verify_all_solved_pages(verbose=verbose)
        else:
            res = sp.solve_page(target)
        return SolveResult(res)

    def run_crack(
        self,
        target: str,
        deep: bool = False,
        top_k: int = 5,
        randomize: bool = False,
        include_rotations: bool = False,
        crib_limit: Optional[int] = None,
        seed: Optional[int] = None,
        compound: bool = False,
        f_skip: bool = False,
        extended_dict: bool = False,
        force_retest_cribs: bool = False,
        aligned_cribs: bool = True,
        anti_repeat: bool = False,
        hill_dim: int = 0,
        sbox: bool = False,
        route_2d: bool = False,
        quagmire: bool = False,
        gromark: bool = False,
        prng: bool = False,
        prng_budget: int = 0,
        homophonic: bool = False,
        use_metal: bool = True,
        use_ane: bool = True,
        zlead: bool = False,
        mc_mode: str = "besag_clifford",
        use_glm: bool = False,
        use_donation_fdr: bool = False,
        auto: bool = False,
        timeout: Optional[float] = None,
        interrupter_mode: Optional[str] = None,
        algebraic: bool = False,
        rsa_audit: bool = False,
        ecc_stream: bool = False,
        max_degree: int = 2,
        max_monomials: int = 256,
        max_steps: Optional[int] = None,
        ecc_prime: int = 3301,
        ecc_curve: Optional[Tuple[int, int]] = None,
        progress_callback: Optional[Callable[[Any], None]] = None,
        cancel_event: Optional[Any] = None,
    ) -> CrackResult:
        """Run full cryptanalytic taxonomy cascade solver or bounded opt-in P3 diagnostic."""
        if algebraic or rsa_audit or ecc_stream:
            return self._run_p3_diagnostic(
                target=target,
                algebraic=algebraic,
                rsa_audit=rsa_audit,
                ecc_stream=ecc_stream,
                max_degree=max_degree,
                max_monomials=max_monomials,
                max_steps=max_steps,
                ecc_prime=ecc_prime,
                ecc_curve=ecc_curve,
                timeout=timeout,
                seed=seed,
                cancel_event=cancel_event,
            )

        norm_im: Optional[str] = None
        if interrupter_mode is not None:
            norm_im = str(interrupter_mode).strip().upper().replace("-", "_")

        payload, file_meta = self._resolve_cipher_input(target)
        if file_meta:
            page_id = file_meta.get("page_id") or file_meta.get("source_file", target)
        else:
            clean_runes = "".join(c for c in payload if c in INDEX_BY_RUNE) or payload.strip()
            page_id = f"raw_{hashlib.sha256(clean_runes.encode('utf-8')).hexdigest()[:12]}"
        if auto:
            from workstation.services.batch_crack_service import run_adaptive_crack

            res = run_adaptive_crack(
                target=target,
                payload=payload,
                page_id=page_id,
                timeout=timeout,
                seed=seed,
                use_metal=use_metal,
                use_ane=use_ane,
                top_k=top_k,
                zlead=zlead,
                mc_mode=mc_mode,
                progress_callback=progress_callback,
                cancel_event=cancel_event,
            )
            if file_meta:
                res.update(file_meta)
            return CrackResult(res)
        tax = _get_taxonomy()
        res = tax.crack_liber_primus(
            payload,
            page_id=page_id,
            deep=deep,
            top_k=top_k,
            randomize=randomize,
            include_rotations=include_rotations,
            crib_limit=crib_limit,
            seed=seed,
            compound=compound,
            f_skip=f_skip,
            extended_dict=extended_dict,
            force_retest_cribs=force_retest_cribs,
            aligned_cribs=aligned_cribs,
            anti_repeat=anti_repeat,
            hill_dim=hill_dim,
            sbox=sbox,
            route_2d=route_2d,
            quagmire=quagmire,
            gromark=gromark,
            prng=prng,
            prng_budget=prng_budget,
            homophonic=homophonic,
            use_metal=use_metal,
            use_ane=use_ane,
            mc_mode=mc_mode,
            use_glm=use_glm,
            use_donation_fdr=use_donation_fdr,
            interrupter_mode=norm_im,
            progress_callback=progress_callback,
            cancel_event=cancel_event,
        )
        res["target_input"] = target
        res["zlead"] = bool(zlead)
        # Annotate candidates with the wiki orthography reading of their
        # canonical IA decode (rune ᛡ dual reading; see ciphers/agrippa.py).
        for cand in res.get("top_candidates", []) or []:
            if isinstance(cand, dict) and cand.get("plaintext_latin"):
                cand["plaintext_latin_wiki"] = to_wiki_reading(cand["plaintext_latin"])
        best = res.get("best_candidate")
        if isinstance(best, dict) and best.get("plaintext_latin"):
            best["plaintext_latin_wiki"] = to_wiki_reading(best["plaintext_latin"])
        if zlead and isinstance(res.get("top_candidates"), list):
            def _cand_z(c: Dict[str, Any]) -> tuple:
                z = c.get("z_score")
                if z is None and isinstance(c.get("significance"), dict):
                    z = c["significance"].get("z_score")
                return (z is not None, float(z) if z is not None else float("-inf"), float(c.get("score", 0.0)))
            res["top_candidates"] = sorted(res["top_candidates"], key=_cand_z, reverse=True)
        if file_meta:
            res.update(file_meta)
        return CrackResult(res)

    def _run_p3_diagnostic(
        self,
        *,
        target: str,
        algebraic: bool,
        rsa_audit: bool,
        ecc_stream: bool,
        max_degree: int,
        max_monomials: int,
        max_steps: Optional[int],
        ecc_prime: int,
        ecc_curve: Optional[Tuple[int, int]],
        timeout: Optional[float],
        seed: Optional[int],
        cancel_event: Optional[Any],
    ) -> CrackResult:
        from agents.ledger import record_diagnostic_attempt

        tool_name = "algebraic" if algebraic else ("rsa_audit" if rsa_audit else "ecc_stream")
        eff_timeout = 10.0 if timeout is None else min(60.0, max(0.001, float(timeout)))
        t0 = time.perf_counter()
        summary: Dict[str, Any] = {}
        diag_status = "error"
        params_log: Dict[str, Any] = {"timeout": eff_timeout}
        input_digest = hashlib.sha256(str(target).encode("utf-8", errors="ignore")).hexdigest()[:16]
        target_label = target[:120]

        try:
            if algebraic:
                from ciphers.algebraic import HARD_MAX_INPUT_BYTES, parse_algebraic_input, solve_xl_f29

                if os.path.isfile(target) and os.path.getsize(target) > HARD_MAX_INPUT_BYTES:
                    raise ValueError(f"Input file exceeds {HARD_MAX_INPUT_BYTES} byte limit")
                num_vars, eqs = parse_algebraic_input(target)
                params_log.update({"max_degree": max_degree, "max_monomials": max_monomials, "num_vars": num_vars})
                summary = solve_xl_f29(
                    eqs,
                    num_vars,
                    max_degree=max_degree,
                    max_monomials=max_monomials,
                    timeout=eff_timeout,
                    cancel_event=cancel_event,
                )
                diag_status = str(summary.get("status", "completed"))
            elif rsa_audit:
                from ciphers.rsa_audit import HARD_MAX_INPUT_BYTES, audit_rsa_keys, parse_rsa_audit_input

                if (
                    "-----BEGIN PGP" not in target
                    and not target.strip().lower().startswith("n=")
                    and os.path.isfile(target)
                    and os.path.getsize(target) > HARD_MAX_INPUT_BYTES
                ):
                    raise ValueError(f"Input file exceeds {HARD_MAX_INPUT_BYTES} byte limit")
                keys = parse_rsa_audit_input(target)
                eff_steps = 50_000 if max_steps is None else int(max_steps)
                params_log.update({"max_steps": eff_steps, "key_count": len(keys)})
                summary = audit_rsa_keys(
                    keys,
                    max_steps=eff_steps,
                    timeout=eff_timeout,
                    seed=int(seed) if seed is not None else 3301,
                    cancel_event=cancel_event,
                )
                diag_status = str(summary.get("status", "completed"))
            else:
                from ciphers.ecc_stream import EllipticCurveFp, sweep_ecc_keystreams

                payload, file_meta = self._resolve_cipher_input(target)
                if file_meta:
                    target_label = str(file_meta.get("page_id") or file_meta.get("source_file", target_label))
                c_idx = [INDEX_BY_RUNE[c] for c in payload if c in INDEX_BY_RUNE]
                eff_steps = 10_000 if max_steps is None else int(max_steps)
                curve_obj = EllipticCurveFp(ecc_prime, ecc_curve[0], ecc_curve[1]) if ecc_curve is not None else None
                params_log.update({"prime": ecc_prime, "curve": list(ecc_curve) if ecc_curve else None, "max_steps": eff_steps})
                input_digest = hashlib.sha256(bytes(c_idx)).hexdigest()[:16]
                summary = sweep_ecc_keystreams(
                    c_idx,
                    prime=ecc_prime,
                    curve=curve_obj,
                    max_steps=eff_steps,
                    timeout=eff_timeout,
                    cancel_event=cancel_event,
                )
                diag_status = str(summary.get("status", "completed"))
        except Exception as exc:
            diag_status = "error"
            summary = {"status": "error", "error": str(exc)}

        runtime_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        diag_id = record_diagnostic_attempt(
            tool=tool_name,
            target_label=target_label,
            parameters=params_log,
            input_digest=input_digest,
            status=diag_status,
            summary=summary,
            runtime_ms=runtime_ms,
        )
        return CrackResult(
            target_input=target,
            top_candidates=[],
            candidates=[],
            winner=None,
            best_candidate=None,
            diagnostic_tool=tool_name,
            diagnostic_status=diag_status,
            diagnostic_summary=summary,
            diag_id=diag_id,
        )

    def run_algebraic(
        self,
        target: str,
        max_degree: int = 2,
        max_monomials: int = 256,
        timeout: Optional[float] = None,
        seed: Optional[int] = None,
        cancel_event: Optional[Any] = None,
    ) -> CrackResult:
        """Run bounded Macaulay/XL algebraic solver over GF(29)."""
        return self._run_p3_diagnostic(
            target=target,
            algebraic=True,
            rsa_audit=False,
            ecc_stream=False,
            max_degree=max_degree,
            max_monomials=max_monomials,
            max_steps=None,
            ecc_prime=3301,
            ecc_curve=None,
            timeout=timeout,
            seed=seed,
            cancel_event=cancel_event,
        )

    def run_rsa_audit(
        self,
        target: str,
        max_steps: Optional[int] = None,
        timeout: Optional[float] = None,
        seed: Optional[int] = None,
        cancel_event: Optional[Any] = None,
    ) -> CrackResult:
        """Run bounded RSA/OpenPGP audit (Wiener, Fermat, Pollard rho/p-1, Batch GCD)."""
        return self._run_p3_diagnostic(
            target=target,
            algebraic=False,
            rsa_audit=True,
            ecc_stream=False,
            max_degree=2,
            max_monomials=256,
            max_steps=max_steps,
            ecc_prime=3301,
            ecc_curve=None,
            timeout=timeout,
            seed=seed,
            cancel_event=cancel_event,
        )

    def run_ecc_stream(
        self,
        target: str,
        ecc_prime: int = 3301,
        ecc_curve: Optional[Tuple[int, int]] = None,
        max_steps: Optional[int] = None,
        timeout: Optional[float] = None,
        seed: Optional[int] = None,
        cancel_event: Optional[Any] = None,
    ) -> CrackResult:
        """Run bounded short-Weierstrass E(F_p) coordinate keystream sweep."""
        return self._run_p3_diagnostic(
            target=target,
            algebraic=False,
            rsa_audit=False,
            ecc_stream=True,
            max_degree=2,
            max_monomials=256,
            max_steps=max_steps,
            ecc_prime=ecc_prime,
            ecc_curve=ecc_curve,
            timeout=timeout,
            seed=seed,
            cancel_event=cancel_event,
        )

    def run_exact_cpsat(
        self,
        target: str,
        mode: str = "masc_bigram",
        k_plain: int = 29,
        crib: Optional[str] = None,
        enforce_word_patterns: bool = True,
        timeout: Optional[float] = None,
        seed: Optional[int] = None,
    ) -> ExactCpsatResult:
        """Run optional OR-Tools CP-SAT exact certifier and UNSAT-core prover."""
        from ciphers.exact_cpsat import OptionalDependencyError, solve_exact_cpsat

        payload, file_meta = self._resolve_cipher_input(target)
        crib_map: Optional[Dict[int, int]] = None
        if crib:
            crib_map = {}
            for pair in str(crib).split(","):
                pair = pair.strip()
                if ":" in pair:
                    c_s, p_s = pair.split(":", 1)
                    crib_map[int(c_s.strip())] = int(p_s.strip())

        t_lim = float(timeout) if timeout is not None else 15.0
        eff_seed = int(seed) if seed is not None else 3301
        try:
            res = solve_exact_cpsat(
                payload,
                mode=mode,
                k_plain=int(k_plain),
                cribs=crib_map,
                enforce_word_patterns=bool(enforce_word_patterns),
                time_limit_s=t_lim,
                seed=eff_seed,
            )
            res["target_input"] = target
            if file_meta:
                res.update(file_meta)
            try:
                from agents.ledger import record_diagnostic_attempt

                record_diagnostic_attempt(
                    tool="exact_cpsat",
                    target=str(file_meta.get("source_file", target) if file_meta else target),
                    params={"mode": mode, "k_plain": int(k_plain), "timeout": t_lim, "seed": eff_seed},
                    status=str(res.get("status", "UNKNOWN")),
                    summary={
                        "optimality_gap": res.get("optimality_gap"),
                        "unsat_core_assumptions": res.get("unsat_core_assumptions"),
                    },
                )
            except Exception:
                pass
            return ExactCpsatResult(res)
        except OptionalDependencyError as exc:
            return ExactCpsatResult(
                target_input=target,
                mode=mode,
                status="unavailable",
                k_plain=int(k_plain),
                optimality_gap=None,
                unsat_core_assumptions=None,
                error=str(exc),
            )

    def run_triage(self, target: str, falsify: bool = False) -> TriageResult:
        """Run statistical triage to classify cipher family and optional A8+ free falsifiers."""
        tax = _get_taxonomy()
        payload, file_meta = self._resolve_cipher_input(target)
        res = tax.triage_cipher(payload)
        res["target_input"] = target
        if falsify:
            from ciphers.falsify import run_free_falsification_suite
            from ciphers.isomorph import isomorph_scan

            indices = tax.clean_runes_to_indices(payload)
            res["falsification"] = run_free_falsification_suite(payload)
            res["isomorphs"] = isomorph_scan(indices, n_perm=80)
        if file_meta:
            res.update(file_meta)
        return TriageResult(res)

    def run_period(self, target: str, max_period: int = 30) -> PeriodResult:
        """Run multi-metric consensus key length estimation."""
        tax = _get_taxonomy()
        payload, file_meta = self._resolve_cipher_input(target)
        periods = tax.consensus_key_length_estimation(payload, max_period=max_period)
        res = {
            "target_input": target,
            "periods": periods,
            "top_period": periods[0][0] if periods else 1,
        }
        if file_meta:
            res.update(file_meta)
        return PeriodResult(res)

    def run_crib(self, target: str, crib: str, fuzzy: bool = False, max_skips: int = 0) -> CribResult:
        """Slide known crib across target to analyze implied key fragments."""
        tax = _get_taxonomy()
        payload, file_meta = self._resolve_cipher_input(target)
        indices = tax.clean_runes_to_indices(payload)
        hits = tax.drag_crib(indices, crib, fuzzy=fuzzy, max_skips=max_skips)
        res = {
            "target_input": target,
            "crib": crib,
            "fuzzy": bool(fuzzy or max_skips > 0),
            "max_skips": int(max_skips),
            "hits": hits,
            "total_tested": max(0, len(indices) - len(tax.clean_runes_to_indices(crib)) + 1),
        }
        if file_meta:
            res.update(file_meta)
        return CribResult(res)

    def run_running_key(
        self,
        page_target: str,
        text_path: str,
        mode: str = "sub",
        f_skip: bool = False,
        offset: int = 0,
    ) -> RunningKeyResult:
        """Run running key decryption against reference text."""
        payload, file_meta = self._resolve_cipher_input(page_target)
        cipher_indices = text_to_rune_indices(payload)
        if not cipher_indices:
            return RunningKeyResult(error=f"No valid runes found in target: {page_target}")

        resolved_text_path = None
        if os.path.isfile(text_path):
            resolved_text_path = os.path.abspath(text_path)
        else:
            cand = os.path.join(RUNNING_KEY_REFERENCE_DIR, text_path)
            if os.path.isfile(cand):
                resolved_text_path = os.path.abspath(cand)
            else:
                matches = glob.glob(os.path.join(RUNNING_KEY_REFERENCE_DIR, f"*{text_path}*"))
                if matches and os.path.isfile(matches[0]):
                    resolved_text_path = os.path.abspath(matches[0])

        if not resolved_text_path:
            return RunningKeyResult(error=f"Reference text file not found: {text_path}")

        try:
            with open(resolved_text_path, "r", encoding="utf-8", errors="ignore") as f:
                ref_text = f.read()
        except Exception as e:
            return RunningKeyResult(error=f"Failed to read reference file {resolved_text_path}: {e}")

        key_stream = text_to_rune_indices(ref_text)
        if not key_stream:
            return RunningKeyResult(error=f"No valid runes or Latin text in reference file {resolved_text_path}")

        plain_indices, plain_str = running_key_decrypt(
            cipher_indices=cipher_indices,
            key_stream=key_stream,
            mode=mode,
            f_skip=f_skip,
            offset=offset,
        )
        tax = _get_taxonomy()
        score = tax.score_composite_runes(plain_indices)
        passed = bool(score >= GATEKEEPER_THRESHOLD)

        page_label = file_meta.get("source_file", page_target) if file_meta else page_target
        log_running_key_attempt_to_ledger(
            page=page_label,
            source_text=resolved_text_path,
            mode=mode,
            f_skip=f_skip,
            offset=offset,
            score=score,
            plaintext=str(plain_str),
            passed=passed,
        )

        res = RunningKeyResult(
            page=page_target,
            target_page=page_target,
            source_file=resolved_text_path,
            source_file_basename=os.path.basename(resolved_text_path),
            mode=mode.lower(),
            f_skip=f_skip,
            offset=offset,
            rune_count=len(cipher_indices),
            key_stream_len=len(key_stream),
            score=round(score, 4),
            passed=passed,
            runes=plain_str.runes if hasattr(plain_str, "runes") else "".join(index_to_rune(p) for p in plain_indices),
            plain_latin=str(plain_str),
        )
        if file_meta:
            res.update(file_meta)
        return res

    def run_running_key_scan(
        self,
        page_target: str,
        ref_dir: Optional[str] = None,
        step: int = 1,
        top_k: int = 5,
        force: bool = False,
        f_skip: bool = False,
        depth: bool = False,
        max_drift: int = 8,
        dedup_db_path: Optional[str] = None,
        progress_callback: Optional[Callable[[Any], None]] = None,
        cancel_event: Optional[Any] = None,
    ) -> RunningKeyScanResult:
        """Scan canonical reference texts against target page, or run skip-tolerant depth alignment."""
        if depth:
            from ciphers.depth_align import scan_multi_page_depth

            pages_map: Dict[str, List[int]] = {}
            tokens = [tok.strip() for tok in str(page_target).split(",") if tok.strip()]
            if len(tokens) >= 2:
                for tok in tokens:
                    p_str, _ = self._resolve_cipher_input(tok)
                    idx = text_to_rune_indices(p_str)
                    if idx:
                        pages_map[tok] = idx
            else:
                payload, file_meta = self._resolve_cipher_input(page_target)
                base_idx = text_to_rune_indices(payload)
                if base_idx:
                    base_name = file_meta.get("source_file", page_target) if file_meta else str(page_target)
                    pages_map[base_name] = base_idx
                    # Pair against up to 8 corpus rune pages
                    for cand_path in sorted(glob.glob(os.path.join(CORPUS_DIR, "page_*_runes.md")))[:8]:
                        cname = os.path.basename(cand_path)
                        if cname == base_name:
                            continue
                        extracted = self._extract_file_runes(cand_path)
                        if extracted and extracted[0]:
                            cidx = text_to_rune_indices(extracted[0])
                            if cidx:
                                pages_map[cname] = cidx

            if len(pages_map) < 2:
                return RunningKeyScanResult(error="Depth alignment requires at least 2 resolvable pages")

            depth_res = scan_multi_page_depth(
                pages_map,
                max_drift=max(1, int(max_drift)),
                top_k=top_k,
                cancel_event=cancel_event,
            )
            return RunningKeyScanResult(
                page=page_target,
                ref_dir=CORPUS_DIR,
                rune_count=sum(len(v) for v in pages_map.values()),
                step=step,
                top_k=top_k,
                depth=True,
                max_drift=int(max_drift),
                depth_alignments=depth_res,
                candidates=[],
            )

        payload, file_meta = self._resolve_cipher_input(page_target)
        cipher_indices = text_to_rune_indices(payload)
        if not cipher_indices:
            return RunningKeyScanResult(error=f"No valid runes found in target: {page_target}")

        target_dir = ref_dir or RUNNING_KEY_REFERENCE_DIR
        if not os.path.exists(target_dir):
            return RunningKeyScanResult(error=f"Reference directory not found: {target_dir}")

        page_label = file_meta.get("source_file", page_target) if file_meta else page_target
        if dedup_db_path is None:
            from agents.ledger import get_db_path
            effective_db = get_db_path()
        else:
            effective_db = dedup_db_path

        candidates = scan_reference_directory(
            cipher_indices=cipher_indices,
            ref_dir=target_dir,
            f_skips=[False, True] if f_skip else [False],
            step=step,
            top_k=top_k,
            progress_callback=progress_callback,
            cancel_event=cancel_event,
            dedup_db_path=effective_db or None,
            force_rerun=force,
            page_id=page_label,
        )

        for c in candidates:
            log_running_key_attempt_to_ledger(
                page=page_label,
                source_text=c.get("source_file", ""),
                mode=c.get("mode", "sub"),
                f_skip=c.get("f_skip", False),
                offset=c.get("offset", 0),
                score=c.get("score", 0.0),
                plaintext=c.get("plaintext", ""),
                passed=c.get("passed", False),
                db_path=effective_db or None,
            )

        res = RunningKeyScanResult(
            page=page_target,
            ref_dir=target_dir,
            rune_count=len(cipher_indices),
            step=step,
            top_k=top_k,
            candidates=candidates,
        )
        if file_meta:
            res.update(file_meta)
        return res

    def run_key_sweep(
        self,
        page_target: str,
        wordlist_path: Optional[str] = None,
        mode: str = "sub",
        period: Optional[int] = None,
        f_skip: bool = False,
        include_rotations: bool = False,
        include_variants: bool = False,
        top_k: int = 10,
        force: bool = False,
        use_metal: bool = True,
        dedup_db_path: Optional[str] = None,
    ) -> KeySweepResult:
        """Batch-test many keys at once with Metal/T-table scoring and TestedKeySet dedup."""
        import heapq
        import time
        from agents.ledger import TestedKeySet, _fp64, get_db_path
        from ciphers.metal_accel import is_metal_available, metal_score_keys_batch

        t0 = time.perf_counter()
        payload, file_meta = self._resolve_cipher_input(page_target)
        tax = _get_taxonomy()
        cipher_indices = tax.clean_runes_to_indices(payload)
        if not cipher_indices:
            return KeySweepResult(error=f"No valid runes found in target: {page_target}")

        mode_norm = (mode or "sub").strip().lower()
        if mode_norm not in ("sub", "add", "beaufort"):
            return KeySweepResult(error=f"Unsupported mode '{mode}'. Use sub, add, or beaufort.")

        raw_keys: List[str] = []
        if wordlist_path:
            if not os.path.isfile(wordlist_path):
                return KeySweepResult(error=f"Wordlist file not found: {wordlist_path}")
            with open(wordlist_path, "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    w = line.strip()
                    if w and not w.startswith("#"):
                        raw_keys.append(w)
        else:
            raw_keys = list(get_extended_dictionary())

        # Convert candidate words to Z_29 rune shift vectors FIRST (never slice Latin strings before digraph conversion)
        parsed_keys: List[Tuple[str, List[int], bool]] = []
        if include_variants:
            from ciphers.lexicon import generate_all_key_variants
            for w in raw_keys:
                if any(c in INDEX_BY_RUNE for c in w):
                    base_shifts = [INDEX_BY_RUNE[c] for c in w if c in INDEX_BY_RUNE]
                    if not base_shifts:
                        continue
                    seen_v: Set[Tuple[int, ...]] = set()
                    base_list = [
                        ("FORWARD", base_shifts),
                        ("REVERSED", base_shifts[::-1]),
                        ("ATBASH", [(28 - x) % 29 for x in base_shifts]),
                        ("REVERSED_ATBASH", [(28 - x) % 29 for x in base_shifts][::-1]),
                    ]
                    expanded_v: List[Tuple[str, List[int], bool]] = []
                    for lbl, sh in base_list:
                        t_sh = tuple(sh)
                        if t_sh not in seen_v:
                            seen_v.add(t_sh)
                            v_label = w if lbl == "FORWARD" else f"{w}_{lbl}"
                            expanded_v.append((v_label, sh, lbl == "FORWARD"))
                    if include_rotations:
                        for base_lbl, base_sh, _ in list(expanded_v):
                            for r in range(1, len(base_sh)):
                                rot_sh = base_sh[r:] + base_sh[:r]
                                t_rot = tuple(rot_sh)
                                if t_rot not in seen_v:
                                    seen_v.add(t_rot)
                                    expanded_v.append((f"{base_lbl}_ROT{r}", rot_sh, False))
                    parsed_keys.extend(expanded_v)
                else:
                    for v in generate_all_key_variants(
                        w,
                        include_rotations=include_rotations,
                        exclude_variant_beaufort=True,
                    ):
                        is_fwd = v["label"] == "FORWARD"
                        v_label = w if is_fwd else f"{w}_{v['label']}"
                        parsed_keys.append((v_label, list(v["shifts"]), is_fwd))
        else:
            for w in raw_keys:
                has_r = any(c in INDEX_BY_RUNE for c in w)
                runes = w if has_r else latin_to_rune(w)
                shifts = [INDEX_BY_RUNE[c] for c in runes if c in INDEX_BY_RUNE]
                if not shifts:
                    continue
                parsed_keys.append((w, shifts, True))
                if include_rotations and len(shifts) > 1:
                    seen_rot: Set[Tuple[int, ...]] = {tuple(shifts)}
                    for r in range(1, len(shifts)):
                        rot_shifts = shifts[r:] + shifts[:r]
                        t_rot = tuple(rot_shifts)
                        if t_rot not in seen_rot:
                            seen_rot.add(t_rot)
                            parsed_keys.append((f"{w}_ROT{r}", rot_shifts, False))

        if not parsed_keys:
            return KeySweepResult(error="No valid keys could be parsed into GF(29) rune shifts.")

        if period is not None and period > 0:
            periods = [int(period)]
        else:
            consensus = tax.consensus_key_length_estimation(payload, max_period=30)
            periods = [int(p) for p, _, _ in consensus[:3]] or [len(parsed_keys[0][1])]

        page_label = file_meta.get("source_file", page_target) if file_meta else page_target
        effective_db = get_db_path() if dedup_db_path is None else dedup_db_path
        cipher_family = f"vigenere_{mode_norm}{'_fskip' if f_skip else ''}"
        key_set = (
            TestedKeySet.load(page_label, cipher_family, db_path=effective_db)
            if effective_db
            else None
        )

        total_keys = len(parsed_keys) * len(periods)
        skipped_dedup = 0
        tested_count = 0
        new_hashes: List[int] = []
        seen_hashes: Set[int] = set()
        top_heap: List[Tuple[float, int, str, List[int], bool]] = []
        metal_ok = use_metal and is_metal_available()

        for p in periods:
            # Reuse compute_t_table for all 3 modes:
            # sub: (c - k) % 29; add: (c - (-k)) % 29; beaufort: ((-c) - (-k)) % 29
            base_cipher = [(-c) % 29 for c in cipher_indices] if mode_norm == "beaufort" else cipher_indices
            t_table = tax.compute_t_table(base_cipher, p)
            negate_key = mode_norm in ("add", "beaufort")

            batch_keys: List[Tuple[str, List[int], bool]] = []
            batch_shifts: List[List[int]] = []

            def _flush_batch() -> None:
                nonlocal tested_count
                if not batch_keys:
                    return
                if metal_ok:
                    scores = metal_score_keys_batch(t_table, batch_shifts, p)
                else:
                    scores = [
                        round(sum(t_table[i][s[i % len(s)]] for i in range(p)) / p, 4)
                        for s in batch_shifts
                    ]
                for (k_str, orig_shifts, is_fwd), sc in zip(batch_keys, scores):
                    tested_count += 1
                    item = (float(sc), p, k_str, orig_shifts, is_fwd)
                    if len(top_heap) < top_k:
                        heapq.heappush(top_heap, item)
                    elif item[0] > top_heap[0][0]:
                        heapq.heapreplace(top_heap, item)
                batch_keys.clear()
                batch_shifts.clear()

            for k_str, orig_shifts, is_fwd in parsed_keys:
                shift_sig = ",".join(str(x) for x in orig_shifts)
                h = _fp64(
                    page=key_set.page if key_set else str(page_label),
                    cipher_family=cipher_family,
                    mode=mode_norm,
                    key_or_offset=f"{shift_sig}@p{p}",
                    f_skip=f_skip,
                )
                if h in seen_hashes:
                    skipped_dedup += 1
                    continue
                if key_set is not None and not force and key_set.contains(h):
                    skipped_dedup += 1
                    continue
                seen_hashes.add(h)
                new_hashes.append(h)

                eval_shifts = [(-s) % 29 for s in orig_shifts] if negate_key else orig_shifts
                batch_keys.append((k_str, orig_shifts, is_fwd))
                batch_shifts.append(eval_shifts)
                if len(batch_keys) >= 50000:
                    _flush_batch()
            _flush_batch()

        if key_set is not None and new_hashes:
            key_set.add_and_save(new_hashes, db_path=effective_db)

        top_heap.sort(key=lambda x: -x[0])
        candidates: List[Dict[str, Any]] = []
        n_ciph = len(cipher_indices)
        for t_score, p, k_str, orig_shifts, is_fwd in top_heap:
            k_len = len(orig_shifts)
            eff_shifts = [orig_shifts[i % k_len] for i in range(p)]
            canon_lbl = k_str.upper() if (is_fwd and not include_rotations and k_len == p) else None
            dec_indices = _decode_key_sweep_indices(
                cipher_indices,
                eff_shifts,
                mode_norm,
                f_skip,
                canonical_key_label=canon_lbl,
            )

            comp_score = round(float(tax.score_composite_runes(dec_indices)), 4)
            plain_latin = decode_runes("".join(index_to_rune(idx) for idx in dec_indices))
            passed = bool(comp_score >= GATEKEEPER_THRESHOLD)
            candidates.append({
                "key": k_str,
                "period": p,
                "mode": mode_norm,
                "f_skip": f_skip,
                "t_score": round(t_score, 4),
                "score": comp_score,
                "passed": passed,
                "plaintext": plain_latin,
            })

        candidates.sort(key=lambda x: (-x["score"], -x["t_score"]))
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        res = KeySweepResult(
            page=page_target,
            rune_count=n_ciph,
            mode=mode_norm,
            f_skip=f_skip,
            periods=periods,
            total_keys=total_keys,
            skipped_dedup=skipped_dedup,
            tested_count=tested_count,
            elapsed_ms=elapsed_ms,
            top_k=top_k,
            candidates=candidates[:top_k],
        )
        if file_meta:
            res.update(file_meta)
        return res

    def run_lexicon(self, action: str = "phrases", limit: int = 50) -> LexiconResult:
        """Inspect master vocabulary and philosophical phrases."""
        action_norm = action.lower().strip() if action else "phrases"
        if action_norm in ("phrase", "phrases"):
            items = generate_philosophical_phrases()
            return LexiconResult(action="phrases", items=items[:limit], total=len(items), limit=limit)
        elif action_norm in ("word", "words"):
            items = get_master_dictionary()
            return LexiconResult(action="words", items=items[:limit], total=len(items), limit=limit)
        elif action_norm in ("extended", "full"):
            items = get_extended_dictionary()
            return LexiconResult(action="extended", items=items[:limit], total=len(items), limit=limit)
        else:
            phrases = generate_philosophical_phrases()
            words = get_master_dictionary()
            return LexiconResult(action="all", phrases=phrases[:limit], words=words[:limit], total_phrases=len(phrases), total_words=len(words), limit=limit)

    def run_opsec(self, target: str) -> OpsecResult:
        """Inspect file or text for PGP 7A35090F signature and entropy features."""
        file_info = None
        content = target

        if os.path.isfile(target):
            file_info = inspect_file_headers(target)
            try:
                with open(target, "r", encoding="utf-8", errors="ignore") as f:
                    content = f.read()
            except Exception as e:
                return OpsecResult(error=f"Failed to read file {target}: {e}", target=target)

        pgp_res = inspect_pgp_text(content)
        features = extract_signal_features(content)
        features["is_high_entropy"] = is_high_entropy(content)

        return OpsecResult(
            target=target,
            is_file=file_info is not None,
            file_info=file_info,
            pgp=pgp_res,
            features=features,
        )

    def run_layout(self, target: str = "all") -> Dict[str, Any]:
        """Run layout side-channel mutual information analysis or calibration."""
        lay = _get_layout()
        t = str(target).strip().lower()
        if t in ("all", "calibrate", "calibration"):
            res = lay.calibrate_solved_pages()
            if self.ws and hasattr(self.ws, "print_layout_calibration"):
                self.ws.print_layout_calibration(res)
            return res
        else:
            canon_map = {
                "0": 0, "00": 0, "warning": 0, "a_warning": 0, "page_00": 0,
                "1": 1, "01": 1, "welcome": 1,
                "2": 2, "02": 2,
                "12": 12, "koan2": 12, "koan_2": 12,
                "13": 13,
                "71": 71, "an_end": 71,
            }
            norm_target = re.sub(r"^page_?", "", t)
            key_label = None
            key_input: Any = None
            if norm_target in canon_map:
                pid = canon_map[norm_target]
                stream = lay.extract_layout_stream(pid, prefer_solved=False)
                key_input = lay._derive_canonical_page_keystream(pid, stream.symbols)
                key_label = {
                    0: "Atbash (2c+1)",
                    1: "DIVINITY",
                    2: "DIVINITY",
                    12: "FIRFUMFERENFE",
                    13: "FIRFUMFERENFE",
                    71: "phi(primes)",
                }[pid]
            else:
                stream = lay.extract_layout_stream(target, prefer_solved=False)

            feat_results = lay.analyze_all_features(stream, keystream=key_input)
            data = {
                "target": target,
                "stream": stream,
                "known_key": key_label,
                "features": {k: v.to_dict() for k, v in feat_results.items()},
            }
            if self.ws and hasattr(self.ws, "print_layout_page"):
                self.ws.print_layout_page(data)
            return data

    def _target_indices(self, target: str) -> Tuple[List[int], Optional[dict], str]:
        payload, file_meta = self._resolve_cipher_input(target)
        has_runes = any(c in INDEX_BY_RUNE for c in payload)
        runes = payload if has_runes else latin_to_rune(payload)
        indices = [INDEX_BY_RUNE[c] for c in runes if c in INDEX_BY_RUNE]
        return indices, file_meta, payload

    def run_hill(
        self,
        target: str,
        dim: int = 2,
        allow_affine: bool = True,
        phase_all: bool = False,
        top_k: int = 5,
        cancel_event: Optional[Any] = None,
        progress_callback: Optional[Callable[[Any], None]] = None,
    ) -> HillResult:
        from ciphers.hill29 import sweep_hill_ciphertext_only

        indices, file_meta, _ = self._target_indices(target)
        phases = range(dim) if phase_all else (0,)
        res = sweep_hill_ciphertext_only(
            indices,
            dim=dim,
            allow_affine=allow_affine,
            phase_offsets=phases,
            top_k=top_k,
            cancel_event=cancel_event,
            progress_callback=progress_callback,
        )
        for cand in res.get("candidates", []):
            cand["plaintext_latin"] = decode_runes("".join(index_to_rune(i) for i in cand.get("dec_indices", [])))
        res["target_input"] = target
        if file_meta:
            res.update(file_meta)
        return HillResult(res)

    def run_sbox(
        self,
        target: str,
        families: Optional[Tuple[str, ...]] = None,
        top_k: int = 10,
        cancel_event: Optional[Any] = None,
        progress_callback: Optional[Callable[[Any], None]] = None,
    ) -> SboxResult:
        from ciphers.spectral_sbox import sweep_nonlinear_z29

        indices, file_meta, _ = self._target_indices(target)
        fams = families if families else ("affine_inverse", "power_affine", "mobius")
        res = sweep_nonlinear_z29(
            indices,
            families=fams,
            top_k=top_k,
            cancel_event=cancel_event,
            progress_callback=progress_callback,
        )
        for cand in res.get("candidates", []):
            cand["plaintext_latin"] = decode_runes("".join(index_to_rune(i) for i in cand.get("dec_indices", [])))
        res["target_input"] = target
        if file_meta:
            res.update(file_meta)
        return SboxResult(res)

    def run_oracle(
        self,
        target: str,
        n_surrogates: int = 100,
        seed: int = 3301,
        calibrated_controls: bool = False,
    ) -> OracleEvalResult:
        from ciphers.oracle_eval import (
            calibrated_control_gap,
            evaluate_multiregister_oracle,
            split_half_table_generalization_gap,
        )

        indices, file_meta, _ = self._target_indices(target)
        res = evaluate_multiregister_oracle(indices, n_surrogates=n_surrogates, seed=seed)
        if calibrated_controls:
            def _oracle_solver_fn(seq: List[int], budget: int) -> float:
                return float(evaluate_multiregister_oracle(seq, n_surrogates=max(5, min(20, budget)), seed=seed)["best_z_score"])
            res["calibrated_controls"] = {
                "control_gap": calibrated_control_gap(indices, _oracle_solver_fn, budget=max(10, min(25, n_surrogates)), seed=seed),
                "split_half": split_half_table_generalization_gap(indices, seed=seed),
            }
        res["target_input"] = target
        if file_meta:
            res.update(file_meta)
        return OracleEvalResult(res)

    def run_stego_dct(
        self,
        filepath: str,
        prefer_native: bool = True,
        include_incompat: bool = False,
    ) -> StegoDctResult:
        from ciphers.stego_dct import (
            UnsupportedJpegModeError,
            detect_incompatible_jpeg_blocks,
            extract_text_stego_channels,
            fridrich_outguess02_blockiness,
            jpeg_f5_shrinkage_test,
            jpeg_pov_chi2_jsteg,
        )

        if not os.path.isfile(filepath):
            return StegoDctResult({"target": filepath, "error": f"File not found: {filepath}"})

        with open(filepath, "rb") as fh:
            raw = fh.read()

        if raw[:2] == b"\xFF\xD8":
            try:
                og = fridrich_outguess02_blockiness(raw, prefer_native=prefer_native)
                pov = jpeg_pov_chi2_jsteg(raw, prefer_native=prefer_native)
                f5 = jpeg_f5_shrinkage_test(raw, prefer_native=prefer_native)
                payload = {
                    "target": filepath,
                    "is_jpeg": True,
                    "outguess02": og,
                    "pov_jsteg": pov,
                    "f5_shrinkage": f5,
                    "text_channels": None,
                }
                if include_incompat:
                    payload["incompat_blocks"] = detect_incompatible_jpeg_blocks(raw, prefer_native=prefer_native)
                return StegoDctResult(payload)
            except UnsupportedJpegModeError as exc:
                return StegoDctResult({"target": filepath, "is_jpeg": True, "error": str(exc)})

        return StegoDctResult(
            {
                "target": filepath,
                "is_jpeg": False,
                "outguess02": None,
                "pov_jsteg": None,
                "f5_shrinkage": None,
                "text_channels": extract_text_stego_channels(raw),
            }
        )

    def run_nist_f29(
        self,
        target: str,
        dim: int = 4,
        n_perm: int = 200,
        seed: int = 3301,
        cancel_event: Optional[Any] = None,
    ) -> NistF29Result:
        from ciphers.nist_f29 import f29_matrix_rank_exact_binomial, f29_spectral_blue_noise_test

        indices, file_meta, _ = self._target_indices(target)
        res = {
            "target_input": target,
            "matrix_rank": f29_matrix_rank_exact_binomial(indices, dim=dim),
            "spectral_blue_noise": f29_spectral_blue_noise_test(
                indices, n_perm=n_perm, seed=seed, cancel_event=cancel_event
            ),
        }
        if file_meta:
            res.update(file_meta)
        return NistF29Result(res)
