#!/usr/bin/env python3
"""
Trithemius — Unified Terminal Cryptanalytic Workstation Kernel.
Clean modular orchestrator composing domain services:
- ciphers: CipherService
- corpus: CorpusService
- system: SystemService
"""

import os
import sys
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

BASE_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from workstation.settings import current as current_settings
from workstation.ui.formatters import ConsoleRenderer
from workstation.core.results import (
    GematriaResult,
    AtbashResult,
    VigenereResult,
    TotientStreamResult,
    SolveResult,
    CrackResult,
    HardwareResult,
    LedgerResult,
    TriageResult,
    PeriodResult,
    CribResult,
    RunningKeyResult,
    RunningKeyScanResult,
    KeySweepResult,
    LexiconResult,
    OpsecResult,
    StatusResult,
    HillResult,
    SboxResult,
    OracleEvalResult,
    StegoDctResult,
    NistF29Result,
    ExactCpsatResult,
)
from workstation.services.corpus_service import CorpusService
from workstation.services.system_service import SystemService

CORPUS_DIR = os.path.join(BASE_DIR, "corpus")
DB_DIR = os.path.join(BASE_DIR, "vectordb")


class TerminalWorkstation:
    """
    Unified Cryptanalytic Workstation orchestrator.
    Composes specialized domain services while exposing an identical public API.
    """

    COMMAND_DOCS = ConsoleRenderer.COMMAND_DOCS

    def __init__(
        self,
        low_spec: Optional[bool] = False,
        renderer: Optional[Any] = None,
    ) -> None:
        settings = current_settings()
        self.low_spec = bool(low_spec) if low_spec is not None else settings.low_spec
        if self.low_spec:
            settings.low_spec = True

        self.ui = renderer if renderer is not None else ConsoleRenderer()
        self.last_calc_steps: List[Dict[str, Any]] = []

        # Domain Services Composition (ciphers is lazy-loaded to keep CLI cold-start < 50ms)
        self._ciphers: Optional[Any] = None
        self.corpus = CorpusService(self)
        self.system = SystemService(self)

    @property
    def ciphers(self) -> Any:
        if self._ciphers is None:
            from workstation.services.cipher_service import CipherService
            self._ciphers = CipherService(self)
        return self._ciphers

    @ciphers.setter
    def ciphers(self, val: Any) -> None:
        self._ciphers = val

    def __getattr__(self, name: str) -> Any:
        if name.startswith("print_") or name in ("render_json", "print_json"):
            return getattr(self.ui, name)
        raise AttributeError(f"'{type(self).__name__}' object has no attribute '{name}'")

    def repl(self, ui_mode: Optional[bool] = None) -> None:
        from workstation.ui.repl import run_repl
        return run_repl(self, ui_mode=ui_mode)

    # -------------------------------------------------------------------------
    # Cryptanalytic Operations (Delegated to CipherService)
    # -------------------------------------------------------------------------

    def run_gematria(self, text: str) -> GematriaResult:
        return self.ciphers.run_gematria(text)

    def run_atbash(self, text: str, shift: int = 0) -> AtbashResult:
        return self.ciphers.run_atbash(text, shift=shift)

    def run_vigenere(
        self,
        mode: str,
        text: str,
        key: str,
        f_skip: bool = False,
        skip_indices: Optional[Set[int]] = None,
    ) -> VigenereResult:
        return self.ciphers.run_vigenere(mode, text, key, f_skip=f_skip, skip_indices=skip_indices)

    def run_totient_stream(
        self,
        mode: str,
        text: str,
        offset: int = 0,
        f_skip: bool = False,
        skip_indices: Optional[Set[int]] = None,
        preserve_separators: bool = True,
    ) -> TotientStreamResult:
        return self.ciphers.run_totient_stream(
            mode,
            text,
            offset=offset,
            f_skip=f_skip,
            skip_indices=skip_indices,
            preserve_separators=preserve_separators,
        )

    def run_totient(self, *args: Any, **kwargs: Any) -> TotientStreamResult:
        return self.ciphers.run_totient(*args, **kwargs)

    def run_solve(self, target: str = "all", verbose: bool = False) -> SolveResult:
        return self.ciphers.run_solve(target, verbose=verbose)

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
        extra_kwargs = {}
        if auto or timeout is not None or algebraic or rsa_audit or ecc_stream:
            extra_kwargs["auto"] = auto
            extra_kwargs["timeout"] = timeout
        res = self.ciphers.run_crack(
            target,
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
            zlead=zlead,
            mc_mode=mc_mode,
            use_glm=use_glm,
            use_donation_fdr=use_donation_fdr,
            interrupter_mode=interrupter_mode,
            algebraic=algebraic,
            rsa_audit=rsa_audit,
            ecc_stream=ecc_stream,
            max_degree=max_degree,
            max_monomials=max_monomials,
            max_steps=max_steps,
            ecc_prime=ecc_prime,
            ecc_curve=ecc_curve,
            progress_callback=progress_callback,
            cancel_event=cancel_event,
            **extra_kwargs,
        )
        if isinstance(res, dict) and "calc_steps" in res:
            self.last_calc_steps = res.get("calc_steps", [])
        return res

    def run_crack_batch(
        self,
        timeout: float = 180.0,
        pages: Optional[str] = None,
        dry_run: bool = False,
        max_pages: Optional[int] = None,
        resume: bool = False,
        batch_id: Optional[str] = None,
        retry_timed_out: bool = False,
        export_report: bool = False,
        seed: Optional[int] = None,
        use_metal: bool = True,
        use_ane: bool = True,
        top_k: int = 5,
    ) -> Dict[str, Any]:
        """Lazily delegate unattended batch sweep to BatchCrackRunner."""
        from workstation.services.batch_crack_service import BatchCrackRunner

        return BatchCrackRunner().run(
            timeout=timeout,
            pages=pages,
            dry_run=dry_run,
            max_pages=max_pages,
            resume=resume or retry_timed_out,
            batch_id=batch_id,
            retry_timed_out=retry_timed_out,
            export_report=export_report,
            seed=seed,
            use_metal=use_metal,
            use_ane=use_ane,
            top_k=top_k,
        )

    def run_triage(self, target: str, falsify: bool = False) -> TriageResult:
        return self.ciphers.run_triage(target, falsify=falsify)

    def run_period(self, target: str, max_period: int = 30) -> PeriodResult:
        return self.ciphers.run_period(target, max_period=max_period)

    def run_crib(self, target: str, crib: str, fuzzy: bool = False, max_skips: int = 0) -> CribResult:
        return self.ciphers.run_crib(target, crib, fuzzy=fuzzy, max_skips=max_skips)

    def run_running_key(
        self,
        page_target: str,
        text_path: str,
        mode: str = "sub",
        f_skip: bool = False,
        offset: int = 0,
    ) -> RunningKeyResult:
        return self.ciphers.run_running_key(page_target, text_path, mode=mode, f_skip=f_skip, offset=offset)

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
        return self.ciphers.run_running_key_scan(
            page_target,
            ref_dir=ref_dir,
            step=step,
            top_k=top_k,
            force=force,
            f_skip=f_skip,
            depth=depth,
            max_drift=max_drift,
            dedup_db_path=dedup_db_path,
            progress_callback=progress_callback,
            cancel_event=cancel_event,
        )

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
        return self.ciphers.run_key_sweep(
            page_target,
            wordlist_path=wordlist_path,
            mode=mode,
            period=period,
            f_skip=f_skip,
            include_rotations=include_rotations,
            include_variants=include_variants,
            top_k=top_k,
            force=force,
            use_metal=use_metal,
            dedup_db_path=dedup_db_path,
        )

    def run_explain(self) -> List[Dict[str, Any]]:
        return getattr(self, "last_calc_steps", [])

    def run_lexicon(self, action: str = "phrases", limit: int = 50) -> LexiconResult:
        return self.ciphers.run_lexicon(action=action, limit=limit)

    def run_opsec(self, target: str) -> OpsecResult:
        return self.ciphers.run_opsec(target)

    def run_layout(self, target: str = "all") -> Dict[str, Any]:
        return self.ciphers.run_layout(target)

    def run_hill(self, *args: Any, **kwargs: Any) -> HillResult:
        return self.ciphers.run_hill(*args, **kwargs)

    def run_sbox(self, *args: Any, **kwargs: Any) -> SboxResult:
        return self.ciphers.run_sbox(*args, **kwargs)

    def run_oracle(self, *args: Any, **kwargs: Any) -> OracleEvalResult:
        return self.ciphers.run_oracle(*args, **kwargs)

    def run_stego_dct(self, *args: Any, **kwargs: Any) -> StegoDctResult:
        return self.ciphers.run_stego_dct(*args, **kwargs)

    def run_nist_f29(self, *args: Any, **kwargs: Any) -> NistF29Result:
        return self.ciphers.run_nist_f29(*args, **kwargs)

    def run_algebraic(self, *args: Any, **kwargs: Any) -> CrackResult:
        res = self.ciphers.run_algebraic(*args, **kwargs)
        if isinstance(res, dict) and "calc_steps" in res:
            self.last_calc_steps = res.get("calc_steps", [])
        return res

    def run_rsa_audit(self, *args: Any, **kwargs: Any) -> CrackResult:
        res = self.ciphers.run_rsa_audit(*args, **kwargs)
        if isinstance(res, dict) and "calc_steps" in res:
            self.last_calc_steps = res.get("calc_steps", [])
        return res

    def run_ecc_stream(self, *args: Any, **kwargs: Any) -> CrackResult:
        res = self.ciphers.run_ecc_stream(*args, **kwargs)
        if isinstance(res, dict) and "calc_steps" in res:
            self.last_calc_steps = res.get("calc_steps", [])
        return res

    def run_exact_cpsat(self, *args: Any, **kwargs: Any) -> ExactCpsatResult:
        return self.ciphers.run_exact_cpsat(*args, **kwargs)

    def print_exact_cpsat(self, res: ExactCpsatResult) -> None:
        self.ui.print_exact_cpsat(res)

    # -------------------------------------------------------------------------
    # Corpus & Document Operations (Delegated to CorpusService)
    # -------------------------------------------------------------------------

    def run_organize(self, dedup_only: bool = False) -> dict:
        return self.corpus.run_organize(dedup_only=dedup_only)

    def run_page(self, page_num: str) -> dict:
        return self.corpus.run_page(page_num)

    def run_corpus_split(self, dry_run: bool = False, force: bool = False) -> dict:
        return self.corpus.run_corpus_split(dry_run=dry_run, force=force)

    def run_corpus_normalize(self, input_file: str, output_file: Optional[str] = None) -> dict:
        return self.corpus.run_corpus_normalize(input_file, output_file=output_file)

    def run_corpus(self, action: str, target: Optional[str] = None, **kwargs: Any) -> dict:
        act = (action or "").strip().lower()
        if act == "page":
            return self.run_page(target or "00")
        if act == "organize":
            return self.run_organize(dedup_only=bool(kwargs.get("dedup", False)))
        if act == "split":
            return self.run_corpus_split(dry_run=bool(kwargs.get("dry_run", False)), force=bool(kwargs.get("force", False)))
        if act == "normalize":
            return self.run_corpus_normalize(target or "", output_file=kwargs.get("output"))
        raise ValueError(f"Unknown corpus action: {action!r}")

    # -------------------------------------------------------------------------
    # System, Hardware & Telemetry Operations (Delegated to SystemService)
    # -------------------------------------------------------------------------

    def run_hardware(self) -> HardwareResult:
        return self.system.run_hardware()

    def run_ledger(self, target: Optional[str] = None) -> LedgerResult:
        return self.system.run_ledger(target=target)

    def run_profile(self, mode: Optional[str] = None) -> bool:
        return self.system.run_profile(mode=mode)

    def run_status(self) -> StatusResult:
        return self.system.run_status()

    def run_bench(
        self,
        profile: bool = False,
        compare: str = None,
        save_baseline: str = None,
    ) -> dict:
        return self.system.run_bench(
            profile=profile,
            compare=compare,
            save_baseline=save_baseline,
        )

    def run_export(
        self,
        db_path: Optional[str] = None,
        vault_dir: Optional[str] = None,
        run_ids: Optional[list] = None,
        method: Optional[str] = None,
        outcome: Optional[str] = None,
        since: Optional[str] = None,
        include_sweeps: bool = False,
    ) -> dict:
        return self.system.run_export(
            db_path=db_path,
            vault_dir=vault_dir,
            run_ids=run_ids,
            method=method,
            outcome=outcome,
            since=since,
            include_sweeps=include_sweeps,
        )

    def run_calibrate(
        self,
        families: Optional[list] = None,
        lengths: Optional[list] = None,
        trials: int = 50,
        seed: int = 3301,
        db_path: Optional[str] = None,
    ) -> dict:
        return self.system.run_calibrate(
            families=families,
            lengths=lengths,
            trials=trials,
            seed=seed,
            db_path=db_path,
        )
