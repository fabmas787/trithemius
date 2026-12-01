"""
Typed result domain objects for Trithemius cryptanalytic operations.
Provides 100% dictionary backward compatibility alongside typed attribute access.
"""

from typing import Any, Dict, List, Optional


class TypedResult(dict):
    """
    Base domain result object providing dual dictionary and attribute access.
    Guarantees seamless zero-regression interoperability with legacy dict consumers.
    """

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)

    def __getattr__(self, name: str) -> Any:
        try:
            return self[name]
        except KeyError:
            raise AttributeError(f"'{type(self).__name__}' object has no attribute '{name}'")

    def __setattr__(self, name: str, value: Any) -> None:
        self[name] = value

    def __delattr__(self, name: str) -> None:
        try:
            del self[name]
        except KeyError:
            raise AttributeError(f"'{type(self).__name__}' object has no attribute '{name}'")

    def to_dict(self) -> Dict[str, Any]:
        """Return a clean standard Python dictionary representation."""
        return dict(self)


class GematriaResult(TypedResult):
    """Result of Gematria Primus prime sum, totient, and factor evaluation."""
    input: str
    text: str
    has_runes: bool
    runes: str
    decoded_latin: str
    direct_latin: str
    prime_sum: int
    totient: int
    is_prime: bool
    prime_factors: List[int]
    word_sums: List[Any]
    atbash_runes: str
    atbash_latin: str


class AtbashResult(TypedResult):
    """Result of Modulo-29 Atbash and Caesar-shifted reflection decryption."""
    input: str
    shift: int
    method: str
    result_runes: str
    decoded_latin: str
    ioc: float
    metrics: Dict[str, Any]


class VigenereResult(TypedResult):
    """Result of Modulo-29 / Modulo-26 Vigenère encryption or decryption."""
    mode: str
    alphabet: str
    input: str
    key: str
    f_skip: bool
    skip_indices: Optional[List[int]]
    result: str
    decoded_latin: str
    ioc: float
    metrics: Dict[str, Any]


class TotientStreamResult(TypedResult):
    """Result of Liber Primus Prime Totient Stream Cipher operation."""
    mode: str
    input: str
    offset: int
    f_skip: bool
    skip_indices: Optional[List[int]]
    result_runes: str
    decoded_latin: str
    ioc: float
    metrics: Dict[str, Any]


class SolveResult(TypedResult):
    """Result of Liber Primus canonical page verification and solution testing."""
    id: Optional[str]
    title: Optional[str]
    verified: Optional[bool]
    method: Optional[str]
    key: Optional[str]
    total: Optional[int]
    passed: Optional[int]
    failed: Optional[int]
    all_passed: Optional[bool]
    results: Optional[Dict[str, Any]]


class CrackResult(TypedResult):
    """Result of GF(29) cryptanalytic cascade solver."""
    target_input: str
    candidates: List[Dict[str, Any]]
    best_candidate: Optional[Dict[str, Any]]


class HardwareResult(TypedResult):
    """Result of system hardware telemetry inspection."""
    metal_gpu: Optional[Dict[str, Any]]
    neural_engine: Optional[Dict[str, Any]]
    benchmark: Optional[Dict[str, Any]]
    error: Optional[str]


class LedgerResult(TypedResult):
    """Result of ledger trial attempts query."""
    page: Optional[str]
    stats: Optional[Dict[str, Any]]
    similar_hypotheses: Optional[List[Dict[str, Any]]]
    error: Optional[str]


class TriageResult(TypedResult):
    """Result of statistical triage and cipher classification."""
    target_input: str
    classification: Optional[str]
    ioc: Optional[float]
    entropy: Optional[float]
    recommendations: Optional[List[str]]


class PeriodResult(TypedResult):
    """Result of key length consensus and periodogram comb scan."""
    target_input: str
    periods: List[Any]
    top_period: int


class CribResult(TypedResult):
    """Result of sliding crib search and implied key recovery."""
    target_input: str
    crib: str
    hits: List[Dict[str, Any]]
    total_tested: int


class RunningKeyResult(TypedResult):
    """Result of running key decryption against reference text."""
    target_page: str
    source_file: str
    source_file_basename: str
    mode: str
    f_skip: bool
    offset: int
    rune_count: int
    key_stream_len: int
    score: float
    passed: bool
    runes: str
    plain_latin: str


class RunningKeyScanResult(TypedResult):
    """Result of automated running key directory scan."""
    page: str
    ref_dir: str
    rune_count: int
    step: int
    top_k: int
    candidates: List[Dict[str, Any]]


class KeySweepResult(TypedResult):
    """Result of batch dictionary/wordlist key sweep with TestedKeySet dedup."""
    page: str
    rune_count: int
    mode: str
    f_skip: bool
    periods: List[int]
    total_keys: int
    skipped_dedup: int
    tested_count: int
    elapsed_ms: float
    top_k: int
    candidates: List[Dict[str, Any]]


class LexiconResult(TypedResult):
    """Result of philosophical lexicon generation or vocabulary lookup."""
    action: str
    limit: int
    items: Optional[List[str]]
    phrases: Optional[List[str]]
    words: Optional[List[str]]
    total: Optional[int]


class OpsecResult(TypedResult):
    """Result of PGP verification and file header inspection."""
    target: str
    is_file: bool
    file_info: Optional[Dict[str, Any]]
    pgp: Optional[Dict[str, Any]]
    features: Optional[Dict[str, Any]]
    error: Optional[str]


class StatusResult(TypedResult):
    """Result of workstation system telemetry and health probe."""
    profile_desc: str
    corpus_files: int
    pgp_key_id: str
    pgp_fingerprint: str


class SkipBeamResult(TypedResult):
    """Result of anti-repeat skip-aware beam decryption or Plant-and-Recover run."""
    target_input: str
    candidates: List[Dict[str, Any]]


class HillResult(TypedResult):
    """Result of GF(29) ciphertext-only Hill/Affine Hill solver."""
    target_input: str
    dim: int
    n_tested_hypotheses: int
    candidates: List[Dict[str, Any]]


class SboxResult(TypedResult):
    """Result of GF(29) disjoint non-linear S-Box sweep."""
    target_input: str
    n_tested_hypotheses: int
    z_crit: float
    candidates: List[Dict[str, Any]]


class SpectralMascResult(TypedResult):
    """Result of spectral V-C partition and 5/6-gram Nuhn-Ney beam MASC solver."""
    target_input: str
    dec_indices: List[int]
    score: float


class OracleEvalResult(TypedResult):
    """Result of 5-register statistical oracle evaluation."""
    target_input: str
    best_register: Optional[str]
    best_z_score: float
    z_crit: float
    passes_any: bool
    registers: Dict[str, Any]


class StegoDctResult(TypedResult):
    """Result of JPEG DCT Fridrich OutGuess 0.2, PoV, F5, or text steganalysis."""
    target: str
    outguess02: Optional[Dict[str, Any]]
    pov_jsteg: Optional[Dict[str, Any]]
    f5_shrinkage: Optional[Dict[str, Any]]
    text_channels: Optional[Dict[str, Any]]


class NistF29Result(TypedResult):
    """Result of GF(29) matrix rank exact binomial and AR(1) blue-noise spectral suite."""
    target_input: str
    matrix_rank: Dict[str, Any]
    spectral_blue_noise: Dict[str, Any]


class Transposition2DResult(TypedResult):
    """Result of 2D/split route transposition scan."""
    target_input: str
    n_tested_hypotheses: int
    candidates: List[Dict[str, Any]]
