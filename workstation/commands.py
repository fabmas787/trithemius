"""
Declarative Command Specifications for Trithemius Workstation.
Shared metadata for command help, alias lookup, and tab-completion.
"""

from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple, TypedDict


AUTO_TIER_CONTROLLED_FLAGS: Tuple[Tuple[str, str], ...] = (
    ("deep", "--deep"),
    ("compound", "--compound"),
    ("f_skip", "--f-skip"),
    ("include_rotations", "--rotations"),
    ("anti_repeat", "--anti-repeat"),
    ("route_2d", "--route-2d"),
    ("sbox", "--sbox"),
    ("hill_dim", "--hill-dim"),
    ("extended_dict", "--extended-dict"),
    ("randomize", "--randomize"),
    ("quagmire", "--quagmire"),
    ("gromark", "--gromark"),
    ("prng", "--prng"),
    ("homophonic", "--homophonic"),
    ("algebraic", "--algebraic"),
    ("rsa_audit", "--rsa-audit"),
    ("ecc_stream", "--ecc-stream"),
)

_P3_MODE_FLAGS: Tuple[Tuple[str, str], ...] = (
    ("algebraic", "--algebraic"),
    ("rsa_audit", "--rsa-audit"),
    ("ecc_stream", "--ecc-stream"),
)

_P3_INCOMPATIBLE_STANDARD_FLAGS: Tuple[Tuple[str, str], ...] = (
    ("deep", "--deep"),
    ("compound", "--compound"),
    ("hill_dim", "--hill-dim"),
    ("sbox", "--sbox"),
    ("route_2d", "--route-2d"),
    ("quagmire", "--quagmire"),
    ("gromark", "--gromark"),
    ("prng", "--prng"),
    ("homophonic", "--homophonic"),
    ("auto", "--auto"),
    ("f_skip", "--f-skip"),
    ("include_rotations", "--rotations"),
    ("anti_repeat", "--anti-repeat"),
    ("extended_dict", "--extended-dict"),
    ("randomize", "--randomize"),
    ("interrupter_mode", "--interrupter-mode"),
)


def parse_ecc_curve_spec(raw: Any) -> Tuple[int, int]:
    """Parse '--ecc-curve a,b' into an (a, b) integer tuple."""
    if isinstance(raw, tuple) and len(raw) == 2 and all(isinstance(x, int) and not isinstance(x, bool) for x in raw):
        return raw
    if not isinstance(raw, str):
        raise ValueError(f"--ecc-curve expects 'a,b' integers, got {raw!r}")
    parts = [p.strip() for p in raw.split(",")]
    if len(parts) != 2 or any(not p for p in parts):
        raise ValueError(f"--ecc-curve expects two comma-separated integers 'a,b', got {raw!r}")
    try:
        return int(parts[0]), int(parts[1])
    except ValueError as exc:
        raise ValueError(f"--ecc-curve expects integer coefficients 'a,b', got {raw!r}") from exc


def validate_crack_p3_options(options: Dict[str, Any]) -> Optional[str]:
    """
    Validate P3 opt-in diagnostic modes, mutual exclusions, and hard resource bounds.
    Expects parameter flags (max_degree, max_monomials, max_steps, ecc_prime, ecc_curve)
    to remain None unless explicitly passed on the command line / REPL.
    """
    active_p3 = [flag for key, flag in _P3_MODE_FLAGS if options.get(key)]
    if len(active_p3) > 1:
        return f"Only one P3 diagnostic flag may be specified at a time: {', '.join(active_p3)}"

    if options.get("interrupter_mode") is not None:
        raw_im = str(options["interrupter_mode"]).strip().lower()
        if raw_im not in ("none", "plaintext-pause", "ciphertext-passthrough"):
            return (
                f"Invalid --interrupter-mode {options['interrupter_mode']!r}; "
                "expected none, plaintext-pause, or ciphertext-passthrough"
            )

    is_alg = bool(options.get("algebraic"))
    is_rsa = bool(options.get("rsa_audit"))
    is_ecc = bool(options.get("ecc_stream"))

    if active_p3:
        conflicts = [
            flag
            for key, flag in _P3_INCOMPATIBLE_STANDARD_FLAGS
            if options.get(key) is not None and bool(options.get(key))
            or (key == "include_rotations" and options.get("rotations"))
        ]
        if conflicts:
            return f"{active_p3[0]} cannot be combined with: {', '.join(conflicts)}"

    max_degree = options.get("max_degree")
    if max_degree is not None:
        if not is_alg:
            return "--max-degree requires --algebraic"
        if isinstance(max_degree, bool) or not isinstance(max_degree, int) or not (1 <= max_degree <= 4):
            return f"--max-degree must be between 1 and 4, got {max_degree!r}"

    max_monomials = options.get("max_monomials")
    if max_monomials is not None:
        if not is_alg:
            return "--max-monomials requires --algebraic"
        if isinstance(max_monomials, bool) or not isinstance(max_monomials, int) or not (1 <= max_monomials <= 1024):
            return f"--max-monomials must be between 1 and 1024, got {max_monomials!r}"

    max_steps = options.get("max_steps")
    if max_steps is not None:
        if not (is_rsa or is_ecc):
            return "--max-steps requires --rsa-audit or --ecc-stream"
        cap = 500_000 if is_rsa else 100_000
        if isinstance(max_steps, bool) or not isinstance(max_steps, int) or not (1 <= max_steps <= cap):
            return f"--max-steps must be between 1 and {cap}, got {max_steps!r}"

    ecc_prime = options.get("ecc_prime")
    if ecc_prime is not None:
        if not is_ecc:
            return "--ecc-prime requires --ecc-stream"
        if isinstance(ecc_prime, bool) or not isinstance(ecc_prime, int) or ecc_prime <= 2 or ecc_prime.bit_length() > 64:
            return f"--ecc-prime must be a prime > 2 and <= 64 bits, got {ecc_prime!r}"
        from ciphers.ecc_stream import is_probable_prime_bpsw

        if not is_probable_prime_bpsw(ecc_prime):
            return f"--ecc-prime {ecc_prime} is not prime"

    ecc_curve = options.get("ecc_curve")
    if ecc_curve is not None:
        if not is_ecc:
            return "--ecc-curve requires --ecc-stream"
        try:
            parse_ecc_curve_spec(ecc_curve)
        except ValueError as exc:
            return str(exc)

    timeout = options.get("timeout")
    if active_p3 and timeout is not None:
        try:
            t_val = float(timeout)
        except (TypeError, ValueError):
            return f"--timeout must be a number in (0, 60], got {timeout!r}"
        if not (0.0 < t_val <= 60.0):
            return f"--timeout with {active_p3[0]} must be in (0, 60.0] seconds, got {t_val}"

    return None


CRACK_PRESETS: Dict[str, Dict[str, Any]] = {
    "auto": {"auto": True},
    "fast": {"crib_limit": 200, "deep": False},
    "standard": {"deep": False},
    "deep": {
        "deep": True,
        "f_skip": True,
        "include_rotations": True,
        "use_glm": True,
    },
    "exhaustive": {
        "deep": True,
        "compound": True,
        "f_skip": True,
        "include_rotations": True,
        "extended_dict": True,
        "anti_repeat": True,
        "route_2d": True,
        "use_glm": True,
        "use_donation_fdr": True,
    },
}

VALID_CRACK_STAGES = frozenset({
    "deep",
    "compound",
    "f-skip",
    "rotations",
    "anti-repeat",
    "route-2d",
    "sbox",
    "extended-dict",
    "randomize",
    "quagmire",
    "gromark",
    "prng",
    "homophonic",
    "hill:2",
    "hill:3",
    "hill:4",
})

_STAGE_TO_KWARG: Dict[str, Tuple[str, Any]] = {
    "deep": ("deep", True),
    "compound": ("compound", True),
    "f-skip": ("f_skip", True),
    "rotations": ("include_rotations", True),
    "anti-repeat": ("anti_repeat", True),
    "route-2d": ("route_2d", True),
    "sbox": ("sbox", True),
    "extended-dict": ("extended_dict", True),
    "randomize": ("randomize", True),
    "quagmire": ("quagmire", True),
    "gromark": ("gromark", True),
    "prng": ("prng", True),
    "homophonic": ("homophonic", True),
    "hill:2": ("hill_dim", 2),
    "hill:3": ("hill_dim", 3),
    "hill:4": ("hill_dim", 4),
}


def resolve_crack_preset_and_stages(
    preset: Optional[str],
    stages: Optional[List[str]] = None,
    overrides: Optional[Dict[str, Any]] = None,
) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """
    Resolve --preset and --stage tokens into normalized run_crack kwargs.
    Rejects unknown presets, invalid/empty stage tokens, conflicting hill dims,
    and --preset auto combined with --stage or tier-controlled flags.
    """
    eff_preset: Optional[str] = None
    if preset is not None:
        eff_preset = str(preset).strip().lower()
        if eff_preset not in CRACK_PRESETS:
            valid = ", ".join(sorted(CRACK_PRESETS.keys()))
            return None, f"invalid --preset {preset!r}; expected one of: {valid}"

    parsed_stages: List[str] = []
    if stages:
        for raw_entry in stages:
            if raw_entry is None:
                continue
            tokens = [tok.strip().lower() for tok in str(raw_entry).split(",")]
            if not tokens or any(tok == "" for tok in tokens):
                return None, f"invalid --stage value {raw_entry!r} (empty stage token)"
            for tok in tokens:
                if tok not in VALID_CRACK_STAGES:
                    valid_st = ", ".join(sorted(VALID_CRACK_STAGES))
                    return None, f"unknown --stage {tok!r}; valid stages: {valid_st}"
                parsed_stages.append(tok)

    if eff_preset == "auto" and parsed_stages:
        return None, "--preset auto cannot be combined with --stage"

    resolved: Dict[str, Any] = {}
    if eff_preset is not None:
        resolved.update(CRACK_PRESETS[eff_preset])

    seen_hill_dim: Optional[int] = None
    for tok in parsed_stages:
        kw_name, kw_val = _STAGE_TO_KWARG[tok]
        if kw_name == "hill_dim":
            if seen_hill_dim is not None and seen_hill_dim != kw_val:
                return None, f"conflicting hill dimensions in --stage: hill:{seen_hill_dim} and hill:{kw_val}"
            seen_hill_dim = int(kw_val)
        resolved[kw_name] = kw_val

    if overrides:
        for k, v in overrides.items():
            if v is not None:
                resolved[k] = v

    if eff_preset == "auto" or resolved.get("auto"):
        conflict_err = validate_crack_auto_conflicts(True, resolved)
        if conflict_err:
            if eff_preset == "auto":
                conflict_err = conflict_err.replace("--auto", "--preset auto", 1)
            return None, conflict_err

    return resolved, None


def _validate_p3_timeout(timeout: Any, tool_flag: str) -> Optional[str]:
    if timeout is None:
        return None
    try:
        t_val = float(timeout)
    except (TypeError, ValueError):
        return f"--timeout must be a number in (0, 60], got {timeout!r}"
    if not (0.0 < t_val <= 60.0):
        return f"--timeout with {tool_flag} must be in (0, 60.0] seconds, got {t_val}"
    return None


def validate_algebraic_options(options: Dict[str, Any]) -> Optional[str]:
    """Validate option bounds for the algebraic subcommand."""
    max_degree = options.get("max_degree")
    if max_degree is not None:
        if isinstance(max_degree, bool) or not isinstance(max_degree, int) or not (1 <= max_degree <= 4):
            return f"--max-degree must be between 1 and 4, got {max_degree!r}"
    max_monomials = options.get("max_monomials")
    if max_monomials is not None:
        if isinstance(max_monomials, bool) or not isinstance(max_monomials, int) or not (1 <= max_monomials <= 1024):
            return f"--max-monomials must be between 1 and 1024, got {max_monomials!r}"
    return _validate_p3_timeout(options.get("timeout"), "algebraic")


def validate_rsa_audit_options(options: Dict[str, Any]) -> Optional[str]:
    """Validate option bounds for the rsa-audit subcommand."""
    max_steps = options.get("max_steps")
    if max_steps is not None:
        if isinstance(max_steps, bool) or not isinstance(max_steps, int) or not (1 <= max_steps <= 500_000):
            return f"--max-steps must be between 1 and 500000, got {max_steps!r}"
    return _validate_p3_timeout(options.get("timeout"), "rsa-audit")


def validate_ecc_stream_options(options: Dict[str, Any]) -> Optional[str]:
    """Validate option bounds for the ecc-stream subcommand."""
    max_steps = options.get("max_steps")
    if max_steps is not None:
        if isinstance(max_steps, bool) or not isinstance(max_steps, int) or not (1 <= max_steps <= 100_000):
            return f"--max-steps must be between 1 and 100000, got {max_steps!r}"
    ecc_prime = options.get("ecc_prime")
    if ecc_prime is not None:
        if isinstance(ecc_prime, bool) or not isinstance(ecc_prime, int) or ecc_prime <= 2 or ecc_prime.bit_length() > 64:
            return f"--ecc-prime must be a prime > 2 and <= 64 bits, got {ecc_prime!r}"
        from ciphers.ecc_stream import is_probable_prime_bpsw

        if not is_probable_prime_bpsw(ecc_prime):
            return f"--ecc-prime {ecc_prime} is not prime"
    ecc_curve = options.get("ecc_curve")
    if ecc_curve is not None:
        try:
            parse_ecc_curve_spec(ecc_curve)
        except ValueError as exc:
            return str(exc)
    return _validate_p3_timeout(options.get("timeout"), "ecc-stream")


def validate_exact_cpsat_options(options: Dict[str, Any]) -> Optional[str]:
    """Validate option bounds for the exact-cpsat subcommand."""
    mode = options.get("mode")
    if mode is not None and str(mode).strip().lower() not in ("masc_bigram", "homophonic_bigram"):
        return f"--mode must be masc_bigram or homophonic_bigram, got {mode!r}"
    k_plain = options.get("k_plain")
    if k_plain is not None:
        if isinstance(k_plain, bool) or not isinstance(k_plain, int) or not (20 <= k_plain <= 29):
            return f"--k-plain must be between 20 and 29, got {k_plain!r}"
    workers = options.get("workers")
    if workers is not None:
        if isinstance(workers, bool) or not isinstance(workers, int) or not (1 <= workers <= 16):
            return f"--workers must be between 1 and 16, got {workers!r}"
    return _validate_p3_timeout(options.get("timeout"), "exact-cpsat")


def validate_prng_budget(prng_budget: Any) -> Optional[str]:
    """Validate --prng-budget bounds."""
    if prng_budget is None:
        return None
    if isinstance(prng_budget, bool) or not isinstance(prng_budget, int) or not (0 <= prng_budget <= 1_000_000):
        return f"--prng-budget must be between 0 and 1000000, got {prng_budget!r}"
    return None


def validate_crack_auto_conflicts(auto: bool, options: Dict[str, Any]) -> Optional[str]:
    """Return an error message if --auto is combined with any tier-controlled solver flag."""
    if not auto:
        return None
    conflicts = [
        flag
        for key, flag in AUTO_TIER_CONTROLLED_FLAGS
        if options.get(key) or (key == "include_rotations" and options.get("rotations"))
    ]
    if not conflicts:
        return None
    return f"--auto cannot be combined with tier-controlled flags: {', '.join(conflicts)}"


@dataclass(frozen=True)
class Arg:
    name: str
    kind: str = "token"  # "token" | "int" | "path" | "greedy_text" | "choice"
    choices: Tuple[str, ...] = ()
    optional: bool = False
    default: Any = None
    help: str = ""


@dataclass(frozen=True)
class Option:
    flags: Tuple[str, ...]
    action: str = "store"  # "store" | "store_true"
    type: Any = str
    default: Any = None
    choices: Tuple[str, ...] = ()
    help: str = ""
    advanced: bool = False


@dataclass(frozen=True)
class CommandSpec:
    name: str
    aliases: Tuple[str, ...] = ()
    syntax: str = ""
    summary: str = ""
    description: str = ""
    category: str = "CRYPTANALYSIS"
    args: Tuple[Arg, ...] = ()
    options: Tuple[Option, ...] = ()
    examples: Tuple[str, ...] = ()
    handler: str = ""

COMMAND_SPECS = (
    CommandSpec(
        name='page',
        aliases=(),
        syntax='/page <page_num>',
        summary='Inspect and transcribe specific Liber Primus page from corpus',
        description='Locates and inspects canonical Liber Primus pages in corpus/ matching the\ngiven page number (e.g. 0, 56, 73). Displays document header, total lines,\nraw Futhorc runes, and English transcription preview.',
        category='CORPUS MANAGEMENT',
        args=(Arg(name='page_num', kind='token', choices=(), optional=False, default=None, help='Page number'),),
        options=(),
        examples=('/page 56', '/page 00', '/page 73'),
        handler='run_page',
    ),
    CommandSpec(
        name='corpus',
        aliases=(),
        syntax='/corpus <page|organize|split|normalize> [args]',
        summary='Unified corpus management (page inspect, organize, split, normalize)',
        description='Unified namespace for Liber Primus corpus operations:\n- page <num>: Inspect a corpus page\n- organize [--dedup]: Classify and deduplicate corpus files via Porta\n- split [--dry-run] [--force]: Partition master transcription into page_XX_runes.md files\n- normalize <input_file> [-o FILE]: Clean Futhorc punctuation and OCR artifacts',
        category='CORPUS MANAGEMENT',
        args=(Arg(name='action', kind='choice', choices=('page', 'organize', 'split', 'normalize'), optional=False, default=None, help='Corpus action (page, organize, split, normalize)'),),
        options=(),
        examples=('/corpus page 56', '/corpus organize --dedup', '/corpus split --dry-run', '/corpus normalize raw.txt -o clean.txt'),
        handler='run_corpus',
    ),
    CommandSpec(
        name='organize',
        aliases=(),
        syntax='/organize [--dedup]',
        summary='Deduplicate and classify corpus documents via Porta',
        description='Corpus curation engine (Porta). Computes SHA-256 digests and normalized rune\nsignatures across all corpus files. Moves duplicates into corpus/_duplicates/\nand generates structured classification metadata.',
        category='CORPUS MANAGEMENT',
        args=(),
        options=(Option(flags=('--dedup',), action='store_true', help='Only run duplicate detection and removal'),),
        examples=('/organize', '/organize --dedup'),
        handler='run_organize',
    ),
    CommandSpec(
        name='gematria',
        aliases=(),
        syntax='/gematria <runes_or_latin>',
        summary='Gematria Primus prime sum, totient, prime check & Atbash reflection',
        description="Sacred number-theory calculator using Agrippan occult philosophy and the\nCicada 3301 Gematria Primus 29-rune mapping. Converts Latin to Futhorc runes\n(and vice-versa), computes total prime sum, tests primality, computes Euler's\ntotient phi(n), prime factorizes composite sums, calculates individual word\nprime sums, and applies Atbash reciprocal rune reflection.",
        category='CRYPTANALYSIS & SACRED NUMEROLOGY',
        args=(Arg(name='text', kind='greedy_text', choices=(), optional=False, default=None, help='Runes or Latin text'),),
        options=(),
        examples=('/gematria ᚹᛖᛚᚳᚩᛗᛖ', '/gematria WELCOME PILGRIMS', '/gematria ᛗᚣᚱᚳ ᛞᛁᚠᛁᚾᛁᛏᚣ'),
        handler='run_gematria',
    ),
    CommandSpec(
        name='atbash',
        aliases=(),
        syntax='/atbash <text_filepath_or_page> [--shift N]',
        summary='Modulo-29 Atbash and Caesar-shifted Atbash reflection cipher',
        description="Applies Atbash reciprocal reflection over the 29-rune Futhorc alphabet:\n    decimal[i] = (28 - decimal[i]) mod 29\nIf --shift is specified, adds an additive Caesar shift:\n    decimal[i] = ((28 - decimal[i]) + shift) mod 29\nCanonical methods:\n- Shift 0: Page 00 ('A warning', 01.jpg)\n- Shift 3: Koan 1 (06.jpg - 09.jpg, chunks 4-7; self-inverse involution)",
        category='CRYPTANALYSIS & SACRED NUMEROLOGY',
        args=(Arg(name='text', kind='greedy_text', choices=(), optional=False, default=None, help='Runes or Latin text'),),
        options=(Option(flags=('--shift', '-s'), action='store', type=int, default=0, choices=(), help='Caesar shift offset'),),
        examples=('/atbash 00', '/atbash 06 --shift 3', '/atbash "ᚪ᛫ᚹᚪᚱᚾᚾᚷ..."'),
        handler='run_atbash',
    ),
    CommandSpec(
        name='vigenere',
        aliases=(),
        syntax='/vigenere <enc|dec> <text_filepath_or_page> <key> [--f-skip] [--skip-indices ...]',
        summary='Modulo-29 (Futhorc) or Modulo-26 (Latin) Vigenère cipher solver',
        description='Accepts raw text, a filepath, or a corpus page. Transcript files are read\nwithout Markdown headers and comments. Runic input or Fehu-skip options select\nGematria Primus shifts modulo 29; otherwise the cipher uses Latin shifts modulo 26.\nThe result includes index of coincidence and English plausibility metrics.',
        category='CRYPTANALYSIS & SACRED NUMEROLOGY',
        args=(
            Arg(name='mode', choices=('enc', 'dec', 'encode', 'decode'), help='Encrypt (enc / encode) or decrypt (dec / decode)'),
            Arg(name='text', help='Plaintext, ciphertext, filepath, or corpus page'),
            Arg(name='key', help='Keyword in Latin or runes'),
        ),
        options=(
            Option(flags=('--f-skip',), action='store_true', help='Pause the keystream on cleartext Fehu; uses canonical skips for Welcome and Koan 2'),
            Option(flags=('--skip-indices',), help='Comma-separated rune positions to skip (e.g. 48,74,84)'),
        ),
        examples=('/vigenere dec 01 DIVINITY --f-skip', '/vigenere dec 12 FIRFUMFERENFE --f-skip', '/vigenere dec corpus/page_56_runes.md DIVINITY', '/vigenere enc "WELCOME PILGRIMS" CICADA'),
        handler='run_vigenere',
    ),
    CommandSpec(
        name='totient-stream',
        aliases=('totient',),
        syntax='/totient-stream <enc|dec> <text_filepath_or_page> [--offset N] [--f-skip] [--skip-indices ...] [--no-separators] [-o FILE] [-q] [--no-log]',
        summary='Liber Primus Prime Totient Stream Cipher (phi(p_i) = p_i - 1 mod 29)',
        description="Executes the canonical Liber Primus stream cipher based on Euler totients of prime numbers:\n    decimal[i] = (decimal[i] - (primes[i + offset] - 1)) mod 29\nwhere primes[k] is the k-th prime (2, 3, 5, 7, 11, ...). Supports cleartext Fehu (F) skips\n(as on Page 56.jpg / 73.jpg 'An end', where index 56 has an unencrypted Fehu pausing the prime pointer).",
        category='CRYPTANALYSIS & SACRED NUMEROLOGY',
        args=(
            Arg(name='mode', choices=('enc', 'dec', 'encode', 'decode'), help='Encrypt (enc / encode) or decrypt (dec / decode)'),
            Arg(name='text', help='Plaintext, ciphertext, filepath, or corpus page'),
        ),
        options=(
            Option(flags=('--offset',), type=int, default=0, help='Starting prime offset (default: 0; REPL also accepts -o)'),
            Option(flags=('--f-skip',), action='store_true', type=str, default=None, choices=(), help='Enable cleartext Fehu keystream pause'),
            Option(flags=('--skip-indices',), action='store', type=str, default=None, choices=(), help='Comma-separated explicit skip indices'),
            Option(flags=('--no-separators',), action='store_true', help='Strip Futhorc word separators from output'),
            Option(flags=('--output', '-o'), action='store', type=str, default=None, help='Write result text (or JSON with --json) to file'),
            Option(flags=('--quiet', '-q'), action='store_true', help='Print only the decoded/encoded output text'),
            Option(flags=('--no-log',), action='store_true', help='Disable experiment journal logging'),
        ),
        examples=('/totient-stream dec 71 --f-skip', '/totient-stream dec 56 --f-skip', '/totient-stream enc "AN END WITHIN THE DEEP WEB" --f-skip'),
        handler='run_totient_stream',
    ),
    CommandSpec(
        name='solve',
        aliases=(),
        syntax='/solve [page_id|all] [--verbose] [--no-log]',
        summary='Solve and verify canonical Liber Primus solved pages from official wiki',
        description='Executes and validates the exact canonical cryptographic methods documented on the\nUncovering Cicada wiki for all 9 solved Liber Primus pages:\n1. Page 00: Atbash in F_29\n2. Welcome (01-02): Vigenère DIVINITY with cleartext F-skips\n3. Some wisdom (03): Direct Gematria transliteration\n4. Koan 1 (04-07): Atbash + Caesar (+3) in F_29\n5. The loss of divinity (08-11): Direct Gematria transliteration\n6. Koan 2 (12-13): Vigenère FIRFUMFERENFE with cleartext F-skips\n7. An instruction (14): Direct Gematria transliteration\n8. An end (71 / 56.jpg): Prime Totient Stream Cipher with Fehu skip\n9. Parable (72 / 57.jpg): Direct Gematria transliteration',
        category='CRYPTANALYSIS & SACRED NUMEROLOGY',
        args=(Arg(name='target', kind='token', choices=(), optional=True, default='all', help='Target page or all'),),
        options=(
            Option(flags=('--verbose', '-v'), action='store_true', help='Print verbose step-by-step verification telemetry'),
            Option(flags=('--no-log',), action='store_true', help='Disable experiment journal logging'),
        ),
        examples=('/solve', '/solve all', '/solve 00', '/solve welcome', '/solve koan1', '/solve 71'),
        handler='run_solve',
    ),
    CommandSpec(
        name='crack',
        aliases=(),
        syntax='/crack <text_filepath_or_page> [--preset fast|standard|deep|exhaustive|auto] [--stage STAGE,...] [options]',
        summary='Automated Liber Primus GF(29) Cryptanalytic Cascade Solver with Apple Silicon Acceleration',
        description=(
            'Executes the full 10-stage end-to-end cryptanalytic taxonomy pipeline:\n'
            '1. Triage: Unigram IC, normalized kappa, bigram IC, and conditional entropy.\n'
            '2. Period Detection: Kasiski weighted GCD, difference periodogram comb, and column IoC.\n'
            '3. Periodic Solvers: Separable T-table coordinate optimization, MIC gauge scan, and coupled hill climbing.\n'
            '4. Dictionary Attack: O(m) candidate keyword evaluation using precomputed T-tables.\n'
            '5. Metal GPU Compound Sweeps (--stage compound): Evaluates W^2 multi-word compound phrases on Metal shaders.\n'
            '6. Deterministic Streams: Totients phi(p), primes, Fibonacci, and natural counters with Fehu skip.\n'
            '7. Crib Dragging: Implied key linear complexity (Berlekamp-Massey) and stream hash bank matching.\n'
            '8. Apple Neural Engine Reranking: Cosine semantic naturalness scoring on CoreML ANE.\n'
            '9. Deep Mode (--preset deep / --stage deep): 812-space affine transforms, autokey, and cross-page running-key correlation.\n'
            '10. Verification & Ledger: Monte Carlo surrogate shuffle test and persistent SQLite logging.\n\n'
            'Presets (--preset): fast, standard (default), deep, exhaustive, auto.\n'
            'Stages (--stage): deep, compound, f-skip, rotations, anti-repeat, route-2d, sbox, extended-dict, randomize, quagmire, gromark, prng, homophonic, hill:2|3|4.\n\n'
            'Note: the dual-reading rune ᛡ decodes canonically as IA (e.g. INSTRUCTIAN); candidates whose\n'
            'Latin differs additionally show a Wiki Orthography line reading ᛡ as IO (e.g. INSTRUCTION).\n'
            'Use --json to read the plaintext_latin_wiki field directly.\n\n'
            'Tip: For million-key wordlist/dictionary sweeps or multi-book running-key scans with compressed\n'
            'TestedKeySet deduplication (skipping already-tested keys), use /key-sweep or /running-key-scan.\n'
            'For bounded algebraic, RSA, or ECC diagnostics, use /algebraic, /rsa-audit, or /ecc-stream.'
        ),
        category='CRYPTANALYSIS & SACRED NUMEROLOGY',
        args=(Arg(name='target', kind='token', choices=(), optional=False, default=None, help='Runes, filepath, or corpus page'),),
        options=(
            Option(flags=('--preset',), action='store', type=str, default=None, choices=('auto', 'fast', 'standard', 'deep', 'exhaustive'), help='Solver preset (auto, fast, standard, deep, exhaustive)'),
            Option(flags=('--stage',), action='append', type=str, default=None, choices=(), help='Enable specific solver stage(s) (repeatable or comma-separated)'),
            Option(flags=('--timeout',), action='store', type=float, default=None, choices=(), help='Hard per-page wall-clock timeout in seconds (spawns isolated worker)'),
            Option(flags=('--top-k',), action='store', type=int, default=5, choices=(), help='Number of highest-scoring candidate decryptions to validate and display (default: 5)'),
            Option(flags=('--seed',), action='store', type=int, default=None, choices=(), help='Deterministic PRNG seed for randomized lexicon sampling and Monte Carlo surrogate tests'),
            Option(flags=('--interrupter-mode',), action='store', type=str, default=None, choices=('none', 'plaintext-pause', 'ciphertext-passthrough'), help='Explicit Fehu trigger domain: none, plaintext-pause, or ciphertext-passthrough'),
            Option(flags=('--crib-limit',), action='store', type=int, default=None, choices=(), help='Cap the number of crib words dragged across the ciphertext in Stage 7 (lower = faster triage)', advanced=True),
            Option(flags=('--force-retest-cribs',), action='store_true', type=str, default=None, choices=(), help='Ignore prior ledger exclusions and re-test cribs', advanced=True),
            Option(flags=('--unaligned-cribs',), action='store_true', type=str, default=None, choices=(), help='Disable word-boundary alignment in crib dragging', advanced=True),
            Option(flags=('--zlead', '--z-lead'), action='store_true', type=str, default=None, choices=(), help='Sort leaderboard by Z-score descending (highest first)', advanced=True),
            Option(flags=('--betting-mc',), action='store_true', type=str, default=None, choices=(), help='Use binomial-mixture betting sequential Monte Carlo for early stopping', advanced=True),
            Option(flags=('--glm',), action='store_true', type=str, default=None, choices=(), help='Score shortlist candidates with 4-gram GLM Z_29 language model', advanced=True),
            Option(flags=('--fdr',), action='store_true', type=str, default=None, choices=(), help='Apply Donation e-LOND sequential FDR gating on significance', advanced=True),
            Option(flags=('--prng-budget',), action='store', type=int, default=0, choices=(), help='Expand per-second PRNG timestamp sweep up to N seeds (default: 0)', advanced=True),
        ),
        examples=('/crack 56', '/crack 56 --preset auto', '/crack 56 --preset deep', '/crack 56 --stage f-skip,rotations', '/crack corpus/page_56_runes.md', '/crack "ᛠᛁᚪ᛫ᛋᚣᛗᛞᚣᛋ᛫ᛒᛞᛄᛞ..."'),
        handler='run_crack',
    ),
    CommandSpec(
        name='algebraic',
        aliases=(),
        syntax='/algebraic <json_file_or_system> [--max-degree N] [--max-monomials N] [--timeout SEC] [--seed N]',
        summary='Bounded Macaulay/XL algebraic solver over GF(29) on JSON polynomial systems',
        description='Solves multivariate polynomial systems over GF(29) using bounded Macaulay/XL linearization.\nRejects raw rune pages; requires a JSON system file or inline polynomial specification.',
        category='CRYPTANALYSIS & SACRED NUMEROLOGY',
        args=(Arg(name='target', kind='token', choices=(), optional=False, default=None, help='JSON file path or inline polynomial system'),),
        options=(
            Option(flags=('--max-degree',), action='store', type=int, default=2, choices=(), help='Macaulay degree cap (1..4, default: 2)'),
            Option(flags=('--max-monomials',), action='store', type=int, default=256, choices=(), help='Macaulay monomial cap (1..1024, default: 256)'),
            Option(flags=('--timeout',), action='store', type=float, default=None, choices=(), help='Wall-clock cap in seconds (0 < t <= 60, default: 10)'),
            Option(flags=('--seed',), action='store', type=int, default=None, choices=(), help='Deterministic PRNG seed'),
        ),
        examples=('/algebraic system.json', '/algebraic system.json --max-degree 3 --max-monomials 512'),
        handler='run_algebraic',
    ),
    CommandSpec(
        name='rsa-audit',
        aliases=(),
        syntax='/rsa-audit <target> [--max-steps N] [--timeout SEC] [--seed N]',
        summary='Bounded RSA/OpenPGP audit (Wiener, Fermat, Pollard rho/p-1, Batch GCD)',
        description='Audits RSA public keys, N=...,e=... literals, or armored PGP blocks using bounded algebraic\nand factoring checks (Wiener continued fractions, Fermat, Pollard rho/p-1, Batch GCD).',
        category='CRYPTANALYSIS & SACRED NUMEROLOGY',
        args=(Arg(name='target', kind='token', choices=(), optional=False, default=None, help='Key file path, PGP block, or N=...,e=... literal'),),
        options=(
            Option(flags=('--max-steps',), action='store', type=int, default=None, choices=(), help='Iteration cap (1..500000, default: 50000)'),
            Option(flags=('--timeout',), action='store', type=float, default=None, choices=(), help='Wall-clock cap in seconds (0 < t <= 60, default: 10)'),
            Option(flags=('--seed',), action='store', type=int, default=None, choices=(), help='Deterministic PRNG seed'),
        ),
        examples=('/rsa-audit "N=1000003036000999,e=65537" --max-steps 200', '/rsa-audit pubkey.asc'),
        handler='run_rsa_audit',
    ),
    CommandSpec(
        name='ecc-stream',
        aliases=(),
        syntax='/ecc-stream <target> [--ecc-prime P] [--ecc-curve A,B] [--max-steps N] [--timeout SEC] [--seed N]',
        summary='Bounded short-Weierstrass E(F_p) coordinate keystream sweep',
        description='Sweeps short-Weierstrass elliptic curve E(F_p) point-coordinate keystreams against\na runic target ciphertext within bounded steps and wall-clock limits.',
        category='CRYPTANALYSIS & SACRED NUMEROLOGY',
        args=(Arg(name='target', kind='token', choices=(), optional=False, default=None, help='Runes, filepath, or corpus page'),),
        options=(
            Option(flags=('--ecc-prime',), action='store', type=int, default=3301, choices=(), help='Odd prime modulus <= 64 bits (default: 3301)'),
            Option(flags=('--ecc-curve',), action='store', type=str, default=None, choices=(), help='Specific curve coefficients a,b (e.g. 1,1)'),
            Option(flags=('--max-steps',), action='store', type=int, default=None, choices=(), help='Step iteration cap (1..100000, default: 10000)'),
            Option(flags=('--timeout',), action='store', type=float, default=None, choices=(), help='Wall-clock cap in seconds (0 < t <= 60, default: 10)'),
            Option(flags=('--seed',), action='store', type=int, default=None, choices=(), help='Deterministic PRNG seed'),
        ),
        examples=('/ecc-stream 56 --ecc-prime 3301 --max-steps 500', '/ecc-stream 00 --ecc-curve 1,1'),
        handler='run_ecc_stream',
    ),
    CommandSpec(
        name='exact-cpsat',
        aliases=(),
        syntax='/exact-cpsat <text_filepath_or_page> [--mode masc_bigram|homophonic_bigram] [--k-plain N] [--crib C:P] [--no-word-patterns] [--timeout SEC] [--seed N]',
        summary='Optional exact OR-Tools CP-SAT bigram certifier & UNSAT-core prover',
        description='Certifies exact optimality gaps or infeasibility UNSAT cores over GF(29) bigram\nand 1/2-rune word-pattern constraints using optional Google OR-Tools CP-SAT.',
        category='CRYPTANALYSIS & SACRED NUMEROLOGY',
        args=(Arg(name='target', kind='token', choices=(), optional=False, default=None, help='Runes, filepath, or corpus page'),),
        options=(
            Option(flags=('--mode',), action='store', type=str, default='masc_bigram', choices=('masc_bigram', 'homophonic_bigram'), help='Model mode (default: masc_bigram)'),
            Option(flags=('--k-plain',), action='store', type=int, default=29, choices=(), help='Plaintext alphabet size 20..29 (default: 29)'),
            Option(flags=('--crib',), action='store', type=str, default=None, choices=(), help='Optional comma-separated cipher:plain index pairs (e.g. 1:5,2:10)'),
            Option(flags=('--no-word-patterns',), action='store_true', type=str, default=None, choices=(), help='Disable 1-rune and 2-rune Futhorc word-pattern assumptions'),
            Option(flags=('--timeout',), action='store', type=float, default=None, choices=(), help='Wall-clock cap in seconds (0 < t <= 60, default: 15)'),
            Option(flags=('--seed',), action='store', type=int, default=None, choices=(), help='Deterministic PRNG seed'),
        ),
        examples=('/exact-cpsat 56', '/exact-cpsat 18 --mode homophonic_bigram --k-plain 26'),
        handler='run_exact_cpsat',
    ),
    CommandSpec(
        name='crack-batch',
        aliases=(),
        syntax='crack-batch [options] (CLI only)',
        summary='CLI only: unattended sequential batch sweep across unsolved corpus pages',
        description=(
            'CLI only: sequentially sweeps unsolved page_XX_runes.md files in corpus/ under a hard\n'
            'per-page wall-clock timeout with spawn process isolation and crash-safe SQLite\n'
            'checkpointing in ledger.sqlite3. Invoke from the shell via:\n'
            '  ./venv/bin/python -m workstation.cli crack-batch [options]'
        ),
        category='CRYPTANALYSIS & SACRED NUMEROLOGY',
        args=(),
        options=(
            Option(flags=('--timeout',), action='store', type=float, default=180.0, choices=(), help='Hard per-page wall-clock timeout in seconds (default: 180)'),
            Option(flags=('--pages',), action='store', type=str, default=None, choices=(), help='Filter target pages (e.g. 56,57 or 10-20)'),
            Option(flags=('--dry-run',), action='store_true', type=str, default=None, choices=(), help='Discover and plan unsolved pages without executing solvers'),
            Option(flags=('--max-pages',), action='store', type=int, default=None, choices=(), help='Maximum number of newly executed pages in this run'),
            Option(flags=('--resume',), action='store_true', type=str, default=None, choices=(), help='Resume the latest incomplete batch (or --batch-id)'),
            Option(flags=('--batch-id',), action='store', type=str, default=None, choices=(), help='Explicit batch ID to create, resume, or export'),
            Option(flags=('--retry-timed-out',), action='store_true', type=str, default=None, choices=(), help='Implies --resume and re-queues timed_out/interrupted pages'),
            Option(flags=('--export-report',), action='store_true', type=str, default=None, choices=(), help='Re-render .json and .md reports for --batch-id without running solvers'),
            Option(flags=('--seed',), action='store', type=int, default=None, choices=(), help='Deterministic PRNG seed for randomized lexicon sampling and Monte Carlo tests'),
        ),
        examples=('crack-batch --dry-run', 'crack-batch --timeout 180 --max-pages 5', 'crack-batch --resume --retry-timed-out'),
        handler='run_crack_batch',
    ),
    CommandSpec(
        name='hardware',
        aliases=('gpu', 'metal', 'ane'),
        syntax='/hardware',
        summary='Query and benchmark Apple Silicon Metal GPU and Apple Neural Engine acceleration',
        description='Displays detailed hardware telemetry for Apple Silicon hardware acceleration:\n- Metal GPU device name, unified memory buffer allocation, and compute pipeline state\n- GPU benchmark testing 1,000,000 combinatorial key evaluations (throughput in M keys/sec)\n- Apple Neural Engine (ANE) status, core count, TOPS compute capacity, and CoreML provider',
        category='HARDWARE & SYSTEM',
        args=(),
        options=(),
        examples=('/hardware', '/gpu', '/metal', '/ane'),
        handler='run_hardware',
    ),
    CommandSpec(
        name='ledger',
        aliases=('attempts',),
        syntax='/ledger [page_id_or_word]',
        summary='Inspect recorded cryptanalytic attempts in the SQLite ledger',
        description='Displays telemetry from the persistent SQLite cryptanalytic ledger:\n- Number of unique candidate words tested for a page or globally\n- Total attempt records stored in SQLite\n- Sample recently tested words to confirm deduplication\n- Substring matching against previously recorded hypotheses',
        category='CRYPTANALYSIS & SACRED NUMEROLOGY',
        args=(Arg(name='target', kind='token', choices=(), optional=True, default=None, help='Page identifier or word; omit for overall totals'),),
        options=(),
        examples=('/ledger', '/ledger 56', '/ledger DIVINE'),
        handler='run_ledger',
    ),
    CommandSpec(
        name='triage',
        aliases=(),
        syntax='/triage <text_filepath_or_page> [--falsify]',
        summary='Statistical triage & cipher family classification',
        description='Computes unigram IC, normalized kappa (29*IC), bigram IC, conditional entropy,\nand word-length distribution to classify ciphertext into Monoalphabetic, Periodic\nPolyalphabetic, Transposition, or Stream/OTP cipher families. Pass --falsify to run\nfree structural falsifiers (Playfair parity, absent symbols, quasigroup slots, isomorphs).',
        category='CRYPTANALYSIS & SACRED NUMEROLOGY',
        args=(Arg(name='target', kind='token', choices=(), optional=False, default=None, help='Target page or runes'),),
        options=(
            Option(flags=('--falsify',), action='store_true', type=str, default=None, choices=(), help='Include A8+ free structural falsifiers and A6 isomorph scan'),
        ),
        examples=('/triage 56', '/triage 18 --falsify', '/triage corpus/page_00_runes.md'),
        handler='run_triage',
    ),
    CommandSpec(
        name='period',
        aliases=(),
        syntax='/period <text_filepath_or_page> [max_period]',
        summary='Key length & difference periodogram comb filter estimation',
        description='Performs multi-metric consensus key length estimation ensembling Kasiski\nweighted GCD voting, difference periodogram chi-squared comb filtering, and\ncolumn Index of Coincidence across periods m = 1..max_period.',
        category='CRYPTANALYSIS & SACRED NUMEROLOGY',
        args=(Arg(name='target', kind='token', choices=(), optional=False, default=None, help='Target page or runes'), Arg(name='max_period', kind='token', choices=(), optional=True, default=30, help='Max period')),
        options=(),
        examples=('/period 56', '/period corpus/page_56_runes.md 24'),
        handler='run_period',
    ),
    CommandSpec(
        name='crib',
        aliases=(),
        syntax='/crib <text_filepath_or_page> <crib_word> [--fuzzy] [--max-skips N]',
        summary='Slide crib word to extract & analyze implied key fragments',
        description='Slides candidate crib across all ciphertext positions and evaluates implied\nkeystream fragments: Berlekamp-Massey linear complexity over GF(29), constant\nfinite differences, and O(1) matching against precomputed deterministic stream hash bank.\nPass --fuzzy or --max-skips N to tolerate anti-repeat or Fehu pointer skips.',
        category='CRYPTANALYSIS & SACRED NUMEROLOGY',
        args=(Arg(name='target', kind='token', choices=(), optional=False, default=None, help='Target page or runes'), Arg(name='crib_word', kind='token', choices=(), optional=False, default=None, help='Crib word')),
        options=(
            Option(flags=('--fuzzy',), action='store_true', type=str, default=None, choices=(), help='Enable skip-tolerant fuzzy crib dragging'),
            Option(flags=('--max-skips',), action='store', type=int, default=0, choices=(), help='Maximum pointer skips inside crib window (0..4, default: 0)'),
        ),
        examples=('/crib 56 DIVINITY', '/crib 56 DIVINITY --fuzzy --max-skips 2', '/crib corpus/page_56_runes.md SACRED'),
        handler='run_crib',
    ),
    CommandSpec(
        name='layout',
        aliases=(),
        syntax='/layout [target|calibrate]',
        summary='Layout side-channel mutual information analysis & calibration',
        description="Models Liber Primus pages as multiplexed symbol and layout streams.\nEvaluates discrete mutual information I(layout ; keystream shift) for word lengths,\nline lengths, runic separators (᛫, ᛬, ᛭), and Fehu interrupt positions.\nApplies Miller-Madow bias correction and Besag-Clifford sequential Monte Carlo null testing.\nWhen run with 'calibrate' (or no arguments), evaluates all known-solved pages (0, 56, 57, 73)\nand persists results to the hypothesis ledger under family 'layout-carrier'.",
        category='CRYPTANALYSIS & SACRED NUMEROLOGY',
        args=(Arg(name='target', kind='token', choices=(), optional=True, default='all', help='Target page or calibrate'),),
        options=(),
        examples=('/layout calibrate', '/layout 56', '/layout corpus/page_00_runes.md'),
        handler='run_layout',
    ),
    CommandSpec(
        name='opsec',
        aliases=(),
        syntax='/opsec <text_or_filepath>',
        summary='Verify Cicada 3301 PGP 7A35090F signature & Shannon entropy',
        description='Evaluates operational security and steganographic features of text or files.\nChecks for valid PGP message blocks and authenticates against the Cicada 3301\nPGP key (Key ID: 7A35090F, Fingerprint: 6D85 4CD7 9333 22A6 01C3 286D 181F 01E5 7A35 090F).\nPerforms header inspection for file format markers and computes Shannon entropy\n(0-8 bits/byte) to identify encrypted payloads vs plain English text.',
        category='CRYPTANALYSIS & SACRED NUMEROLOGY',
        args=(Arg(name='target', kind='token', choices=(), optional=False, default=None, help='Text or file to inspect'),),
        options=(),
        examples=('/opsec corpus/page_71_solved.md', '/opsec "-----BEGIN PGP SIGNED MESSAGE-----\\n..."'),
        handler='run_opsec',
    ),
    CommandSpec(
        name='running-key',
        aliases=(),
        syntax='/running-key <page> <text_file> [--mode sub|add|beaufort] [--f-skip] [--offset N]',
        summary='GF(29) running-key decryption against reference text',
        description='Evaluates running-key cipher over GF(29) using a canonical reference text.\nSupports standard subtraction (sub), additive (add), and Beaufort modes,\nwith dynamic Fehu-skip simulation where cleartext Fehu does not advance the keystream.',
        category='CRYPTANALYSIS & SACRED NUMEROLOGY',
        args=(Arg(name='page', kind='token', choices=(), optional=False, default=None, help='Ciphertext page'), Arg(name='text', kind='token', choices=(), optional=False, default=None, help='Reference text file')),
        options=(
            Option(flags=('--mode', '-m'), default='sub', choices=('sub', 'add', 'beaufort'), help='Decryption mode (default: sub)'),
            Option(flags=('--f-skip',), action='store_true', help='Enable cleartext Fehu keystream pause'),
            Option(flags=('--offset', '-o'), type=int, default=0, help='Non-negative keystream offset (default: 0)'),
            Option(flags=('--page', '-p'), help='CLI only: ciphertext page instead of the positional argument'),
            Option(flags=('--text', '-t'), help='CLI only: reference file instead of the positional argument'),
        ),
        examples=('/running-key 56 corpus/reference_texts/blake_marriage_heaven_hell.txt --mode sub --f-skip', '/running-key 56 emerson_self_reliance.txt --offset 100'),
        handler='run_running_key',
    ),
    CommandSpec(
        name='running-key-scan',
        aliases=(),
        syntax='/running-key-scan <page> [--ref-dir DIR] [--step N] [--top-k N] [--force] [--f-skip] [--depth] [--max-drift N]',
        summary='Sliding window running-key scan & skip-tolerant depth alignment',
        description='Scans all .txt reference texts in corpus/reference_texts/ across shift modes,\nskipping already-completed sweeps via O(1) batch_digest unless --force is set. Pass --f-skip to also test Fehu-skip.\nPass --depth to run skip-tolerant cross-page depth alignment.',
        category='CRYPTANALYSIS & SACRED NUMEROLOGY',
        args=(Arg(name='page', kind='token', choices=(), optional=False, default=None, help='Ciphertext page or range (e.g. 18,19 for --depth)'),),
        options=(
            Option(flags=('--ref-dir',), help='Reference texts directory'),
            Option(flags=('--step',), type=int, default=1, help='Sliding window step size'),
            Option(flags=('--top-k',), type=int, default=5, help='Top candidates to retain'),
            Option(flags=('--limit', '-l'), type=int, help='Alias for --top-k'),
            Option(flags=('--force',), action='store_true', help='Re-scan even if batch_digest is already recorded in ledger'),
            Option(flags=('--f-skip',), action='store_true', help='Also test cleartext Fehu (F) keystream pause mode'),
            Option(flags=('--depth',), action='store_true', help='Run skip-tolerant cross-page depth alignment instead of reference-text scan'),
            Option(flags=('--max-drift',), type=int, default=8, help='Maximum monotonic skip drift band for --depth (default: 8)'),
            Option(flags=('--page', '-p'), help='CLI only: ciphertext page instead of the positional argument'),
        ),
        examples=('/running-key-scan 56', '/running-key-scan 18,19 --depth', '/running-key-scan 56 --step 2 --top-k 10', '/running-key-scan 56 --force'),
        handler='run_running_key_scan',
    ),
    CommandSpec(
        name='key-sweep',
        aliases=('keysweep',),
        syntax='/key-sweep <page_or_file> [--wordlist FILE] [--mode sub|add|beaufort] [--period N] [--f-skip] [--rotations] [--variants] [--top-k N] [--force] [--no-metal]',
        summary='Batch-test large key lists at once with Metal GPU & compressed TestedKeySet dedup',
        description='Evaluates large wordlists or the full master dictionary against a target page in batches,\nskipping previously tested keys via compressed TestedKeySet fingerprints in vectordb/ledger.sqlite3.',
        category='CRYPTANALYSIS & SACRED NUMEROLOGY',
        args=(Arg(name='target', kind='token', choices=(), optional=False, default=None, help='Ciphertext page, filepath, or runes'),),
        options=(
            Option(flags=('--wordlist', '--keys-file'), action='store', type=str, default=None, choices=(), help='Path to newline-delimited wordlist/key file (default: master dictionary)'),
            Option(flags=('--mode', '-m'), action='store', type=str, default='sub', choices=('sub', 'add', 'beaufort'), help='Decryption mode: sub, add, or beaufort (default: sub)'),
            Option(flags=('--period', '-p'), action='store', type=int, default=None, choices=(), help='Fixed key period (default: top-3 consensus periods)'),
            Option(flags=('--f-skip',), action='store_true', type=str, default=None, choices=(), help='Decode top survivors with cleartext Fehu (F) keystream pause'),
            Option(flags=('--rotations',), action='store_true', type=str, default=None, choices=(), help='Expand each key with all cyclic phase rotations'),
            Option(flags=('--variants',), action='store_true', type=str, default=None, choices=(), help='Expand each key with Reversed, Atbash, and Prime-mod-29 variants'),
            Option(flags=('--top-k', '-k'), action='store', type=int, default=10, choices=(), help='Number of top candidates to retain (default: 10)'),
            Option(flags=('--force',), action='store_true', type=str, default=None, choices=(), help='Bypass TestedKeySet deduplication and re-test all keys'),
        ),
        examples=('/key-sweep 56', '/key-sweep 56 --wordlist keys.txt --period 14', '/key-sweep 56 --rotations --top-k 20 --force'),
        handler='run_key_sweep',
    ),
    CommandSpec(
        name='lexicon',
        aliases=(),
        syntax='/lexicon [phrases|words|extended|all] [--limit N]',
        summary='Inspect master vocabulary, philosophical phrases, and reference words',
        description='Displays curated multi-word philosophical aphorisms, reference text vocabulary,\nand master cryptanalytic keywords used for crib dragging and key generation.',
        category='CRYPTANALYSIS & SACRED NUMEROLOGY',
        args=(Arg(name='action', choices=('phrases', 'words', 'extended', 'all'), optional=True, default='phrases', help='Vocabulary to display (default: phrases)'),),
        options=(Option(flags=('--limit',), type=int, default=50, help='Maximum items to display (default: 50)'),),
        examples=('/lexicon phrases', '/lexicon words', '/lexicon extended'),
        handler='run_lexicon',
    ),
    CommandSpec(
        name='hill',
        aliases=(),
        syntax='/hill <text_filepath_or_page> [--dim N] [--no-affine] [--phase-all] [--top-k N]',
        summary='Ciphertext-only projective GL_d(F_29) Hill & Affine Hill solver',
        description='Runs chunked projective IoC screening and directed bigram graph beam assembly over F_29 for d in {2,3,4}.',
        category='CRYPTANALYSIS & SACRED NUMEROLOGY',
        args=(Arg(name='target', kind='token', choices=(), optional=False, default=None, help='Ciphertext runes, filepath, or page'),),
        options=(
            Option(flags=('--dim',), action='store', type=int, default=2, choices=(), help='Block dimension d in {2,3,4} (default: 2)'),
            Option(flags=('--no-affine',), action='store_true', type=str, default=None, choices=(), help='Restrict to linear Hill ciphers (v = 0)'),
            Option(flags=('--phase-all',), action='store_true', type=str, default=None, choices=(), help='Sweep all dim start phase offsets'),
            Option(flags=('--top-k',), action='store', type=int, default=5, choices=(), help='Top candidates to display'),
        ),
        examples=('/hill 56 --dim 2', '/hill 56 --dim 3 --phase-all'),
        handler='run_hill',
    ),
    CommandSpec(
        name='sbox',
        aliases=(),
        syntax='/sbox <text_filepath_or_page> [--top-k N]',
        summary='Disjoint non-linear F_29 S-Box sweep (inverse, power, Mobius)',
        description='Vectorized evaluation across 31,668 disjoint non-linear GF(29) bijections with Z_crit(N_eff) gating.',
        category='CRYPTANALYSIS & SACRED NUMEROLOGY',
        args=(Arg(name='target', kind='token', choices=(), optional=False, default=None, help='Ciphertext runes, filepath, or page'),),
        options=(Option(flags=('--top-k',), action='store', type=int, default=10, choices=(), help='Top candidates to display'),),
        examples=('/sbox 56', '/sbox 18 --top-k 5'),
        handler='run_sbox',
    ),
    CommandSpec(
        name='stego-dct',
        aliases=(),
        syntax='/stego-dct <filepath> [--no-native] [--incompat]',
        summary='Fridrich OutGuess 0.2 JPEG DCT & text whitespace steganalysis',
        description='Analyzes JPEG luminance DCT coefficients with Fridrich 2002 self-calibrating blockiness beta_hat, JSteg PoV, F5 shrinkage, and text stego channels.',
        category='CRYPTANALYSIS & SACRED NUMEROLOGY',
        args=(Arg(name='filepath', kind='path', choices=(), optional=False, default=None, help='Path to JPEG or text artifact'),),
        options=(
            Option(flags=('--no-native',), action='store_true', type=str, default=None, choices=(), help='Disable optional libjpeg C bridge and use pure-Python SOF0 codec'),
            Option(flags=('--incompat',), action='store_true', type=str, default=None, choices=(), help='Detect Fridrich incompatible 8x8 JPEG DCT blocks'),
        ),
        examples=('/stego-dct scan.jpg', '/stego-dct page.txt'),
        handler='run_stego_dct',
    ),
    CommandSpec(
        name='nist-f29',
        aliases=(),
        syntax='/nist-f29 <text_filepath_or_page> [--dim N] [--perm N]',
        summary='Calibrated GF(29) matrix-rank binomial and AR(1) blue-noise FFT suite',
        description='Evaluates non-overlapping d x d GF(29) rank against P_full(d,29) and AR(1)-whitened 29-channel spectral periodicity.',
        category='CRYPTANALYSIS & SACRED NUMEROLOGY',
        args=(Arg(name='target', kind='token', choices=(), optional=False, default=None, help='Runes, filepath, or page'),),
        options=(
            Option(flags=('--dim',), action='store', type=int, default=4, choices=(), help='Matrix block size (default: 4)'),
            Option(flags=('--perm',), action='store', type=int, default=200, choices=(), help='Permutation count for blue-noise calibration'),
        ),
        examples=('/nist-f29 56', '/nist-f29 18 --perm 300'),
        handler='run_nist_f29',
    ),
    CommandSpec(
        name='oracle',
        aliases=(),
        syntax='/oracle <text_filepath_or_page> [--surrogates N] [--calibrated-controls]',
        summary='5-register runic statistical oracle (Modern/Archaic EN, Latin, Vowel-Dropped, Greek)',
        description='Scores text or rune indices against 5 Futhorc-mapped linguistic registers with doublet-repaired surrogates and N_eff*5 Z_crit correction.',
        category='CRYPTANALYSIS & SACRED NUMEROLOGY',
        args=(Arg(name='target', kind='token', choices=(), optional=False, default=None, help='Runes, Latin, filepath, or page'),),
        options=(
            Option(flags=('--surrogates',), action='store', type=int, default=100, choices=(), help='Number of surrogate shuffles (default: 100)'),
            Option(flags=('--calibrated-controls',), action='store_true', type=str, default=None, choices=(), help='Include calibrated control gap and split-half generalization gap'),
        ),
        examples=('/oracle 56', '/oracle "IN PRINCIPIO ERAT VERBUM"'),
        handler='run_oracle',
    ),
    CommandSpec(
        name='profile',
        aliases=(),
        syntax='/profile [standard|low-spec]',
        summary='Toggle hardware profile between standard and low-spec memory footprint',
        description='Adjusts runtime memory profile for hardware optimization.',
        category='HARDWARE & SYSTEM',
        args=(Arg(name='mode', choices=('standard', 'low-spec'), optional=True, help='Select a hardware profile; omit to show the active profile'),),
        options=(),
        examples=('/profile standard', '/profile low-spec'),
        handler='run_profile',
    ),
    CommandSpec(
        name='status',
        aliases=(),
        syntax='/status',
        summary='Display system telemetry and corpus metrics',
        description='Prints workstation status, hardware profile, corpus document count, and authentic Cicada PGP identity.',
        category='TELEMETRY, BENCHMARKING & SYSTEM',
        args=(),
        options=(),
        examples=('/status',),
        handler='run_status',
    ),
    CommandSpec(
        name='bench',
        aliases=(),
        syntax='/bench [--profile] [--compare BASELINE] [--save-baseline NAME] | /bench calibrate [options]',
        summary='Run microsecond latency benchmark suite, profiling & power calibration',
        description='Executes the Trithemius performance benchmark suite. Measures cryptographic\nprimitive latencies (Agrippa, Kasiski, Al-Kindi, Shannon entropy), supports\ncProfile hotspot profiling, and runs Plant-and-Recover detector calibration via\n/bench calibrate [--families ...] [--lengths ...] [--trials N] [--seed N].',
        category='TELEMETRY, BENCHMARKING & SYSTEM',
        args=(),
        options=(
            Option(flags=('--profile',), action='store_true', help='Run cProfile hotspot profiling'),
            Option(flags=('--save-baseline',), help='Save the run as a named baseline'),
            Option(flags=('--compare',), help='Compare results against a saved baseline'),
        ),
        examples=('/bench', '/bench --profile', '/bench calibrate --trials 25'),
        handler='run_bench',
    ),
    CommandSpec(
        name='export',
        aliases=(),
        syntax='/export [--db-path FILE] [--vault-dir DIR] [--run-id ID] [--method M] [--outcome O] [--since ISO] [--include-sweeps]',
        summary='Export SQLite ledger experiment runs into the Obsidian vault',
        description='Exports recorded experiment_runs (and optional sweep_summaries) from the SQLite\nledger into structured Markdown notes in Trithemius-Knowledge/.',
        category='TELEMETRY, BENCHMARKING & SYSTEM',
        args=(),
        options=(
            Option(flags=('--db-path',), action='store', type=str, default=None, help='Path to SQLite ledger DB'),
            Option(flags=('--vault-dir',), action='store', type=str, default=None, help='Path to Obsidian vault directory'),
            Option(flags=('--run-id',), action='append', type=str, default=None, help='Specific run_id to export (repeatable)'),
            Option(flags=('--method',), action='store', type=str, default=None, help='Filter by method name'),
            Option(flags=('--outcome',), action='store', type=str, default=None, help='Filter by outcome (running, completed, failed, interrupted)'),
            Option(flags=('--since',), action='store', type=str, default=None, help='Filter runs with started_at >= ISO timestamp'),
            Option(flags=('--include-sweeps',), action='store_true', help='Also export sweep_summaries rows'),
        ),
        examples=('/export', '/export --method crack --include-sweeps'),
        handler='run_export',
    ),
    CommandSpec(
        name='clear',
        aliases=(),
        syntax='/clear',
        summary='Clear terminal screen buffer',
        description='Clears the active terminal window for a clean workspace.',
        category='TELEMETRY, BENCHMARKING & SYSTEM',
        args=(),
        options=(),
        examples=('/clear',),
        handler='run_clear',
    ),
    CommandSpec(
        name='help',
        aliases=(),
        syntax='/help [command]',
        summary='Display command manual or detailed help for a specific command',
        description='Shows the complete command manual categorized by function, or detailed\nsyntax, algorithms, and examples for a specific command.',
        category='TELEMETRY, BENCHMARKING & SYSTEM',
        args=(Arg(name='command', optional=True, help='Command or alias; omit for the full manual'),),
        options=(),
        examples=('/help', '/help gematria', '/help vigenere', '/help crack'),
        handler='print_help',
    ),
    CommandSpec(
        name='explain',
        aliases=('trace',),
        syntax='/explain',
        summary='Inspect mathematical calculation steps and formulas from last operation',
        description='Displays step-by-step mathematical calculation events from the most recent\nsolver run (e.g. /crack), showing modules, formulas, substitutions, and verdicts.',
        category='TELEMETRY, BENCHMARKING & SYSTEM',
        args=(),
        options=(),
        examples=('/explain', '/trace'),
        handler='run_explain',
    ),
    CommandSpec(
        name='exit',
        aliases=('quit',),
        syntax='/exit',
        summary='Safely exit and disconnect from Trithemius Workstation',
        description='Terminates the interactive workstation session and returns to shell.',
        category='TELEMETRY, BENCHMARKING & SYSTEM',
        args=(),
        options=(),
        examples=('/exit', '/quit'),
        handler='run_exit',
    ),
)


COMMAND_REGISTRY: Dict[str, CommandSpec] = {}
for _spec in COMMAND_SPECS:
    COMMAND_REGISTRY[_spec.name] = _spec
    for _alias in _spec.aliases:
        COMMAND_REGISTRY[_alias] = _spec


def get_command(name_or_alias: str) -> Optional[CommandSpec]:
    """Look up a canonical command or alias, with or without a leading slash."""
    clean = name_or_alias.strip().lower().lstrip("/")
    return COMMAND_REGISTRY.get(clean)


class CommandDoc(TypedDict):
    """Compatibility shape for the terminal's detailed command help."""

    syntax: str
    summary: str
    description: str
    options: List[str]
    examples: List[str]


def build_command_docs(include_advanced: bool = False) -> Dict[str, CommandDoc]:
    """Project command metadata into the public help mapping."""
    docs: Dict[str, CommandDoc] = {}
    for spec in COMMAND_SPECS:
        opts = [f"{arg.name}: {arg.help}" for arg in spec.args]
        adv_count = 0
        for option in spec.options:
            if option.advanced and not include_advanced:
                adv_count += 1
                continue
            opts.append(f"{', '.join(option.flags)}: {option.help}")
        if adv_count > 0:
            opts.append(
                f"[advanced]: Pass --advanced to '/help {spec.name}' for {adv_count} tuning flags"
            )
        docs[f"/{spec.name}"] = {
            "syntax": spec.syntax,
            "summary": spec.summary,
            "description": spec.description,
            "options": opts,
            "examples": list(spec.examples),
        }
    return docs
