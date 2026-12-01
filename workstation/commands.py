"""
Declarative Command Specifications for Trithemius Workstation.
Single source of truth projected onto REPL dispatch, argparse subparsers, help manual, and tab-completion.
"""

from dataclasses import dataclass
from typing import Any, Dict, Optional, Tuple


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
        name='organize',
        aliases=(),
        syntax='/organize',
        summary='Deduplicate and classify corpus documents via Porta',
        description='Corpus curation engine (Porta). Computes SHA-256 digests and normalized rune\nsignatures across all corpus files. Moves duplicates into corpus/_duplicates/\nand generates structured classification metadata.',
        category='CORPUS MANAGEMENT',
        args=(),
        options=(),
        examples=('/organize',),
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
        description='Cryptanalytic polyalphabetic solver. Accepts raw text, a file path (e.g. corpus/page_56_runes.md),\nor a page number (e.g. 56). For transcript files, automatically extracts clean runic text\nisolated from markdown headers and comments. If runes are detected in text or key,\nexecutes Modulo-29 rune shift algebra based on Gematria Primus rune indices.\nOtherwise executes Modulo-26 Classical Latin shift algebra. Supports cleartext Fehu (F)\nskips where key pointer pauses and Fehu passes through unencrypted (as on Welcome & Koan 2).\nAutomatically passes decrypted text through the Al-Kindi statistical gatekeeper to compute\nIndex of Coincidence (IoC), Chi-squared distance to English letter distribution,\nand English dictionary word ratio to determine plausibility.',
        category='CRYPTANALYSIS & SACRED NUMEROLOGY',
        args=(Arg(name='mode', kind='token', choices=('enc', 'dec'), optional=False, default=None, help='Mode'), Arg(name='text', kind='token', choices=(), optional=False, default=None, help='Text or page'), Arg(name='key', kind='token', choices=(), optional=False, default=None, help='Key')),
        options=(Option(flags=('--f-skip',), action='store_true', type=str, default=None, choices=(), help='Enable cleartext Fehu keystream pause'), Option(flags=('--skip-indices',), action='store', type=str, default=None, choices=(), help='Indices to skip')),
        examples=('/vigenere dec 01 DIVINITY --f-skip', '/vigenere dec 12 FIRFUMFERENFE --f-skip', '/vigenere dec corpus/page_56_runes.md DIVINITY', '/vigenere enc "WELCOME PILGRIMS" CICADA'),
        handler='run_vigenere',
    ),
    CommandSpec(
        name='totient-stream',
        aliases=(),
        syntax='/totient-stream <enc|dec> <text_filepath_or_page> [--offset N] [--f-skip] [--skip-indices ...]',
        summary='Liber Primus Prime Totient Stream Cipher (phi(p_i) = p_i - 1 mod 29)',
        description="Executes the canonical Liber Primus stream cipher based on Euler totients of prime numbers:\n    decimal[i] = (decimal[i] - (primes[i + offset] - 1)) mod 29\nwhere primes[k] is the k-th prime (2, 3, 5, 7, 11, ...). Supports cleartext Fehu (F) skips\n(as on Page 56.jpg / 73.jpg 'An end', where index 56 has an unencrypted Fehu pausing the prime pointer).",
        category='CRYPTANALYSIS & SACRED NUMEROLOGY',
        args=(Arg(name='mode', kind='token', choices=('enc', 'dec'), optional=False, default=None, help='Mode'), Arg(name='text', kind='token', choices=(), optional=False, default=None, help='Text or page')),
        options=(
            Option(flags=('--offset', '-o'), action='store', type=int, default=0, choices=(), help='Starting prime offset'),
            Option(flags=('--f-skip',), action='store_true', type=str, default=None, choices=(), help='Enable cleartext Fehu keystream pause'),
            Option(flags=('--skip-indices',), action='store', type=str, default=None, choices=(), help='Comma-separated explicit skip indices'),
        ),
        examples=('/totient-stream dec 71 --f-skip', '/totient-stream dec 56 --f-skip', '/totient-stream enc "AN END WITHIN THE DEEP WEB" --f-skip'),
        handler='run_totient_stream',
    ),
    CommandSpec(
        name='totient',
        aliases=(),
        syntax='/totient <enc|dec> <text_filepath_or_page> [--offset N] [--f-skip] [--skip-indices ...]',
        summary='Liber Primus Prime Totient Stream Cipher (phi(p_i) = p_i - 1 mod 29)',
        description="Executes the canonical Liber Primus stream cipher based on Euler totients of prime numbers:\n    decimal[i] = (decimal[i] - (primes[i + offset] - 1)) mod 29\nwhere primes[k] is the k-th prime (2, 3, 5, 7, 11, ...). Supports cleartext Fehu (F) skips\n(as on Page 56.jpg / 73.jpg 'An end', where index 56 has an unencrypted Fehu pausing the prime pointer).",
        category='CRYPTANALYSIS & SACRED NUMEROLOGY',
        args=(Arg(name='mode', kind='token', choices=('enc', 'dec'), optional=False, default=None, help='Mode'), Arg(name='text', kind='token', choices=(), optional=False, default=None, help='Text or page')),
        options=(
            Option(flags=('--offset', '-o'), action='store', type=int, default=0, choices=(), help='Starting prime offset'),
            Option(flags=('--f-skip',), action='store_true', type=str, default=None, choices=(), help='Enable cleartext Fehu keystream pause'),
            Option(flags=('--skip-indices',), action='store', type=str, default=None, choices=(), help='Comma-separated explicit skip indices'),
        ),
        examples=('/totient dec 71 --f-skip', '/totient dec 56 --f-skip', '/totient enc "AN END WITHIN THE DEEP WEB" --f-skip'),
        handler='run_totient',
    ),
    CommandSpec(
        name='solve',
        aliases=(),
        syntax='/solve [page_id|all]',
        summary='Solve and verify canonical Liber Primus solved pages from official wiki',
        description='Executes and validates the exact canonical cryptographic methods documented on the\nUncovering Cicada wiki for all 9 solved Liber Primus pages:\n1. Page 00: Atbash in F_29\n2. Welcome (01-02): Vigenère DIVINITY with cleartext F-skips\n3. Some wisdom (03): Direct Gematria transliteration\n4. Koan 1 (04-07): Atbash + Caesar (+3) in F_29\n5. The loss of divinity (08-11): Direct Gematria transliteration\n6. Koan 2 (12-13): Vigenère FIRFUMFERENFE with cleartext F-skips\n7. An instruction (14): Direct Gematria transliteration\n8. An end (71 / 56.jpg): Prime Totient Stream Cipher with Fehu skip\n9. Parable (72 / 57.jpg): Direct Gematria transliteration',
        category='CRYPTANALYSIS & SACRED NUMEROLOGY',
        args=(Arg(name='target', kind='token', choices=(), optional=True, default='all', help='Target page or all'),),
        options=(),
        examples=('/solve', '/solve all', '/solve 00', '/solve welcome', '/solve koan1', '/solve 71'),
        handler='run_solve',
    ),
    CommandSpec(
        name='crack',
        aliases=(),
        syntax='/crack <text_filepath_or_page> [--deep] [--compound] [--randomize] [--rotations] [--f-skip] [--extended-dict] [--force-retest-cribs] [--unaligned-cribs] [--crib-limit N] [--top-k N] [--seed N] [--no-metal] [--no-ane] [--zlead]',
        summary='Automated Liber Primus GF(29) Cryptanalytic Cascade Solver with Apple Silicon Acceleration',
        description=(
            'Executes the full 10-stage end-to-end cryptanalytic taxonomy pipeline:\n'
            '1. Triage: Unigram IC, normalized kappa, bigram IC, and conditional entropy.\n'
            '2. Period Detection: Kasiski weighted GCD, difference periodogram comb, and column IoC.\n'
            '3. Periodic Solvers: Separable T-table coordinate optimization, MIC gauge scan, and coupled hill climbing.\n'
            '4. Dictionary Attack: O(m) candidate keyword evaluation using precomputed T-tables.\n'
            '5. Metal GPU Compound Sweeps: Evaluates all W^2 multi-word compound phrases on Metal shaders.\n'
            '6. Deterministic Streams: Totients phi(p), primes, Fibonacci, and natural counters with Fehu skip.\n'
            '7. Crib Dragging: Implied key linear complexity (Berlekamp-Massey) and stream hash bank matching.\n'
            '8. Apple Neural Engine Reranking: Cosine semantic naturalness scoring on CoreML ANE.\n'
            '9. Deep Mode (--deep): 812-space affine transforms, autokey, and cross-page running-key correlation.\n'
            '10. Verification & Ledger: Monte Carlo surrogate shuffle test and persistent SQLite logging.\n\n'
            'Tip: For million-key wordlist/dictionary sweeps or multi-book running-key scans with compressed\n'
            'TestedKeySet deduplication (skipping already-tested keys), use /key-sweep or /running-key-scan.'
        ),
        category='CRYPTANALYSIS & SACRED NUMEROLOGY',
        args=(Arg(name='target', kind='token', choices=(), optional=False, default=None, help='Runes, filepath, or corpus page'),),
        options=(
            Option(flags=('--deep',), action='store_true', type=str, default=None, choices=(), help='Enable slow exhaustive stages: 812 affine transforms, autokey, cross-page running keys, and Metal compound sweeps'),
            Option(flags=('--compound',), action='store_true', type=str, default=None, choices=(), help='Sweep all W^2 two-word compound keys (w1+w2) on Metal GPU without enabling the full --deep suite'),
            Option(flags=('--randomize', '--random'), action='store_true', type=str, default=None, choices=(), help='Shuffle and sample from the full corpus lexicon instead of only top-ranked curated words'),
            Option(flags=('--rotations',), action='store_true', type=str, default=None, choices=(), help='Test every cyclic phase rotation of each dictionary keyword (for mid-key / shifted alignments)'),
            Option(flags=('--f-skip',), action='store_true', type=str, default=None, choices=(), help='Enable cleartext Fehu (F) keystream pause sweeps in Vigenère and stream stages'),
            Option(flags=('--extended-dict',), action='store_true', type=str, default=None, choices=(), help='Score the 1.25M-word extended dictionary in T-table sweeps'),
            Option(flags=('--force-retest-cribs',), action='store_true', type=str, default=None, choices=(), help='Ignore prior ledger exclusions and re-test cribs'),
            Option(flags=('--unaligned-cribs',), action='store_true', type=str, default=None, choices=(), help='Disable word-boundary alignment in crib dragging'),
            Option(flags=('--anti-repeat',), action='store_true', type=str, default=None, choices=(), help='Enable anti-repeat skip-aware beam and FST sweeps'),
            Option(flags=('--hill-dim',), action='store', type=int, default=0, choices=(), help='Enable ciphertext-only Hill/Affine Hill F_29 sweep for dimension d in {2,3,4}'),
            Option(flags=('--sbox',), action='store_true', type=str, default=None, choices=(), help='Enable disjoint non-linear F_29 S-Box sweep (31,668 maps)'),
            Option(flags=('--route-2d',), action='store_true', type=str, default=None, choices=(), help='Enable 2D and Largo split route transposition sweeps'),
            Option(flags=('--crib-limit',), action='store', type=int, default=None, choices=(), help='Cap the number of crib words dragged across the ciphertext in Stage 7 (lower = faster triage)'),
            Option(flags=('--top-k',), action='store', type=int, default=5, choices=(), help='Number of highest-scoring candidate decryptions to validate and display (default: 5)'),
            Option(flags=('--seed',), action='store', type=int, default=None, choices=(), help='Deterministic PRNG seed for randomized lexicon sampling and Monte Carlo surrogate tests'),
            Option(flags=('--no-metal',), action='store_true', type=str, default=None, choices=(), help='Force CPU execution instead of Apple Silicon Metal GPU shaders'),
            Option(flags=('--no-ane',), action='store_true', type=str, default=None, choices=(), help='Skip Apple Neural Engine (CoreML) semantic reranking; use pure statistical rune scoring'),
            Option(flags=('--zlead', '--z-lead'), action='store_true', type=str, default=None, choices=(), help='Sort leaderboard by Z-score descending (highest first)'),
            Option(flags=('--betting-mc',), action='store_true', type=str, default=None, choices=(), help='Use binomial-mixture betting sequential Monte Carlo for early stopping'),
            Option(flags=('--glm',), action='store_true', type=str, default=None, choices=(), help='Score shortlist candidates with 4-gram GLM Z_29 language model'),
            Option(flags=('--fdr',), action='store_true', type=str, default=None, choices=(), help='Apply Donation e-LOND sequential FDR gating on significance'),
        ),
        examples=('/crack 56', '/crack corpus/page_56_runes.md', '/crack 56 --compound', '/crack 56 --deep', '/crack 56 --randomize --rotations', '/crack 56 --crib-limit 200 --top-k 3', '/crack "ᛠᛁᚪ᛫ᛋᚣᛗᛞᚣᛋ᛫ᛒᛞᛄᛞ..."'),
        handler='run_crack',
    ),
    CommandSpec(
        name='hardware',
        aliases=('gpu', 'metal', 'ane'),
        syntax='/hardware (aliases: /gpu, /metal, /ane)',
        summary='Query and benchmark Apple Silicon Metal GPU and Apple Neural Engine acceleration',
        description='Displays detailed hardware telemetry for Apple Silicon hardware acceleration:\n- Metal GPU device name, unified memory buffer allocation, and compute pipeline state\n- GPU benchmark testing 1,000,000 combinatorial key evaluations (throughput in M keys/sec)\n- Apple Neural Engine (ANE) status, core count, TOPS compute capacity, and CoreML provider',
        category='CRYPTANALYSIS & SACRED NUMEROLOGY',
        args=(),
        options=(),
        examples=('/hardware', '/gpu', '/metal', '/ane'),
        handler='run_hardware',
    ),
    CommandSpec(
        name='ledger',
        aliases=(),
        syntax='/ledger [page_id_or_word]',
        summary='Inspect recorded cryptanalytic attempts in the SQLite ledger',
        description='Displays telemetry from the persistent SQLite cryptanalytic ledger:\n- Number of unique candidate words tested for a page or globally\n- Total attempt records stored in SQLite\n- Sample recently tested words to confirm deduplication\n- Substring matching against previously recorded hypotheses',
        category='CRYPTANALYSIS & SACRED NUMEROLOGY',
        args=(Arg(name='target', kind='token', choices=(), optional=True, default=None, help='Page identifier'),),
        options=(),
        examples=('/ledger', '/ledger 56', '/ledger DIVINE'),
        handler='run_ledger',
    ),
    CommandSpec(
        name='triage',
        aliases=(),
        syntax='/triage <text_filepath_or_page>',
        summary='Statistical triage & cipher family classification',
        description='Computes unigram IC, normalized kappa (29*IC), bigram IC, conditional entropy,\nand word-length distribution to classify ciphertext into Monoalphabetic, Periodic\nPolyalphabetic, Transposition, or Stream/OTP cipher families.',
        category='CRYPTANALYSIS & SACRED NUMEROLOGY',
        args=(Arg(name='target', kind='token', choices=(), optional=False, default=None, help='Target page or runes'),),
        options=(),
        examples=('/triage 56', '/triage corpus/page_00_runes.md'),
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
        syntax='/crib <text_filepath_or_page> <crib_word>',
        summary='Slide crib word to extract & analyze implied key fragments',
        description='Slides candidate crib across all ciphertext positions and evaluates implied\nkeystream fragments: Berlekamp-Massey linear complexity over GF(29), constant\nfinite differences, and O(1) matching against precomputed deterministic stream hash bank.',
        category='CRYPTANALYSIS & SACRED NUMEROLOGY',
        args=(Arg(name='target', kind='token', choices=(), optional=False, default=None, help='Target page or runes'), Arg(name='crib_word', kind='token', choices=(), optional=False, default=None, help='Crib word')),
        options=(),
        examples=('/crib 56 DIVINITY', '/crib 56 WELCOME', '/crib corpus/page_56_runes.md SACRED'),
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
        description='Evaluates operational security and steganographic features of text or files.\nChecks for valid PGP message blocks and authenticates against the Cicada 3301\nPGP key (Key ID: 7A35090F, Fingerprint: 52C1 40A7 325F 33B4 7136 2950 20EE 2E87 7A35 090F).\nPerforms header inspection for file format markers and computes Shannon entropy\n(0-8 bits/byte) to identify encrypted payloads vs plain English text.',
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
        options=(Option(flags=('--mode', '-m'), action='store', type=str, default='sub', choices=('sub', 'add', 'beaufort'), help=''), Option(flags=('--f-skip',), action='store_true', type=str, default=None, choices=(), help=''), Option(flags=('--offset', '-o'), action='store', type=int, default=0, choices=(), help='')),
        examples=('/running-key 56 corpus/reference_texts/blake_marriage_heaven_hell.txt --mode sub --f-skip', '/running-key 56 emerson_self_reliance.txt --offset 100'),
        handler='run_running_key',
    ),
    CommandSpec(
        name='running-key-scan',
        aliases=(),
        syntax='/running-key-scan <page> [--ref-dir DIR] [--step N] [--top-k N] [--force] [--f-skip]',
        summary='Sliding window running-key scan across canonical reference texts',
        description='Scans all .txt reference texts in corpus/reference_texts/ across shift modes,\nskipping already-completed sweeps via O(1) batch_digest unless --force is set. Pass --f-skip to also test Fehu-skip.',
        category='CRYPTANALYSIS & SACRED NUMEROLOGY',
        args=(Arg(name='page', kind='token', choices=(), optional=False, default=None, help='Ciphertext page'),),
        options=(Option(flags=('--ref-dir',), action='store', type=str, default=None, choices=(), help='Reference texts directory'), Option(flags=('--step',), action='store', type=int, default=1, choices=(), help='Sliding window step size'), Option(flags=('--top-k',), action='store', type=int, default=5, choices=(), help='Top candidates to retain'), Option(flags=('--limit', '-l'), action='store', type=int, default=None, choices=(), help='Alias for --top-k'), Option(flags=('--force',), action='store_true', type=str, default=None, choices=(), help='Re-scan even if batch_digest is already recorded in ledger'), Option(flags=('--f-skip',), action='store_true', type=str, default=None, choices=(), help='Also test cleartext Fehu (F) keystream pause mode')),
        examples=('/running-key-scan 56', '/running-key-scan 56 --step 2 --top-k 10', '/running-key-scan 56 --force'),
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
            Option(flags=('--no-metal',), action='store_true', type=str, default=None, choices=(), help='Disable Apple Silicon Metal GPU batch scoring'),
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
        args=(Arg(name='action', kind='token', choices=('phrases', 'words', 'extended', 'all'), optional=True, default='phrases', help=''),),
        options=(Option(flags=('--limit',), action='store', type=int, default=50, choices=(), help=''),),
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
        syntax='/stego-dct <filepath> [--no-native]',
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
        syntax='/nist-f29 <text_filepath_or_page> [--dim 4] [--perm 200]',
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
        syntax='/oracle <text_filepath_or_page> [--surrogates 100]',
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
        args=(Arg(name='mode', kind='token', choices=('standard', 'low-spec'), optional=True, default=None, help=''),),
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
        syntax='/bench [--profile] [--compare BASELINE] [--save-baseline NAME]',
        summary='Run microsecond latency benchmark suite & hotspot profiling',
        description='Executes the Trithemius performance benchmark suite. Measures cryptographic\nprimitive latencies (Agrippa, Kasiski, Al-Kindi, Shannon entropy) and\ncan run Python cProfile hotspot profiling.',
        category='TELEMETRY, BENCHMARKING & SYSTEM',
        args=(),
        options=(Option(flags=('--profile',), action='store_true', type=str, default=None, choices=(), help=''), Option(flags=('--save-baseline',), action='store', type=str, default=None, choices=(), help=''), Option(flags=('--compare',), action='store', type=str, default=None, choices=(), help='')),
        examples=('/bench', '/bench --profile'),
        handler='run_bench',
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
        args=(Arg(name='command', kind='token', choices=(), optional=True, default=None, help=''),),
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
        syntax='/exit  OR  /quit',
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
    clean = name_or_alias.strip().lower().lstrip("/")
    return COMMAND_REGISTRY.get(clean)
