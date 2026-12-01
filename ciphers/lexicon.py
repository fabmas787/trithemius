"""
Lexicon — Master Cryptanalytic Keyword & Vocabulary Engine.
Provides comprehensive candidate wordlists and mathematical transformations
for Liber Primus and Cicada 3301 cryptanalysis over GF(29) Futhorc.

Features:
- Curated Sacred, Mathematical, Philosophical, and Lore Key Vocabulary
- Dynamic Extraction and Cleansing of Full Corpus Vocabulary
- Multi-Vector Key Generation: Forward, Reversed, Atbash, Prime Mod 29, Variant Beaufort
- Fast O(1) Prefix and Word Membership Lookups for Crib Dragging
- Beaufort Matrix and Additive Shift Generators for T-table Screening
"""

import os
import re
import sys
import hashlib
import random
import threading
import unicodedata
from functools import lru_cache
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Set, Tuple, Any

CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))
BASE_DIR = os.path.dirname(CURRENT_DIR)
CORPUS_DIR = os.path.join(BASE_DIR, "corpus")
REFERENCE_DIR = os.path.join(CORPUS_DIR, "reference_texts")
WORDLISTS_DIR = os.path.join(BASE_DIR, "wordlists")

if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

try:
    from ciphers.agrippa import INDEX_BY_RUNE, PRIME_BY_RUNE, latin_to_rune
except ImportError:
    from agrippa import INDEX_BY_RUNE, PRIME_BY_RUNE, latin_to_rune

M = 29  # Field size GF(29)

try:
    from agents.ledger import get_tested_cribs_by_mode, get_tested_words
except ImportError:
    try:
        from ledger import get_tested_cribs_by_mode, get_tested_words
    except ImportError:
        get_tested_cribs_by_mode = None
        get_tested_words = None

# =============================================================================
# 1. Curated Sacred, Mathematical & Philosophical Vocabulary
# =============================================================================

_BUILTIN_SACRED_WORDS: List[str] = [
    # Solved Keys & Canonical Cicada Lore
    "WELCOME", "PILGRIM", "PILGRIMS", "PILGRIMAGE", "JOURNEY", "SACRED",
    "PRIME", "PRIMES", "TOTIENT", "TOTIENTS", "WISDOM", "TRUTH", "KNOWLEDGE",
    "BELIEVE", "BELIEF", "FAITH", "DOUBT", "CERTAINTY", "DIVINITY", "DIVINE",
    "CIRCUMFERENCE", "CENTER", "RADIUS", "DIAMETER", "CIRCLE", "CIRCLES",
    "FIRFUMFERENFE", "WARNING", "DEATH", "MASTER", "STUDENT", "STUDENTS",
    "DISCIPLE", "SEEKER", "INITIATE", "NOTHING", "NOTHINGNESS", "VOID",
    "ABYSS", "MESSAGE", "WORDS", "NUMBERS", "SIMPLEST", "STATE", "PATH",
    "END", "DEEP", "WEB", "OBJECT", "KOAN", "KOANS", "PARABLE", "LESSON",
    "CICADA", "INSTAR", "EMERGENCE", "METAMORPHOSIS", "CHRYSALIS", "PUPA",
    "NYMPH", "BROOD", "WING", "WINGS", "FLIGHT", "CYCLE", "PERIODICITY",
    "TRITHEMIUS", "AGRIPPA", "STEGANOGRAPHIA", "POLYGRAPHIA", "TABULA", "RECTA",
    "KASISKI", "ALKINDI", "VIGENERE", "BEAUFORT", "CAESAR", "ATBASH", "SCYTALE",
    "ENIGMA", "VERNAM", "SHANNON", "LIBER", "PRIMUS", "LIBERPRIMUS", "BOOK",
    "RUNES", "FUTHORC", "FUTHARK", "GEMATRIA", "INTERRUPTER", "INTERPUNCT",
    "HASH", "DIGEST", "ONION", "PGP", "SIGNATURE", "AUTHENTIC", "OUTGUESS",
    "PRESERVATION", "INNOCENCE", "DESTINY", "CIRCUMSTANCE", "ARCHITECTURE",
    "BUILDING", "BLOCKS", "COMPOSITE", "COMPOSITES", "FACTOR", "FACTORS",
    "FACTORIZATION", "DIVISOR", "DIVISORS", "FACTORIAL", "MULTIPLE",

    # Sacred Mathematics & Geometry
    "FIBONACCI", "LUCAS", "EULER", "EUCLID", "PYTHAGORAS", "ERATOSTHENES",
    "MERSENNE", "PASCAL", "FERMAT", "GAUSS", "NEWTON", "LEIBNIZ", "BOOLE",
    "TURING", "SPIRAL", "TORUS", "SPHERE", "CYLINDER", "CONE", "POLYHEDRON",
    "PLATONIC", "DODECAHEDRON", "ICOSAHEDRON", "OCTAHEDRON", "HEXAHEDRON",
    "TETRAHEDRON", "TETRACTYS", "SEVEN", "THREE", "THIRTYTHREE", "THREEHUNDRED",
    "GOLDEN", "RATIO", "PHI", "SECTIO", "AUREA", "GEOMETRY", "SYMMETRY",
    "DIMENSION", "PROPORTION", "OCTAVE", "HARMONY", "MODULO", "CONGRUENCE",
    "RESIDUE", "LATTICE", "MATRIX", "DETERMINANT", "GALOIS", "FIELD", "GROUP",
    "RING", "ALGEBRA", "SEQUENCE", "SERIES", "PROGRESSION", "RECURRENCE",
    "LIMIT", "INFINITY", "INFINITE", "FINITE", "DISCRETE", "CONTINUOUS",
    "TOPOLOGY", "MANIFOLD", "EXPONENT", "LOGARITHM", "INTEGRAL", "DERIVATIVE",
    "CONSTANT", "VARIABLE", "FUNCTION", "EQUATION", "ROOT", "SQUARE", "CUBE",

    # Metaphysics, Mysticism & Epistemology
    "REASON", "LOGIC", "UNDERSTANDING", "INTELLECT", "INSIGHT", "INTUITION",
    "PERCEPTION", "CONSCIOUSNESS", "AWARENESS", "MIND", "SPIRIT", "SOUL",
    "MONAD", "DUAD", "TRIAD", "TETRAD", "PENTAD", "HEXAD", "HEPTAD", "OGDOAD",
    "ENNEAD", "DECAD", "DUALITY", "UNITY", "ONE", "ALL", "WHOLE", "PART",
    "PARTS", "CHAOS", "ORDER", "COSMOS", "UNIVERSE", "REALITY", "EXISTENCE",
    "BEING", "BECOMING", "NATURE", "ESSENCE", "SUBSTANCE", "FORM", "MATTER",
    "ENERGY", "BREATH", "REBIRTH", "RESURRECTION", "TRANSCENDENCE",
    "IMMORTALITY", "MORTALITY", "ETERNITY", "TIME", "SPACE", "SHADOW",
    "LIGHT", "DARKNESS", "VEIL", "APOCALYPSE", "REVELATION", "UNVEILING",
    "CONCEALMENT", "SECRECY", "SILENCE", "FATE", "HOLY", "PURITY",
    "SANCTITY", "AMASSING", "INFORMATION", "COMMAND", "COVENANT", "DOCTRINE",
    "CREED", "TEST", "EXPERIENCE", "LOSS", "FIND", "SEEK", "DISCOVER",
    "RECOGNIZE", "REMEMBER", "FORGET", "AWAKEN", "AWAKENING", "DREAM",
    "SLEEP", "ILLUSION", "MAYA", "SHADOWS", "CAVE", "ALLEGORY", "THRESHOLD",
    "PORTAL", "GATEWAY", "GATE", "DOOR", "PASSAGE", "LABYRINTH", "MAZE",

    # Literary & Intertextual Cicada References
    # William Blake
    "TYGER", "LAMB", "MARRIAGE", "HEAVEN", "HELL", "VALA", "URIZEN", "LOS",
    "ALBION", "ENITHARMON", "GOLGONOOZA", "JERUSALEM", "INVENTION", "PROPHECY",
    "POETIC", "GENIUS", "CLEANSED", "DOORS",
    # Ralph Waldo Emerson
    "OVERSOUL", "COMPENSATION", "SELFRELIANCE", "TRANSCENDENTAL", "CORRESPONDENCE",
    # Carl Jung
    "ARCHETYPE", "ARCHETYPES", "SYNCHRONICITY", "INDIVIDUATION", "COLLECTIVE",
    "UNCONSCIOUS", "ANIMA", "ANIMUS", "PERSONA", "ALCHEMY", "ALCHEMICAL",
    "MANDALA", "TRANSFORMATION",
    # Kahlil Gibran & Nietzsche
    "PROPHET", "WANDERER", "SAND", "FOAM", "MADMAN", "GARDEN", "ZARATHUSTRA",
    "UBERMENSCH", "SUPERMAN", "POWER", "APOLLO", "DIONYSUS", "IDOL", "TWILIGHT",
    # Gnostic & WingMakers
    "SOVEREIGN", "SOURCE", "TRIBUTARY", "CHAMBER", "CAPSULE", "ANCIENT",
    "ARROW", "GNOSIS", "ANAMNESIS", "OUROBOROS", "ARCHON", "PLEROMA", "SOPHIA",
    "DEMIURGE", "HYLIC", "PSYCHIC", "PNEUMATIC", "HERMES", "TRISMEGISTUS",
    "SMARAGDINA", "ASABOVE", "SOBELOW",

    # 29 Futhorc Rune Names
    "FEHU", "URUZ", "THURISAZ", "ANSUZ", "RAIDO", "KAUNA", "GEBO", "WUNJO",
    "HAGALAZ", "NAUDIZ", "ISA", "JERA", "EIHWAZ", "PERTHO", "ALGIZ", "SOWILO",
    "TIWAZ", "BERKANA", "EHWAZ", "MANNAZ", "LAGUZ", "INGWAZ", "DAGAZ", "OTHILA",
    "AC", "AESC", "YR", "IOR", "EAR",
    # Old English Rune Name Variants
    "FEOH", "UR", "THORN", "OS", "RAD", "CEN", "GYFU", "WYNN", "HAEGL", "NYD",
    "IS", "GER", "EOH", "PEORD", "EOLH", "SIGEL", "TIR", "BEORC", "EH", "MANN",
    "LAGU", "ING", "DAEG", "ETHEL"
]

_SACRED_LEXICON_PATH = Path(__file__).resolve().parent.parent / "wordlists" / "00_sacred_lexicon.txt"


def _load_sacred_wordlist(path: Path = _SACRED_LEXICON_PATH) -> List[str]:
    """Load curated sacred tokens from wordlists/00_sacred_lexicon.txt with ASCII folding."""
    if not path.is_file():
        return []
    tokens: List[str] = []
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            for raw in f:
                line = raw.split("#", 1)[0].strip()
                if not line:
                    continue
                folded = (
                    unicodedata.normalize("NFKD", line)
                    .encode("ascii", "ignore")
                    .decode("ascii")
                    .upper()
                )
                if folded.isalpha() and len(folded) >= 2:
                    tokens.append(folded)
    except OSError:
        return []
    return tokens


@lru_cache(maxsize=1)
def get_sacred_canonical_words() -> Tuple[str, ...]:
    """Merge built-in sacred words with wordlists/00_sacred_lexicon.txt lazily."""
    seen: Set[str] = set()
    merged: List[str] = []
    for w in _BUILTIN_SACRED_WORDS + _load_sacred_wordlist():
        up = w.upper()
        if up and up not in seen:
            seen.add(up)
            merged.append(up)
    return tuple(merged)


def __getattr__(name: str) -> Any:
    if name == "SACRED_CANONICAL_WORDS":
        return list(get_sacred_canonical_words())
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> List[str]:
    return sorted(list(globals().keys()) + ["SACRED_CANONICAL_WORDS"])


# =============================================================================
# 2. Dynamic Corpus Vocabulary Harvester
# =============================================================================

def _is_valid_corpus_word(token: str, min_len: int = 3, max_len: int = 24) -> bool:
    """Filter out hashes, hexadecimal runs, and non-alphabetic fragments."""
    if not (min_len <= len(token) <= max_len):
        return False
    # Exclude hex strings/hashes
    if len(token) >= 7 and all(c in "0123456789ABCDEF" for c in token):
        return False
    # Must have vowels or vocalic Y
    if not any(c in "AEIOUY" for c in token):
        return False
    # Avoid 5+ consecutive consonants
    if re.search(r"[BCDFGHJKLMNPQRSTVWXZ]{5,}", token):
        return False
    # Must be pure uppercase letters
    return token.isalpha() and token.isupper()


def load_corpus_vocabulary(corpus_dir: str = CORPUS_DIR, min_len: int = 3, max_len: int = 24) -> List[str]:
    """Scan and extract all clean, distinct uppercase words from the corpus files."""
    if not os.path.exists(corpus_dir):
        return []

    words = set()
    for fname in sorted(os.listdir(corpus_dir)):
        if fname.endswith(".md") or fname.endswith(".txt"):
            fpath = os.path.join(corpus_dir, fname)
            try:
                with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                    content = f.read()
                    tokens = re.findall(r"\b[A-Za-z]+\b", content)
                    for t in tokens:
                        up = t.upper()
                        if _is_valid_corpus_word(up, min_len=min_len, max_len=max_len):
                            words.add(up)
            except Exception:
                continue

    return sorted(words)


# =============================================================================
# 2b. Canonical Philosophical Phrases & Reference Text Harvester
# =============================================================================

PHILOSOPHICAL_CANONICAL_PHRASES: List[str] = [
    # William Blake (The Marriage of Heaven and Hell, Auguries of Innocence)
    "FORALLTHATLIVESISHOLY",
    "DOORSOFPERCEPTION",
    "PROVERBSOFHELL",
    "MARRIAGEOFHEAVENANDHELL",
    "GRAINOFSAND",
    "WORLDIANAGRAINOFSAND",
    "HEAVENINAWILDFLOWER",
    "HOLDINFINITY",
    "ETERNITYINANHOUR",
    "AUGURIESOFINNOCENCE",
    "TYGERSOFWRATH",
    "HORSESOFINSTRUCTION",
    "EXUBERANCEISBEAUTY",
    "ROADOFEXCESS",
    "PALACEOFWISDOM",
    "ETERNITYISINLOVE",
    "CLEANSETHEDOORS",
    "INFINITEPALACE",
    "ENERGYISETERNALDELIGHT",

    # Ralph Waldo Emerson (Self-Reliance, The Over-Soul)
    "TRUSTTHYSELF",
    "SELFRELIANCE",
    "THEOVERSOUL",
    "OVERSOUL",
    "INTEGRITYOFYOUROWNMIND",
    "NOTHINGISLASTSACRED",
    "NOTHINGISSACRED",
    "NONCONFORMIST",
    "FOOLISHCONSISTENCY",
    "CIRCUMFERENCEANDCENTER",
    "CENTERANDCIRCUMFERENCE",
    "SPHERICALEXPANSION",
    "UNIVERSALBEAUTY",
    "SOVEREIGNSOUL",
    "DIVINEMIND",
    "COMMANDYOUROWNSELF",
    "ABSOLUTELYTRUSTWORTHY",

    # Friedrich Nietzsche (Thus Spoke Zarathustra)
    "THREEMETAMORPHOSES",
    "THREEFOLDMETAMORPHOSIS",
    "CAMELANDLIONANDCHILD",
    "ZARATHUSTRA",
    "THUSSPOKEZARATHUSTRA",
    "INSTAREMERGENCE",
    "SUPERMAN",
    "OVERMAN",
    "ROPEOVERANABYSS",
    "HOLYYEA",
    "HOLYNAY",
    "SELFOROLLINGWHEEL",
    "FIRSTMOVEMENT",
    "GREATDESPISER",
    "GREATADORER",

    # Hermes Trismegistus (Tabula Smaragdina / Emerald Tablet)
    "ASABOVESOBELOW",
    "SOBELOWASABOVE",
    "THATWHICHISBELOW",
    "THATWHICHISABOVE",
    "TABULASMARAGDINA",
    "EMERALDTABLET",
    "HERMESTRISMEGISTUS",
    "MIRACLESOFONE",
    "PATERSEUSSOL",
    "MATEREIUSLUNA",
    "SEPARATETHEEARTH",

    # Aleister Crowley (Liber AL vel Legis)
    "EVERYMANANDWOMANISASTAR",
    "DOWHATTHOUWILT",
    "SHALLBETHEWHOLEOFTHELAW",
    "LOVEISTHELAW",
    "LOVEUNDERWILL",
    "WORDSISSIXANDFIFTY",
    "DIVIDEADDMULTIPLY",
    "THELEMA",
    "NOTHINGISASECRETKEY",
    "RAHOORKHUIT",
    "HADITANDNUIT",

    # William Gibson (Agrippa - A Book of the Dead)
    "AGRIPPA",
    "ABOOKOFTHEDEAD",
    "THEBLACKALBUM",
    "THEMECHANISMOFTHECAMERA",
    "ACOLDWINDISCOMING",
    "COPPERTOKENS",
    "MEMORIESTURNTODUST",
    "ELROITAN",

    # Gospel of Thomas & Nag Hammadi
    "SEEKANDYESHALLFIND",
    "THEKINGDOMISWITHINYOU",
    "KNOWTHYSELF",
    "MAKETHEPLEROMA",
    "MAKETWONE",
    "INNERLIKETHEOUTER",
    "LIGHTWITHINAPERSON",
    "SPLITTHEWOOD",
    "LIFTTHESTONE",
    "LIVINGFATHER",

    # Kahlil Gibran (The Prophet)
    "SELFKNOWLEDGE",
    "BOUNDLESSANDMEASURELESS",
    "LOTUSOFCOUNTLESSPETALS",
    "THRESHOLDOFYOUROWNMIND",
    "HOUSEOFWISDOM",
    "UNBOUNDANDFREE",
    "WALKINGUPONMYPATH",

    # Carl Jung (Seven Sermons to the Dead)
    "SEVENSERMONSTOTHEDEAD",
    "PLEROMA",
    "CREATURA",
    "PLEROMAANDCREATURA",
    "PRINCIPIUM",
    "INDIVIDUATIONIS",
    "PRINCIPIUMINDIVIDUATIONIS",
    "HOLYABRAXAS",
    "UNIONOFCONTRARIES",
    "EFFECTIVEFULLNESS",

    # Sacred & Cicada Lore
    "THEPRIMESARESACRED",
    "PRIMESARESACRED",
    "TOTIENTFUNCTION",
    "SOVEREIGNSOURCE",
    "ANAMNESIS",
    "WELCOMEPILGRIM",
    "BELIEVETRUTH",
    "LOSSANDINNOCENCE",
    "LOSSOFINNOCENCE",
    "LOSSOFDIVINITY",
    "DIVINITYWITHIN",
    "FINDTHEDIVINITYWITHIN",
    "GREATJOURNEY",
    "THEGREATJOURNEY",
    "SIMPLESTSTATE",
    "SHEDOURCIRCUMFERENCES",
    "PROGRAMYOURMIND",
    "PROGRAMREALITY",
    "ENDOFALLTHINGS",
    "ENDOFJOURNEY",
]


def generate_philosophical_phrases() -> List[str]:
    """
    Returns curated philosophical aphorisms and multi-word phrases
    harvested from canonical Cicada 3301 literary and mystical source texts.
    """
    seen = set()
    phrases = []
    for p in PHILOSOPHICAL_CANONICAL_PHRASES:
        up = p.upper().replace(" ", "").replace("-", "")
        if up and up not in seen:
            seen.add(up)
            phrases.append(up)
    return sorted(phrases)


def load_reference_text_vocabulary(reference_dir: str = REFERENCE_DIR, min_len: int = 3, max_len: int = 24) -> List[str]:
    """Scan and extract all clean, distinct uppercase words from the reference text files."""
    if not os.path.exists(reference_dir):
        return []

    words = set()
    for fname in sorted(os.listdir(reference_dir)):
        if fname.endswith(".md") or fname.endswith(".txt"):
            fpath = os.path.join(reference_dir, fname)
            try:
                with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                    content = f.read()
                    tokens = re.findall(r"\b[A-Za-z]+\b", content)
                    for t in tokens:
                        up = t.upper()
                        if _is_valid_corpus_word(up, min_len=min_len, max_len=max_len):
                            words.add(up)
                    # Also extract hyphenated compound words (e.g. Over-Soul -> OVERSOUL)
                    compounds = re.findall(r"\b[A-Za-z]+-[A-Za-z]+\b", content)
                    for c in compounds:
                        up = c.replace("-", "").upper()
                        if _is_valid_corpus_word(up, min_len=min_len, max_len=max_len):
                            words.add(up)
            except Exception:
                continue

    return sorted(words)


def load_wordlist_vocabulary(
    wordlists_dir: str = WORDLISTS_DIR,
    min_len: int = 3,
    max_len: int = 24,
) -> List[str]:
    """Scan and extract clean, distinct uppercase words from installed wordlist files."""
    if not os.path.exists(wordlists_dir):
        return []

    words: Set[str] = set()
    for fname in sorted(os.listdir(wordlists_dir)):
        if fname.startswith(".") or fname == "00_sacred_lexicon.txt" or not fname.endswith(".txt"):
            continue
        fpath = os.path.join(wordlists_dir, fname)
        if not os.path.isfile(fpath):
            continue
        try:
            with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    w = line.strip()
                    if not w or w.startswith("#"):
                        continue
                    up = w.replace("-", "").upper()
                    if _is_valid_corpus_word(up, min_len=min_len, max_len=max_len):
                        words.add(up)
        except OSError:
            continue

    return sorted(words)


@lru_cache(maxsize=1)
def _get_english_dictionary_set() -> frozenset[str]:
    """Lazily load 01_english_dictionary.txt as a cached frozenset for O(1) validation."""
    return frozenset(_load_wordlist_tier("01_english_dictionary.txt"))


_MORPH_SUFFIXES = (
    "S", "ES", "ED", "D", "ING", "ER", "EST", "LY",
    "NESS", "ITY", "TION", "AL", "IC", "ISM", "IST",
)
_MORPH_Y_SUFFIXES = ("ES", "ED", "ER", "EST", "LY", "NESS")
_MORPH_E_DROP_SUFFIXES = ("ING", "ED", "ER", "EST", "ITY", "AL", "IC", "ISM", "IST")
_MORPH_PREFIXES = ("UN", "EN", "DE", "RE", "IN", "IM", "DIS", "NON")


def _expand_sacred_morphology(roots: Sequence[str], english_set: frozenset[str]) -> List[str]:
    """Deterministically generate English-attested inflections and derivations from sacred roots."""
    if not english_set:
        return []
    seen: Set[str] = set()
    expanded: List[str] = []

    def _keep(cand: str) -> None:
        if cand in english_set and cand not in seen:
            seen.add(cand)
            expanded.append(cand)

    for raw in roots:
        root = raw.upper()
        if len(root) < 4 or not root.isalpha():
            continue
        for suf in _MORPH_SUFFIXES:
            _keep(root + suf)
        if root[-1] == "Y" and root[-2] not in "AEIOU":
            stem = root[:-1] + "I"
            for suf in _MORPH_Y_SUFFIXES:
                _keep(stem + suf)
        if root.endswith("E"):
            stem = root[:-1]
            for suf in _MORPH_E_DROP_SUFFIXES:
                _keep(stem + suf)
        if root.endswith("TE"):
            _keep(root[:-1] + "ION")
        for pre in _MORPH_PREFIXES:
            _keep(pre + root)

    return expanded


# Master combined and deduplicated dictionary
_CACHED_MASTER_DICT: Optional[List[str]] = None
_CACHED_MASTER_DICTS: Dict[Tuple[bool, bool, bool, bool, bool, int, int], List[str]] = {}
_CACHED_MASTER_FROZENSET: Optional[frozenset[str]] = None
_CACHED_MASTER_FROZENSETS: Dict[Tuple[bool, bool, bool, bool, bool, int, int], frozenset[str]] = {}


def get_master_dictionary(
    include_corpus: bool = True,
    include_references: Any = True,
    min_len: int = 3,
    max_len: int = 24,
    include_wordlists: bool = False,
    *,
    include_phrases: bool = True,
    include_morphology: bool = True,
) -> List[str]:
    """
    Returns the comprehensive, deduplicated master keyword dictionary.
    Prioritizes curated sacred terms, philosophical phrases, and dictionary-validated
    sacred morphology, followed by reference text vocabulary, corpus vocabulary,
    and optionally installed wordlists.
    """
    global _CACHED_MASTER_DICT

    # Handle backward-compatible positional arguments: (include_corpus, min_len, max_len)
    if isinstance(include_references, int) and not isinstance(include_references, bool):
        max_len = min_len
        min_len = include_references
        include_references = True
    else:
        include_references = bool(include_references)

    cache_key = (
        bool(include_corpus),
        bool(include_references),
        bool(include_wordlists),
        bool(include_phrases),
        bool(include_morphology),
        int(min_len),
        int(max_len),
    )
    if cache_key in _CACHED_MASTER_DICTS:
        return list(_CACHED_MASTER_DICTS[cache_key])

    seen = set()
    result = []

    def _add_word(w: str, max_l: Optional[int] = None):
        up = w.upper()
        effective_max = max_l if max_l is not None else max_len
        if up not in seen and min_len <= len(up) <= effective_max:
            seen.add(up)
            result.append(up)

    # 1. Add curated sacred words first
    sacred = get_sacred_canonical_words()
    for w in sacred:
        _add_word(w)

    # 2. Add philosophical phrases
    if include_phrases:
        for p in generate_philosophical_phrases():
            _add_word(p, max_l=max(max_len, len(p)))

    # 2b. Add dictionary-validated morphological inflections of sacred roots
    if include_morphology:
        for mw in _expand_sacred_morphology(sacred, _get_english_dictionary_set()):
            _add_word(mw)

    # 3. Add dynamically harvested reference text vocabulary
    if include_references:
        ref_words = load_reference_text_vocabulary(min_len=min_len, max_len=max_len)
        for w in ref_words:
            _add_word(w)

    # 4. Add dynamically harvested corpus vocabulary
    if include_corpus:
        corpus_words = load_corpus_vocabulary(min_len=min_len, max_len=max_len)
        for w in corpus_words:
            _add_word(w)

    # 5. Optionally append installed external wordlists (kept separate by default for fast startup/crack)
    if include_wordlists:
        wl_words = load_wordlist_vocabulary(min_len=min_len, max_len=max_len)
        for w in wl_words:
            _add_word(w)

    _CACHED_MASTER_DICTS[cache_key] = result
    if (
        include_corpus
        and include_references
        and not include_wordlists
        and include_phrases
        and include_morphology
        and min_len == 3
        and max_len == 24
    ):
        _CACHED_MASTER_DICT = result

    return list(result)


def get_master_dictionary_set(
    include_corpus: bool = True,
    include_references: Any = True,
    min_len: int = 3,
    max_len: int = 24,
    include_wordlists: bool = False,
    *,
    include_phrases: bool = True,
    include_morphology: bool = True,
) -> frozenset[str]:
    """
    Returns an immutable frozenset of the deduplicated master keyword dictionary
    for high-performance O(1) membership lookups.
    """
    global _CACHED_MASTER_FROZENSET

    if isinstance(include_references, int) and not isinstance(include_references, bool):
        max_len = min_len
        min_len = include_references
        include_references = True
    else:
        include_references = bool(include_references)

    cache_key = (
        bool(include_corpus),
        bool(include_references),
        bool(include_wordlists),
        bool(include_phrases),
        bool(include_morphology),
        int(min_len),
        int(max_len),
    )
    if cache_key in _CACHED_MASTER_FROZENSETS:
        return _CACHED_MASTER_FROZENSETS[cache_key]

    word_list = get_master_dictionary(
        include_corpus=include_corpus,
        include_references=include_references,
        min_len=min_len,
        max_len=max_len,
        include_wordlists=include_wordlists,
        include_phrases=include_phrases,
        include_morphology=include_morphology,
    )
    fset = frozenset(word_list)
    _CACHED_MASTER_FROZENSETS[cache_key] = fset
    if (
        include_corpus
        and include_references
        and not include_wordlists
        and include_phrases
        and include_morphology
        and min_len == 3
        and max_len == 24
    ):
        _CACHED_MASTER_FROZENSET = fset

    return fset


def get_extended_dictionary(min_len: int = 3, max_len: int = 24) -> List[str]:
    """Return the full deduplicated dictionary combining master vocabulary and installed wordlists."""
    return get_master_dictionary(
        include_corpus=True,
        include_references=True,
        min_len=min_len,
        max_len=max_len,
        include_wordlists=True,
    )


def get_extended_dictionary_set(min_len: int = 3, max_len: int = 24) -> frozenset[str]:
    """Return an immutable frozenset of the full extended dictionary."""
    return get_master_dictionary_set(
        include_corpus=True,
        include_references=True,
        min_len=min_len,
        max_len=max_len,
        include_wordlists=True,
    )


# =============================================================================
# 3. Comprehensive Mathematical Key Transformations
# =============================================================================

def word_to_rune_indices(word: str) -> List[int]:
    """Convert Latin word to GF(29) Futhorc rune indices."""
    runes = latin_to_rune(word)
    return [INDEX_BY_RUNE[c] for c in runes if c in INDEX_BY_RUNE]


def word_to_prime_mod29(word: str) -> List[int]:
    """Convert Latin word to Gematria Primus prime values mod 29."""
    runes = latin_to_rune(word)
    primes = []
    for c in runes:
        if c in PRIME_BY_RUNE:
            primes.append(PRIME_BY_RUNE[c] % M)
    return primes


def word_rune_length(word: str) -> int:
    """Return the encoded GF(29) Futhorc rune length of a Latin word."""
    return sum(1 for c in latin_to_rune(word) if c in INDEX_BY_RUNE)


def dedupe_words_by_runes(words: Sequence[str]) -> List[str]:
    """Collapse words sharing identical GF(29) rune index tuples, preserving first-seen order."""
    seen: Set[Tuple[int, ...]] = set()
    out: List[str] = []
    for w in words:
        key = tuple(word_to_rune_indices(w))
        if key and key not in seen:
            seen.add(key)
            out.append(w)
    return out


def generate_cyclic_rotations(shifts: List[int], word: str, base_label: str = "FORWARD") -> List[Dict[str, Any]]:
    """
    Generate all non-trivial cyclic phase rotations k_{(i + r) mod L} for r in 1..L-1.
    A keyword of length L used in polyalphabetic substitution can begin at any cyclic phase offset.
    """
    L = len(shifts)
    if L < 2:
        return []
    rotations = []
    for r in range(1, L):
        rot_shifts = shifts[r:] + shifts[:r]
        rotations.append({
            "label": f"{base_label}_ROT_{r}",
            "shifts": rot_shifts,
            "word": f"{word}_ROT{r}",
            "length": L,
            "rotation_offset": r,
        })
    return rotations


def generate_all_key_variants(
    word: str,
    include_rotations: bool = False,
    exclude_variant_beaufort: bool = False,
) -> List[Dict[str, Any]]:
    """
    Generate deduplicated cryptanalytic key shift variants for a word:
    FORWARD, REVERSED, ATBASH, REVERSED_ATBASH, PRIME_MOD29, REVERSED_PRIME_MOD29,
    optional VARIANT_BEAUFORT, and optional cyclic phase rotations across all base variants.
    """
    indices = word_to_rune_indices(word)
    if not indices:
        return []

    variants: List[Dict[str, Any]] = []
    seen_shifts: Set[Tuple[int, ...]] = set()

    def _add_variant(label: str, shifts_list: List[int], w_label: str, rot_off: Optional[int] = None) -> None:
        key_t = tuple(shifts_list)
        if key_t in seen_shifts:
            return
        seen_shifts.add(key_t)
        entry: Dict[str, Any] = {
            "label": label,
            "shifts": shifts_list,
            "word": w_label,
            "length": len(shifts_list),
        }
        if rot_off is not None:
            entry["rotation_offset"] = rot_off
        variants.append(entry)

    rev = indices[::-1]
    atbash = [(28 - x) % M for x in indices]
    rev_atbash = atbash[::-1]
    primes_mod = word_to_prime_mod29(word)
    rev_primes_mod = primes_mod[::-1] if primes_mod else []
    additive = [(-x) % M for x in indices]

    _add_variant("FORWARD", indices, word)
    _add_variant("REVERSED", rev, word)
    _add_variant("ATBASH", atbash, word)
    _add_variant("REVERSED_ATBASH", rev_atbash, word)
    if primes_mod:
        _add_variant("PRIME_MOD29", primes_mod, word)
        _add_variant("REVERSED_PRIME_MOD29", rev_primes_mod, word)
    if not exclude_variant_beaufort:
        _add_variant("VARIANT_BEAUFORT", additive, word)

    if include_rotations:
        for base_v in list(variants):
            for rot in generate_cyclic_rotations(base_v["shifts"], word, base_label=base_v["label"]):
                _add_variant(rot["label"], rot["shifts"], rot["word"], rot_off=rot["rotation_offset"])

    return variants


_CACHED_WORDLIST_TIERS: Dict[str, Tuple[str, ...]] = {}


def _load_wordlist_tier(filename: str) -> Tuple[str, ...]:
    """Lazily load and cache a single wordlist file as an uppercase tuple."""
    if filename in _CACHED_WORDLIST_TIERS:
        return _CACHED_WORDLIST_TIERS[filename]
    fpath = os.path.join(WORDLISTS_DIR, filename)
    if not os.path.isfile(fpath):
        _CACHED_WORDLIST_TIERS[filename] = ()
        return ()
    words: List[str] = []
    try:
        with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                w = line.strip().upper()
                if w and not w.startswith("#") and w.isalpha():
                    words.append(w)
    except OSError:
        words = []
    tup = tuple(words)
    _CACHED_WORDLIST_TIERS[filename] = tup
    return tup


def _select_from_tier(
    pool: Any,
    tested_by_mode: Dict[str, Set[str]],
    modes: Tuple[str, ...],
    limit: int,
    page_id: Optional[str],
    randomize: bool,
    rng: Optional[random.Random],
    min_rune_len: Optional[int],
    max_rune_len: Optional[int],
    target_rune_lengths: Optional[Set[int]],
) -> Tuple[List[Tuple[str, Tuple[str, ...]]], int]:
    """
    Select up to `limit` eligible (word, missing_modes) pairs from a tier without
    materializing large filtered copies when pool size is large.
    Returns (selected_items, estimated_remaining).
    """
    total = len(pool)
    if total == 0 or limit <= 0:
        return [], 0

    def _check_word(w: str) -> Optional[Tuple[str, Tuple[str, ...]]]:
        up = w.upper()
        missing = tuple(m for m in modes if up not in tested_by_mode.get(m, set()))
        if not missing:
            return None
        if min_rune_len is not None or max_rune_len is not None:
            r_len = word_rune_length(up)
            if min_rune_len is not None and r_len < min_rune_len:
                return None
            if max_rune_len is not None and r_len > max_rune_len:
                return None
        return (up, missing)

    selected: List[Tuple[str, Tuple[str, ...]]] = []
    seen_pick: Set[str] = set()

    # Fast O(limit) rejection sampling for large pools when <= 50% exhausted
    tested_union_est = min(
        (len(tested_by_mode.get(m, set())) for m in modes),
        default=0,
    )
    if randomize and rng is not None and total > 10000 and tested_union_est < total * 0.5:
        max_probes = min(total, limit * 40)
        fallback_items: List[Tuple[str, Tuple[str, ...]]] = []
        for _ in range(max_probes):
            w = pool[rng.randrange(total)]
            if w in seen_pick:
                continue
            item = _check_word(w)
            if item is None:
                continue
            seen_pick.add(w)
            if target_rune_lengths is not None and word_rune_length(item[0]) not in target_rune_lengths:
                if len(fallback_items) < limit:
                    fallback_items.append(item)
                continue
            selected.append(item)
            if len(selected) >= limit:
                return selected, max(0, total - tested_union_est - len(selected))
        for item in fallback_items:
            if len(selected) >= limit:
                break
            selected.append(item)
        if selected:
            return selected, max(0, total - tested_union_est - len(selected))

    # Sequential or small-pool scan with early break
    start_idx = 0
    if page_id:
        h = int(hashlib.sha256(str(page_id).encode("utf-8")).hexdigest(), 16)
        start_idx = h % total

    if randomize and rng is not None and total <= 20000:
        indices_order = list(range(total))
        rng.shuffle(indices_order)
    else:
        indices_order = None

    fallback_seq: List[Tuple[str, Tuple[str, ...]]] = []
    if indices_order is not None:
        iter_indices = indices_order
    else:
        iter_indices = ((start_idx + offset) % total for offset in range(total))

    for idx in iter_indices:
        w = pool[idx]
        if w in seen_pick:
            continue
        item = _check_word(w)
        if item is None:
            continue
        seen_pick.add(w)
        if target_rune_lengths is not None and word_rune_length(item[0]) not in target_rune_lengths:
            if len(fallback_seq) < limit:
                fallback_seq.append(item)
            continue
        selected.append(item)
        if len(selected) >= limit:
            break

    for item in fallback_seq:
        if len(selected) >= limit:
            break
        selected.append(item)

    rem_est = max(0, total - tested_union_est - len(selected))
    return selected, rem_est


def get_rotated_crib_plan(
    page_id: Optional[str] = None,
    limit: int = 60,
    randomize: bool = False,
    seed: Optional[int] = None,
    min_len: int = 3,
    max_len: int = 24,
    filter_tested: bool = True,
    *,
    modes: Tuple[str, ...] = ("sub", "beaufort", "add"),
    min_rune_len: Optional[int] = None,
    max_rune_len: Optional[int] = None,
    target_rune_lengths: Optional[Set[int]] = None,
    include_tier2b: bool = False,
    allow_exhausted_fallback: bool = False,
) -> Dict[str, Any]:
    """
    Build a phase-isolated, mode-aware crib batch across priority tiers:
    Tier 1 (master dictionary) -> Tier 2A (01_english_dictionary.txt) ->
    optional Tier 2B (02_english_ngrams_extra.txt).
    """
    master_words = get_master_dictionary(min_len=min_len, max_len=max_len)
    if not master_words:
        master_words = list(get_sacred_canonical_words())

    tested_by_mode: Dict[str, Set[str]] = {m: set() for m in modes}
    if filter_tested and page_id:
        if get_tested_cribs_by_mode is not None:
            raw_by_mode = get_tested_cribs_by_mode(page_id)
            for m in modes:
                tested_by_mode[m] = raw_by_mode.get(m, set())
        elif get_tested_words is not None:
            try:
                t_set = get_tested_words(page=page_id, method_prefix="CRIB_DRAG")
                for m in modes:
                    tested_by_mode[m] = t_set
            except Exception:
                pass

    rng = random.Random(seed) if randomize else None

    tiers: List[Tuple[str, Any, Optional[int]]] = [
        ("TIER_1_MASTER", master_words, min_rune_len),
        ("TIER_2A_ENGLISH", _load_wordlist_tier("01_english_dictionary.txt"), max(min_rune_len or 0, 4)),
    ]
    if include_tier2b:
        tiers.append(("TIER_2B_NGRAMS", _load_wordlist_tier("02_english_ngrams_extra.txt"), max(min_rune_len or 0, 5)))

    for tier_name, pool, tier_min_rune in tiers:
        if not pool:
            continue
        items, rem_est = _select_from_tier(
            pool=pool,
            tested_by_mode=tested_by_mode,
            modes=modes,
            limit=limit,
            page_id=page_id,
            randomize=randomize,
            rng=rng,
            min_rune_len=tier_min_rune,
            max_rune_len=max_rune_len,
            target_rune_lengths=target_rune_lengths,
        )
        if items:
            return {
                "items": items,
                "active_tier": tier_name,
                "remaining_in_tier": rem_est,
                "exhausted": False,
            }

    if allow_exhausted_fallback and master_words:
        fallback_items, _ = _select_from_tier(
            pool=master_words,
            tested_by_mode={m: set() for m in modes},
            modes=modes,
            limit=limit,
            page_id=page_id,
            randomize=randomize,
            rng=rng,
            min_rune_len=min_rune_len,
            max_rune_len=max_rune_len,
            target_rune_lengths=target_rune_lengths,
        )
        return {
            "items": fallback_items,
            "active_tier": "TIER_1_FALLBACK",
            "remaining_in_tier": 0,
            "exhausted": True,
        }

    return {
        "items": [],
        "active_tier": "EXHAUSTED",
        "remaining_in_tier": 0,
        "exhausted": True,
    }


def get_rotated_vocabulary(
    page_id: Optional[str] = None,
    limit: int = 60,
    randomize: bool = False,
    seed: Optional[int] = None,
    min_len: int = 3,
    max_len: int = 24,
    filter_tested: bool = True,
    *,
    modes: Tuple[str, ...] = ("sub",),
    min_rune_len: Optional[int] = None,
    max_rune_len: Optional[int] = None,
    target_rune_lengths: Optional[Set[int]] = None,
    include_tier2b: bool = False,
    allow_exhausted_fallback: bool = False,
) -> List[str]:
    """
    Select candidate words for crib dragging with phase-isolated deduplication
    and automatic overflow into installed wordlists once the master pool is exhausted.
    """
    plan = get_rotated_crib_plan(
        page_id=page_id,
        limit=limit,
        randomize=randomize,
        seed=seed,
        min_len=min_len,
        max_len=max_len,
        filter_tested=filter_tested,
        modes=modes,
        min_rune_len=min_rune_len,
        max_rune_len=max_rune_len,
        target_rune_lengths=target_rune_lengths,
        include_tier2b=include_tier2b,
        allow_exhausted_fallback=allow_exhausted_fallback,
    )
    return [w for w, _ in plan["items"]]


# =============================================================================
# 4. Fast Beaufort T-Table Generator
# =============================================================================

def compute_beaufort_t_table(
    indices: List[int],
    m: int,
    unigram_logp: List[float],
) -> List[List[float]]:
    """
    Precomputes the Beaufort T-table where Plaintext = (Key - Ciphertext) mod 29.
    T_beaufort[i][k] = sum_{j} unigram_logp[(k - C_{j*m + i}) mod 29].
    Allows O(m) Beaufort dictionary scoring identical to Vigenère T-tables.
    """
    n = len(indices)
    t_table = [[0.0] * M for _ in range(m)]
    counts = [0] * m

    for pos in range(n):
        col = pos % m
        c = indices[pos] % M
        counts[col] += 1
        for k in range(M):
            p = (k - c) % M
            t_table[col][k] += unigram_logp[p]

    for col in range(m):
        if counts[col] > 0:
            for k in range(M):
                t_table[col][k] /= counts[col]

    return t_table


# =============================================================================
# 5. Fast Prefix and Word Set Indexing for High-Speed Crib Dragging
# =============================================================================

class FastLexiconIndex:
    """O(1) prefix and word membership checker across full master vocabulary."""

    def __init__(self, words: Optional[List[str]] = None):
        self._words_arg = words
        self._lock = threading.Lock()
        self._built = False
        self._words: Optional[List[str]] = words
        self._rune_words: frozenset[str] = frozenset()
        self._rune_prefixes: frozenset[str] = frozenset()

    def _ensure_built(self) -> None:
        if self._built:
            return
        with self._lock:
            if self._built:
                return
            words = self._words_arg if self._words_arg is not None else get_master_dictionary()
            rune_words = set()
            rune_prefixes = set()
            for w in words:
                rw = "".join(c for c in latin_to_rune(w) if c in INDEX_BY_RUNE)
                if rw and len(rw) >= 3:
                    rune_words.add(rw)
                    for k in range(3, len(rw) + 1):
                        rune_prefixes.add(rw[:k])
            self._words = words
            self._rune_words = frozenset(rune_words)
            self._rune_prefixes = frozenset(rune_prefixes)
            self._built = True

    @property
    def words(self) -> List[str]:
        self._ensure_built()
        return self._words if self._words is not None else []

    @property
    def rune_words(self) -> frozenset[str]:
        self._ensure_built()
        return self._rune_words

    @property
    def rune_prefixes(self) -> frozenset[str]:
        self._ensure_built()
        return self._rune_prefixes

    def is_word(self, rune_str: str) -> bool:
        self._ensure_built()
        return rune_str in self._rune_words

    def is_prefix(self, rune_str: str) -> bool:
        self._ensure_built()
        return rune_str in self._rune_prefixes


# Global singleton instance for high-performance crib dragging (lazily built on first lookup)
LEXICON_INDEX = FastLexiconIndex()
