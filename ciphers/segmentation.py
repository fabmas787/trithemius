"""
Pure-Python Viterbi word segmentation for Latin/English and GF(29) Futhorc rune streams.
Zero imports from agents/ or workstation/, and zero disk I/O at module import time.
"""

from __future__ import annotations

import math
import re
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

from ciphers.agrippa import INDEX_BY_RUNE, LATIN_BY_RUNE, RUNE_BY_INDEX, latin_to_rune

_FALLBACK_WORDS: Tuple[str, ...] = (
    "THE", "AND", "OF", "TO", "IN", "IS", "IT", "YOU", "THAT", "HE", "WAS", "FOR",
    "ON", "ARE", "WITH", "AS", "I", "HIS", "THEY", "BE", "AT", "ONE", "HAVE", "THIS",
    "FROM", "OR", "HAD", "BY", "WORD", "BUT", "NOT", "WHAT", "ALL", "WERE", "WE",
    "WHEN", "YOUR", "CAN", "SAID", "THERE", "USE", "AN", "EACH", "WHICH", "SHE",
    "DO", "HOW", "THEIR", "IF", "WILL", "UP", "OTHER", "ABOUT", "OUT", "MANY",
    "THEN", "THEM", "THESE", "SO", "SOME", "HER", "WOULD", "MAKE", "LIKE", "HIM",
    "INTO", "TIME", "HAS", "LOOK", "TWO", "MORE", "WRITE", "GO", "SEE", "NUMBER",
    "NO", "WAY", "COULD", "PEOPLE", "MY", "THAN", "FIRST", "WATER", "BEEN", "CALL",
    "WHO", "OIL", "ITS", "NOW", "FIND", "LONG", "DOWN", "DAY", "DID", "GET", "COME",
    "MADE", "MAY", "PART", "INSTRUCTION", "COMMAND", "OWN", "SELF", "PRIMUS",
    "LIBER", "WISDOM", "DIVINE", "TRUTH", "SACRED", "CIRCUMFERENCE", "INSTAR",
)

_LATIN_LOGP: Optional[Dict[str, float]] = None
_LATIN_LOGP_MIN: float = -20.0
_RUNE_TRIE: Optional[Dict[int, Any]] = None  # type: ignore[name-defined]


def _repo_root() -> Path:
    return Path(__file__).resolve().parent.parent


def _load_latin_unigrams() -> Tuple[Dict[str, float], float]:
    global _LATIN_LOGP, _LATIN_LOGP_MIN
    if _LATIN_LOGP is not None:
        return _LATIN_LOGP, _LATIN_LOGP_MIN

    root = _repo_root()
    sacred = root / "wordlists" / "00_sacred_lexicon.txt"
    english = root / "wordlists" / "01_english_dictionary.txt"

    raw_weights: Dict[str, float] = {}
    rank = 1
    for path, boost in ((sacred, 4.0), (english, 1.0)):
        if path.is_file():
            try:
                with path.open("r", encoding="utf-8", errors="ignore") as fh:
                    for line in fh:
                        w = line.strip().upper()
                        if not w or not w.isalpha():
                            continue
                        score = boost / (rank + 10.0)
                        if w not in raw_weights or score > raw_weights[w]:
                            raw_weights[w] = score
                        rank += 1
            except OSError:
                pass

    if not raw_weights:
        for idx, w in enumerate(_FALLBACK_WORDS, start=1):
            raw_weights[w] = 1.0 / (idx + 5.0)

    total = sum(raw_weights.values()) or 1.0
    log_probs = {w: math.log(v / total) for w, v in raw_weights.items()}
    log_p_min = min(log_probs.values()) - 2.0

    _LATIN_LOGP = log_probs
    _LATIN_LOGP_MIN = log_p_min
    return _LATIN_LOGP, _LATIN_LOGP_MIN


def _get_rune_trie() -> Dict[int, object]:
    global _RUNE_TRIE
    if _RUNE_TRIE is not None:
        return _RUNE_TRIE

    log_probs, _ = _load_latin_unigrams()
    trie: Dict[int, object] = {}
    for word, lp in log_probs.items():
        if len(word) > 24:
            continue
        r_str = latin_to_rune(word)
        r_seq = [INDEX_BY_RUNE[ch] for ch in r_str if ch in INDEX_BY_RUNE]
        if not r_seq:
            continue
        node: Dict[int, object] = trie
        for r in r_seq:
            nxt = node.get(r)
            if not isinstance(nxt, dict):
                nxt = {}
                node[r] = nxt
            node = nxt
        prev = node.get(-1)
        if prev is None or (isinstance(prev, tuple) and lp > prev[0]):
            node[-1] = (lp, word)

    _RUNE_TRIE = trie
    return _RUNE_TRIE


def _viterbi_latin_token(token: str, max_word_len: int) -> str:
    n = len(token)
    if n <= 1:
        return token

    log_probs, log_p_min = _load_latin_unigrams()
    upper = token.upper()

    dp = [-math.inf] * (n + 1)
    back = [0] * (n + 1)
    dp[0] = 0.0

    for i in range(1, n + 1):
        best_val = -math.inf
        best_j = i - 1
        start = max(0, i - max_word_len)
        for j in range(start, i):
            sub = upper[j:i]
            lp = log_probs.get(sub)
            if lp is None:
                L = i - j
                lp = log_p_min - L * math.log(29.0)
            cand = dp[j] + lp
            if cand > best_val:
                best_val = cand
                best_j = j
        dp[i] = best_val
        back[i] = best_j

    pieces: List[str] = []
    idx = n
    while idx > 0:
        prev = back[idx]
        pieces.append(token[prev:idx])
        idx = prev
    pieces.reverse()
    return " ".join(pieces)


def segment_latin_viterbi(text: str, max_word_len: int = 16) -> str:
    """
    Segment unspaced uppercase/mixed Latin text in O(N * max_word_len) DP,
    preserving existing spaces and punctuation cleanly.
    """
    if not text:
        return ""
    parts = re.split(r"([A-Za-z]+)", text)
    out: List[str] = []
    for part in parts:
        if not part:
            continue
        if part.isalpha():
            out.append(_viterbi_latin_token(part, max_word_len=max_word_len))
        else:
            out.append(part)
    return "".join(out)


def segment_runes_viterbi(
    indices: Sequence[int],
    max_word_len: int = 16,
) -> Tuple[str, float]:
    """
    Segment raw Z_29 rune indices directly using a lazy Z_29 prefix trie.
    Returns (segmented_latin, log_word_prob_per_rune).
    """
    seq = [int(x) % 29 for x in indices]
    n = len(seq)
    if n == 0:
        return "", 0.0

    _, log_p_min = _load_latin_unigrams()
    trie = _get_rune_trie()

    dp = [-math.inf] * (n + 1)
    back: List[Tuple[int, str]] = [(0, "") for _ in range(n + 1)]
    dp[0] = 0.0

    for i in range(n):
        if dp[i] == -math.inf:
            continue
        node: Dict[int, object] = trie
        limit = min(n, i + max_word_len)
        matched_any = False
        for j in range(i, limit):
            r = seq[j]
            nxt = node.get(r)
            if not isinstance(nxt, dict):
                break
            node = nxt
            end_info = node.get(-1)
            if isinstance(end_info, tuple):
                lp, word = end_info
                cand = dp[i] + lp
                if cand > dp[j + 1]:
                    dp[j + 1] = cand
                    back[j + 1] = (i, word)
                    matched_any = True

        # Smooth single-rune OOV fallback so DP never collapses to -inf
        oov_lp = log_p_min - math.log(29.0)
        cand_oov = dp[i] + oov_lp
        if not matched_any or cand_oov > dp[i + 1]:
            if cand_oov > dp[i + 1]:
                dp[i + 1] = cand_oov
                back[i + 1] = (i, LATIN_BY_RUNE[RUNE_BY_INDEX[seq[i]]])

    words: List[str] = []
    idx = n
    while idx > 0:
        prev, w = back[idx]
        words.append(w if w else LATIN_BY_RUNE[RUNE_BY_INDEX[seq[idx - 1]]])
        idx = prev
    words.reverse()
    return " ".join(words), dp[n] / float(n)
