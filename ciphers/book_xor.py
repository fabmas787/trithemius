"""
4D Book-Cipher Indexing, Multi-Stream Byte/Z29 Combiners, XOR Depth Crib-Drag,
and Deterministic SHAKE128/256/SHA3-256 XOF Keystream Generator over GF(29).

All default paths anchored cleanly to Path(__file__).resolve().parent.parent.
Pure ciphers/ module (zero imports from agents/ or workstation/).
"""

from __future__ import annotations

import hashlib
from pathlib import Path
import re
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

M = 29
_REPO_ROOT = Path(__file__).resolve().parent.parent
_DEFAULT_CORPUS_DIR = _REPO_ROOT / "corpus" / "reference_texts"
_WORD_RE = re.compile(r"[A-Za-z0-9'\u16A0-\u16EA]+")


def _extract_token_chars(token: str, alphabet: str) -> str:
    if alphabet == "z29":
        from ciphers.agrippa import INDEX_BY_RUNE, latin_to_rune

        if any(c in INDEX_BY_RUNE for c in token):
            return "".join(c for c in token if c in INDEX_BY_RUNE)
        return "".join(c for c in latin_to_rune(token) if c in INDEX_BY_RUNE)
    if alphabet == "z26":
        return "".join(c for c in token.upper() if "A" <= c <= "Z")
    return token


class BookIndex:
    """
    Multi-schema 4D book index supporting:
    - (section, paragraph, word, char) and (section, line, word, char)
    - 0-based or 1-based coordinate indexing and wrap=True/False
    - Latin Z_26 and canonical Futhorc Z_29 projections.
    """

    def __init__(self, sections: Sequence[str], titles: Optional[Sequence[str]] = None) -> None:
        self.titles = list(titles) if titles is not None else [f"section_{i}" for i in range(len(sections))]
        self.section_paras: List[List[List[str]]] = []
        self.section_lines: List[List[List[str]]] = []

        for raw in sections:
            paras = [p.strip() for p in re.split(r"\n\s*\n+", raw.strip()) if p.strip()]
            para_words = [[w for w in _WORD_RE.findall(p) if w] for p in paras]
            self.section_paras.append([pw for pw in para_words if pw])

            lines = [ln.strip() for ln in raw.splitlines() if ln.strip()]
            line_words = [[w for w in _WORD_RE.findall(ln) if w] for ln in lines]
            self.section_lines.append([lw for lw in line_words if lw])

    @classmethod
    def from_text(cls, text: str, section_delimiter: str = "\n---\n") -> "BookIndex":
        parts = [p for p in text.split(section_delimiter) if p.strip()] if section_delimiter in text else [text]
        return cls(parts)

    @classmethod
    def from_reference_corpus(cls, corpus_dir: Optional[Union[str, Path]] = None) -> "BookIndex":
        cdir = Path(corpus_dir) if corpus_dir is not None else _DEFAULT_CORPUS_DIR
        if not cdir.is_dir():
            return cls([])
        files = sorted(cdir.glob("*.txt"))
        sections = [f.read_text(encoding="utf-8", errors="ignore") for f in files]
        titles = [f.stem for f in files]
        return cls(sections, titles=titles)

    def lookup(
        self,
        section: int,
        container: int,
        word: int,
        char: int,
        schema: str = "paragraph",
        base: int = 1,
        wrap: bool = False,
        alphabet: str = "z26",
    ) -> Dict[str, Any]:
        """Resolve 4D coordinate into raw character and projected Z_26/Z_29 index."""
        containers_all = self.section_paras if schema == "paragraph" else self.section_lines
        if schema not in ("paragraph", "line"):
            raise ValueError(f"Unsupported BookIndex schema: {schema!r}")

        def _resolve_idx(idx: int, length: int) -> int:
            if length == 0:
                raise IndexError("Empty container in BookIndex")
            adj = idx - base
            if wrap:
                return adj % length
            if adj < 0 or adj >= length:
                raise IndexError(f"Coordinate {idx} (base={base}) out of bounds for length {length}")
            return adj

        s_i = _resolve_idx(section, len(containers_all))
        c_i = _resolve_idx(container, len(containers_all[s_i]))
        w_list = containers_all[s_i][c_i]
        w_i = _resolve_idx(word, len(w_list))
        tok = w_list[w_i]
        proj = _extract_token_chars(tok, alphabet)
        if not proj:
            raise IndexError(f"Token {tok!r} empty under alphabet={alphabet!r}")
        ch_i = _resolve_idx(char, len(proj))
        ch = proj[ch_i]

        if alphabet == "z29":
            from ciphers.agrippa import INDEX_BY_RUNE

            val = INDEX_BY_RUNE[ch]
        elif alphabet == "z26":
            val = (ord(ch.upper()) - ord("A")) % 26
        else:
            val = ord(ch)

        return {
            "section": s_i + base,
            "section_title": self.titles[s_i],
            "token": tok,
            "char": ch,
            "value": val,
            "alphabet": alphabet,
        }

    def lookup_sequence(
        self,
        coords: Sequence[Tuple[int, int, int, int]],
        schema: str = "paragraph",
        base: int = 1,
        wrap: bool = False,
        alphabet: str = "z26",
    ) -> List[int]:
        return [
            self.lookup(s, c, w, ch, schema=schema, base=base, wrap=wrap, alphabet=alphabet)["value"]
            for (s, c, w, ch) in coords
        ]


def multi_stream_combine(
    streams: Sequence[Union[bytes, Sequence[int]]],
    op: str = "xor",
) -> Union[bytes, List[int]]:
    """
    Combine 2+ streams over shortest aligned length using:
    'xor', 'sub_mod256', 'add_mod256', 'sub_mod29', 'add_mod29'.
    """
    if not streams:
        return b"" if op in ("xor", "sub_mod256", "add_mod256") else []
    min_len = min(len(s) for s in streams)
    if min_len == 0:
        return b"" if op in ("xor", "sub_mod256", "add_mod256") else []

    if op in ("xor", "sub_mod256", "add_mod256"):
        acc = bytearray(int(x) & 0xFF for x in streams[0][:min_len])
        for s in streams[1:]:
            if op == "xor":
                for i in range(min_len):
                    acc[i] ^= s[i] & 0xFF
            elif op == "sub_mod256":
                for i in range(min_len):
                    acc[i] = (acc[i] - (s[i] & 0xFF)) & 0xFF
            else:
                for i in range(min_len):
                    acc[i] = (acc[i] + (s[i] & 0xFF)) & 0xFF
        return bytes(acc)

    if op in ("sub_mod29", "add_mod29"):
        acc_29 = [int(x) % M for x in streams[0][:min_len]]
        for s in streams[1:]:
            if op == "sub_mod29":
                for i in range(min_len):
                    acc_29[i] = (acc_29[i] - (int(s[i]) % M)) % M
            else:
                for i in range(min_len):
                    acc_29[i] = (acc_29[i] + (int(s[i]) % M)) % M
        return acc_29

    raise ValueError(f"Unsupported multi_stream_combine op: {op!r}")


def _ascii_english_score(data: bytes) -> float:
    if not data:
        return -10.0
    printable = sum(1 for b in data if 32 <= b <= 126 or b in (9, 10, 13))
    letters = sum(1 for b in data if (65 <= b <= 90) or (97 <= b <= 122) or b == 32)
    return (printable / len(data)) + 1.5 * (letters / len(data))


def xor_depth_crib_drag(
    c1: bytes,
    c2: bytes,
    cribs: Sequence[bytes],
    top_k: int = 10,
) -> List[Dict[str, Any]]:
    """
    Two-time-pad XOR depth crib drag over x = c1 ^ c2:
    slides each crib over x to expose plausible plaintext fragments in the companion stream.
    """
    m = min(len(c1), len(c2))
    if m == 0 or not cribs:
        return []
    diff = bytes(a ^ b for a, b in zip(c1[:m], c2[:m]))

    hits: List[Dict[str, Any]] = []
    for crib in cribs:
        clen = len(crib)
        if clen == 0 or clen > m:
            continue
        for pos in range(m - clen + 1):
            recovered = bytes(diff[pos + j] ^ crib[j] for j in range(clen))
            if not all(32 <= b <= 126 or b in (9, 10, 13) for b in recovered):
                continue
            sc = _ascii_english_score(recovered)
            hits.append(
                {
                    "offset": pos,
                    "crib": crib.decode("latin-1", errors="replace"),
                    "recovered": recovered.decode("latin-1", errors="replace"),
                    "recovered_bytes": recovered,
                    "score": round(sc, 4),
                }
            )
    hits.sort(key=lambda item: (-item["score"], item["offset"]))
    return hits[:top_k]


def shake_xof_keystream(
    seed: Union[bytes, str],
    length: int,
    variant: str = "shake256",
    mapping: str = "reject232",
) -> List[int]:
    """
    Deterministically generate a length-symbol Z_29 keystream from SHAKE128 / SHAKE256 / SHA3-256
    using ciphers.keymap.MAPPINGS, dynamically extending XOF output so reject232 always
    returns exact length symbols.
    """
    from ciphers.keymap import MAPPINGS

    if length <= 0:
        return []
    if mapping not in MAPPINGS:
        raise ValueError(f"Unknown keymap mapping {mapping!r}; expected one of {sorted(MAPPINGS)}")
    seed_b = seed.encode("utf-8") if isinstance(seed, str) else bytes(seed)
    v_norm = variant.lower().replace("-", "_")
    map_fn = MAPPINGS[mapping]

    def _xof_bytes(n_bytes: int) -> bytes:
        if v_norm == "shake128":
            return hashlib.shake_128(seed_b).digest(n_bytes)
        if v_norm == "shake256":
            return hashlib.shake_256(seed_b).digest(n_bytes)
        if v_norm == "sha3_256":
            chunks: List[bytes] = []
            ctr = 0
            got = 0
            while got < n_bytes:
                blk = hashlib.sha3_256(seed_b + ctr.to_bytes(4, "big")).digest()
                chunks.append(blk)
                got += len(blk)
                ctr += 1
            return b"".join(chunks)[:n_bytes]
        raise ValueError(f"Unsupported XOF variant: {variant!r}")

    # Oversample if reject232 discards bytes >= 232 (~9.4% loss); retry larger digest if needed
    req_bytes = max(length * 2, 64)
    while True:
        raw = _xof_bytes(req_bytes)
        mapped = map_fn(raw)
        if len(mapped) >= length:
            return mapped[:length]
        req_bytes *= 2


__all__ = [
    "BookIndex",
    "AnchorWordLattice",
    "multi_stream_combine",
    "xor_depth_crib_drag",
    "shake_xof_keystream",
]


class AnchorWordLattice:
    """
    Chu-Valenti-Knight (2010.04746v1) Beta-interpolated anchor word lattice
    and beam-search decoder for unknown book-cipher codes.
    """

    def __init__(
        self,
        vocab: Sequence[str],
        anchors: Dict[int, str],
        kappa: float = 12.0,
        eps: float = 1e-4,
    ) -> None:
        if not vocab:
            raise ValueError("vocab must be non-empty")
        self.vocab: List[str] = list(vocab)
        self.word_to_idx: Dict[str, int] = {w: i for i, w in enumerate(self.vocab)}
        self.anchors: Dict[int, str] = dict(anchors)
        self.sorted_anchor_codes: List[int] = sorted(self.anchors.keys())
        self.kappa = float(kappa)
        if self.kappa < 2.0:
            raise ValueError(f"kappa must be >= 2.0, got {kappa!r}")
        self.eps = float(eps)

    def _anchor_pos(self, code: int) -> float:
        n = len(self.vocab)
        if n <= 1:
            return 0.5
        word = self.anchors.get(code)
        idx = self.word_to_idx.get(word) if word is not None else None
        if idx is None:
            return 0.5
        return idx / (n - 1)

    def _interpolate_m(self, code: int) -> float:
        if not self.sorted_anchor_codes:
            return 0.5
        if code <= self.sorted_anchor_codes[0]:
            return self._anchor_pos(self.sorted_anchor_codes[0])
        if code >= self.sorted_anchor_codes[-1]:
            return self._anchor_pos(self.sorted_anchor_codes[-1])
        import bisect

        pos = bisect.bisect_right(self.sorted_anchor_codes, code)
        a_lo = self.sorted_anchor_codes[pos - 1]
        a_hi = self.sorted_anchor_codes[pos]
        if a_hi == a_lo:
            return self._anchor_pos(a_lo)
        frac = (code - a_lo) / (a_hi - a_lo)
        m_lo = self._anchor_pos(a_lo)
        m_hi = self._anchor_pos(a_hi)
        m = m_lo + frac * (m_hi - m_lo)
        return max(0.0, min(1.0, m))

    def code_word_probabilities(self, code: int) -> List[float]:
        """Compute exact discrete Beta bin probabilities over vocab for integer code."""
        try:
            from ciphers.eprocess import betainc
        except ImportError:
            from eprocess import betainc

        m = self._interpolate_m(code)
        alpha = 1.0 + m * (self.kappa - 2.0)
        beta = 1.0 + (1.0 - m) * (self.kappa - 2.0)
        num_words = len(self.vocab)
        probs: List[float] = []
        prev_cdf = 0.0
        for j in range(num_words):
            next_cdf = float(betainc(alpha, beta, (j + 1) / num_words))
            p_j = (1.0 - self.eps) * max(0.0, next_cdf - prev_cdf) + self.eps / num_words
            probs.append(p_j)
            prev_cdf = next_cdf
        total = sum(probs)
        if total > 0.0:
            probs = [p / total for p in probs]
        return probs

    def decode_lattice_beam(
        self,
        code_seq: Sequence[int],
        beam_width: int = 32,
        lambda_lm: float = 0.5,
        lm_bigram_fn: Optional[Any] = None,
    ) -> List[Tuple[List[str], float]]:
        """Beam search over code_seq scored by log P_Beta(w|c) + lambda_lm * lm_score."""
        import math

        if not code_seq:
            return [([], 0.0)]

        # Each beam item: (word_list, score)
        beams: List[Tuple[List[str], float]] = [([], 0.0)]
        for code in code_seq:
            probs = self.code_word_probabilities(code)
            next_beams: List[Tuple[List[str], float]] = []
            for path, score in beams:
                prev_w = path[-1] if path else None
                for w, p in zip(self.vocab, probs):
                    log_p = math.log(max(p, 1e-300))
                    lm_s = 0.0
                    if lm_bigram_fn is not None and prev_w is not None:
                        lm_s = float(lm_bigram_fn(prev_w, w))
                    next_beams.append((path + [w], score + log_p + lambda_lm * lm_s))
            next_beams.sort(key=lambda item: item[1], reverse=True)
            beams = next_beams[:beam_width]
        return beams
