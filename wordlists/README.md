# Installed Wordlists

This directory stores clean, uppercase, deduplicated English wordlists (3–24 ASCII alphabetic characters, filtered by `_is_valid_corpus_word` in `ciphers/lexicon.py`) for large-scale cryptanalytic key sweeps and extended dictionary lookups.

## Files

- **`01_english_dictionary.txt` (603,467 words):** Merged and deduplicated curated dictionary entries from:
  - `dwyl/english-words` (`words_alpha.txt`, `words.txt`)
  - `dolph/dictionary` (`enable1.txt`)
  - `pbevin/lexicon` (`sowpods.txt`, `twl06.txt`)
  - `atebits/Words` (`en.txt`)
  - `fordsfords/moby_words_2` (Moby Words II: `single.txt`, `common.txt`, `compound.txt`, `crosswd.txt`, `crswd-d.txt`, `fiction.txt`, `names.txt`, `places.txt`)
  - `LibreOffice/dictionaries` (`en_US.dic`, `en_GB.dic`, stem-stripped)
  - macOS `/usr/share/dict/` (`web2`, `web2a`, `propernames`, `connectives`)

- **`02_english_ngrams_extra.txt` (641,670 additional words):** Validated unique words from `david47k/top-english-wordlists` (Google Ngrams `top_english_words_lower_1000000.txt`, `top_english_words_mixed_1000000.txt`, `top_english_nouns_lower_500000.txt`) excluding words already present in `01_english_dictionary.txt` or the curated master dictionary.

Combined with the 9,094-word curated/corpus master dictionary via `get_extended_dictionary()` in `ciphers/lexicon.py`, the total deduplicated vocabulary is **1,248,755** words.

## Usage

- **Sweep all 1,248,755 words (default for `/key-sweep`):**
  ```text
  /key-sweep 56
  ```
- **Sweep only the curated dictionary (603,467 words):**
  ```text
  /key-sweep 56 --wordlist wordlists/01_english_dictionary.txt
  ```
- **Inspect in REPL:**
  ```text
  /lexicon extended
  ```
