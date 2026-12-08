# Liber Primus — Deciphered Outputs (`crack` Pages 00–09)

> **Source & Verification Note:** The `/crack` command persists winning solver metadata and a 150-character plaintext preview (`result_preview`) to [`vectordb/ledger.sqlite3`](../vectordb/ledger.sqlite3) (`canonical_attempts` table) rather than writing separate text files to disk. The full deciphered outputs below were reconstructed from [`corpus/page_00_runes.md`](../corpus/page_00_runes.md)–[`corpus/page_09_runes.md`](../corpus/page_09_runes.md) using the exact winning methods and keys recorded in the `2026-11-25 03:02–03:10 UTC` run sequence and verified byte-for-byte against every stored ledger preview.
>
> **Page Range:** Pages `00`–`08` comprise the first 9 pages (0-indexed); `Page 09` is also included because it was run in the same sequential `/crack` session (and represents the 9th page following the `Page 00` warning).

---

## Summary of `crack` Runs

| Page | Title | Source File | Runes | Winning Method | Key | Score | Z-Score | Ledger Attempt (UTC) |
| :--- | :--- | :--- | ---: | :--- | :--- | ---: | ---: | :--- |
| **00** | A Warning | `page_00_runes.md` | 184 | `CANONICAL_ATBASH_F29` | `ATBASH` | -1.6592 | +43.19 | `#26142` (`03:02:55`) |
| **01** | Welcome (Part 1) | `page_01_runes.md` | 251 | `CANONICAL_VIGENERE_DIVINITY_FSKIP` | `DIVINITY (F-skip)` | -1.7939 | +56.19 | `#26299` (`03:03:46`) |
| **02** | Welcome (Part 2) | `page_02_runes.md` | 264 | `DICTIONARY_FORWARD_ROT_4_FSKIP_PERIOD_8` | `DIVINITY_ROT4 (F-skip)` | -1.8019 | +46.00 | `#26456` (`03:04:24`) |
| **03** | Some Wisdom | `page_03_runes.md` | 157 | `CANONICAL_DIRECT_TRANSLITERATION` | `IDENTITY` | -1.8812 | +21.32 | `#26613` (`03:05:01`) |
| **04** | Koan 1 (Part 1) | `page_04_runes.md` | 209 | `CANONICAL_ATBASH_SHIFT_3` | `ATBASH+3` | -2.2765 | +43.61 | `#26770` (`03:05:47`) |
| **05** | Koan 1 (Part 2) | `page_05_runes.md` | 210 | `CANONICAL_ATBASH_SHIFT_3` | `ATBASH+3` | -2.3452 | +36.83 | `#26927` (`03:06:24`) |
| **06** | Koan 1 (Part 3) | `page_06_runes.md` | 218 | `CANONICAL_ATBASH_SHIFT_3` | `ATBASH+3` | -2.3773 | +39.23 | `#27084` (`03:07:10`) |
| **07** | Koan 1 (Part 4) | `page_07_runes.md` | 141 | `CANONICAL_ATBASH_SHIFT_3` | `ATBASH+3` | -1.9912 | +42.29 | `#27241` (`03:07:49`) |
| **08** | The Loss of Divinity (Part 1) | `page_08_runes.md` | 187 | `CANONICAL_DIRECT_TRANSLITERATION` | `IDENTITY` | -1.7911 | +20.74 | `#27398` (`03:08:19`) |
| **09** | The Loss of Divinity (Part 2) | `page_09_runes.md` | 207 | `CANONICAL_DIRECT_TRANSLITERATION` | `IDENTITY` | -2.1905 | +12.42 | `#27555` (`03:08:49`) |

*Note on Gematria Primus orthography:* In raw Futhorc-to-Latin transliteration, `ᚢ` maps to `U` (`BELIEUE`, `HAUE`, `UOID`), `ᚳ` maps to `C` (`BOOC`, `CNOW`, `COAN`, `ASCED`, `LICE`, `THINC`, `LUCC`, `WEAC`), `ᛝ` maps to `ING` (`CNOW`/`CHAINGE`/`LOING`/`STROING`), and `ᛡ` maps to `IA` (`ILLUSIANS`, `INSTRUCTIAN`, `CONSUMPTIAN`, `PRESERUATIAN`, `DECEPTIAN`). The formatted text below rejoins mid-word line wraps across manuscript margins while preserving the exact decoded characters. The dual-reading rune `ᛡ` (IA/IO) is *not* a decoding error: the manuscript itself writes `ᛡ` in those positions and the wiki reads it as `IO` there. The workstation therefore decodes `ᛡ` canonically as `IA` (INSTRUCTIAN) and additionally exposes the wiki reading via `plaintext_latin_wiki` / the "Wiki Orthography Reading" line (`ciphers/agrippa.py:to_wiki_reading`).

---

## Page 00 — A Warning

- **Source:** [`corpus/page_00_runes.md`](../corpus/page_00_runes.md) (`01.jpg`, 184 runes)
- **Triage:** `MONOALPHABETIC_SUBSTITUTION` (`IC = 0.06403`, `κ = 1.8569`)
- **Solver Method:** `CANONICAL_ATBASH_F29` | **Key:** `ATBASH` | **Period:** `1`
- **Statistics:** Score `-1.6592` | Z-Score `+43.19` | `p_adj = 2.15e-10` | Significant: `True`

### Deciphered Text

> **A WARNING**
>
> BELIEUE NOTHING FROM THIS BOOC. EXCEPT WHAT YOU CNOW TO BE TRUE. TEST THE CNOWLEDGE. FIND YOUR TRUTH. EXPERIENCE YOUR DEATH. DO NOT EDIT OR CHAINGE THIS BOOC. OR THE MESSAGE CONTAINED WITHIN. EITHER THE WORDS OR THEIR NUMBERS. FOR ALL IS SACRED.

<details>
<summary>Raw <code>crack</code> plaintext &amp; decrypted runes</summary>

```text
A WARNING
BELIEUE NOTHING FROM 
THIS BOOC
EXCEPT WHAT YOU
 CNOW TO BE TRUE
TEST THE C
NOWLEDGE
FIND YOUR TRUTH
EX
PERIENCE YOUR DEATH
DO NOT EDIT O
R CHAINGE THIS BOOC
OR THE MESSAGE 
CONTAINED WITHIN
EITHER THE WO
RDS OR THEIR NUMBERS
FOR ALL I
S SACRED
```

```text
ᚪ᛫ᚹᚪᚱᚾᛝ᛬ᛒᛖᛚᛁᛖᚢᛖ᛫ᚾᚩᚦᛝ᛫ᚠᚱᚩᛗ᛫
ᚦᛁᛋ᛫ᛒᚩᚩᚳ᛬ᛖᛉᚳᛖᛈᛏ᛫ᚹᚻᚪᛏ᛫ᚣᚩᚢ
᛫ᚳᚾᚩᚹ᛫ᛏᚩ᛫ᛒᛖ᛫ᛏᚱᚢᛖ᛬ᛏᛖᛋᛏ᛫ᚦᛖ᛫ᚳ
ᚾᚩᚹᛚᛖᛞᚷᛖ᛬ᚠᛁᚾᛞ᛫ᚣᚩᚢᚱ᛫ᛏᚱᚢᚦ᛬ᛖᛉ
ᛈᛖᚱᛁᛖᚾᚳᛖ᛫ᚣᚩᚢᚱ᛫ᛞᛠᚦ᛬ᛞᚩ᛫ᚾᚩᛏ᛫ᛖᛞᛁᛏ᛫ᚩ
ᚱ᛫ᚳᚻᚪᛝᛖ᛫ᚦᛁᛋ᛫ᛒᚩᚩᚳ᛬ᚩᚱ᛫ᚦᛖ᛫ᛗᛖᛋᛋᚪᚷᛖ᛫
ᚳᚩᚾᛏᚪᛁᚾᛖᛞ᛫ᚹᛁᚦᛁᚾ᛬ᛖᛁᚦᛖᚱ᛫ᚦᛖ᛫ᚹᚩ
ᚱᛞᛋ᛫ᚩᚱ᛫ᚦᛖᛁᚱ᛫ᚾᚢᛗᛒᛖᚱᛋ᛬ᚠᚩᚱ᛫ᚪᛚᛚ᛫ᛁ
ᛋ᛫ᛋᚪᚳᚱᛖᛞ᛬
```

</details>

---

## Page 01 — Welcome (Part 1)

- **Source:** [`corpus/page_01_runes.md`](../corpus/page_01_runes.md) (`03.jpg`, 251 runes)
- **Triage:** `PERIODIC_POLYALPHABETIC` (`IC = 0.04229`, `κ = 1.2265`)
- **Solver Method:** `CANONICAL_VIGENERE_DIVINITY_FSKIP` | **Key:** `DIVINITY (F-skip)` (`ᛞᛁᚢᛁᚾᛁᛏᚣ`) | **Period:** `8`
- **Statistics:** Score `-1.7939` | Z-Score `+56.19` | `p_adj = 3.54e-05` | Significant: `True`

### Deciphered Text

> **WELCOME**
>
> WELCOME PILGRIM TO THE GREAT JOURNEY TOWARD THE END OF ALL THINGS. IT IS NOT AN EASY TRIP, BUT FOR THOSE WHO FIND THEIR WAY HERE IT IS A NECESSARY ONE.
>
> ALOING THE WAY YOU WILL FIND AN END TO ALL STRUGGLE AND SUFFERING, YOUR INNOCENCE, YOUR ILLUSIANS, YOUR CERTAINTY, AND YOUR REALITY. ULTIMATELY, YOU WILL DISCOUER AN END TO SELF.

<details>
<summary>Raw <code>crack</code> plaintext &amp; decrypted runes</summary>

```text
WELCOME
WELCOME

 PIL
GRIM

 TO THE GREAT JOU
RNEY TOWARD THE END OF 
ALL THINGS
IT IS NOT AN EASY TRIP


BUT FOR THOSE WHO FIND THEIR WAY 
HERE IT IS A NECESSARY ONE
A
LOING THE WAY YOU WILL FIND AN EN
D TO ALL STRUGGLE AND SUFFE
RING

 YOUR INNOCENCE

 YOUR ILLU
SIANS YOUR CERTAINTY

 AND YOU
R REALITY
ULTIMATELY

 YOU W
ILL DISCOUER AN END TO SELF
```

```text
ᚹᛖᛚᚳᚩᛗᛖ᛬ᚹᛖᛚᚳᚩᛗᛖ᛭᛫ᛈᛁᛚ
ᚷᚱᛁᛗ᛭᛫ᛏᚩ᛫ᚦᛖ᛫ᚷᚱᛠᛏ᛫ᛄᚩᚢ
ᚱᚾᛖᚣ᛫ᛏᚩᚹᚪᚱᛞ᛫ᚦᛖ᛫ᛖᚾᛞ᛫ᚩᚠ᛫
ᚪᛚᛚ᛫ᚦᛝᛋ᛬ᛁᛏ᛫ᛁᛋ᛫ᚾᚩᛏ᛫ᚪᚾ᛫ᛠᛋᚣ᛫ᛏᚱᛁᛈ
᛭ᛒᚢᛏ᛫ᚠᚩᚱ᛫ᚦᚩᛋᛖ᛫ᚹᚻᚩ᛫ᚠᛁᚾᛞ᛫ᚦᛖᛁᚱ᛫ᚹᚪᚣ᛫
ᚻᛖᚱᛖ᛫ᛁᛏ᛫ᛁᛋ᛫ᚪ᛫ᚾᛖᚳᛖᛋᛋᚪᚱᚣ᛫ᚩᚾᛖ᛬ᚪ
ᛚᚩᛝ᛫ᚦᛖ᛫ᚹᚪᚣ᛫ᚣᚩᚢ᛫ᚹᛁᛚᛚ᛫ᚠᛁᚾᛞ᛫ᚪᚾ᛫ᛖᚾ
ᛞ᛫ᛏᚩ᛫ᚪᛚᛚ᛫ᛋᛏᚱᚢᚷᚷᛚᛖ᛫ᚪᚾᛞ᛫ᛋᚢᚠᚠᛖ
ᚱᛝ᛭᛫ᚣᚩᚢᚱ᛫ᛁᚾᚾᚩᚳᛖᚾᚳᛖ᛭᛫ᚣᚩᚢᚱ᛫ᛁᛚᛚᚢ
ᛋᛡᚾᛋ᛫ᚣᚩᚢᚱ᛫ᚳᛖᚱᛏᚪᛁᚾᛏᚣ᛭᛫ᚪᚾᛞ᛫ᚣᚩᚢ
ᚱ᛫ᚱᛠᛚᛁᛏᚣ᛬ᚢᛚᛏᛁᛗᚪᛏᛖᛚᚣ᛭᛫ᚣᚩᚢ᛫ᚹ
ᛁᛚᛚ᛫ᛞᛁᛋᚳᚩᚢᛖᚱ᛫ᚪᚾ᛫ᛖᚾᛞ᛫ᛏᚩ᛫ᛋᛖᛚᚠ
```

</details>

---

## Page 02 — Welcome (Part 2)

- **Source:** [`corpus/page_02_runes.md`](../corpus/page_02_runes.md) (`04.jpg`, 264 runes)
- **Triage:** `APERIODIC_OR_STREAM` (`IC = 0.03851`, `κ = 1.1169`)
- **Solver Method:** `DICTIONARY_FORWARD_ROT_4_FSKIP_PERIOD_8` | **Key:** `DIVINITY_ROT4 (F-skip)` (`ᚾᛁᛏᚣᛞᛁᚢᛁ`) | **Period:** `8`
- **Statistics:** Score `-1.8019` | Z-Score `+46.00` | `p_adj = 8.53e-10` | Significant: `True`

### Deciphered Text

> IT IS THROUGH THIS PILGRIMAGE THAT WE SHAPE OURSELUES AND OUR REALITIES. JOURNEY DEEP WITHIN AND YOU WILL ARRIUE OUTSIDE. LICE THE INSTAR, IT IS ONLY THROUGH GOING WITHIN THAT WE MAY EMERGE.
>
> **WIDSOM**
>
> YOU ARE A BEING UNTO YOURSELF. YOU ARE A LAW UNTO YOURSELF. EACH INTELLIGENCE IS HOLY. FOR ALL THAT LIUES IS HOLY.
>
> **AN INSTRUCTIAN**
>
> COMMAND YOUR OWN SELG.

*(Note: The final rune decodes as `G` (`ᛋᛖᛚᚷ` / `SELG`) under the automated Viterbi F-skip pass on `page_02_runes.md`; the intended word is `SELF`.)*

<details>
<summary>Raw <code>crack</code> plaintext &amp; decrypted runes</summary>

```text

IT IS THROUGH THIS PILGRIM
AGE THAT WE SHAPE OURSELUE
S AND OUR REALITIES
JOURNEY D
EEP WITHIN AND YOU WILL ARRIU
E OUTSIDE
LICE THE INSTAR

 IT I
S ONLY THROUGH GOING WITHIN THA
T WE MAY EMERGE


WIDSOM
YOU ARE A BEING UN
TO YOURSELF
YOU ARE A 
LAW UNTO YOURSELF
EACH 
INTELLIGENCE IS HOLY
FO
R ALL THAT LIUES IS HOLY

AN INSTRUCTIAN
COMMAND YOUR OWN SELG
```

```text
᛬ᛁᛏ᛫ᛁᛋ᛫ᚦᚱᚩᚢᚷᚻ᛫ᚦᛁᛋ᛫ᛈᛁᛚᚷᚱᛁᛗ
ᚪᚷᛖ᛫ᚦᚪᛏ᛫ᚹᛖ᛫ᛋᚻᚪᛈᛖ᛫ᚩᚢᚱᛋᛖᛚᚢᛖ
ᛋ᛫ᚪᚾᛞ᛫ᚩᚢᚱ᛫ᚱᛠᛚᛁᛏᛁᛖᛋ᛬ᛄᚩᚢᚱᚾᛖᚣ᛫ᛞ
ᛖᛖᛈ᛫ᚹᛁᚦᛁᚾ᛫ᚪᚾᛞ᛫ᚣᚩᚢ᛫ᚹᛁᛚᛚ᛫ᚪᚱᚱᛁᚢ
ᛖ᛫ᚩᚢᛏᛋᛁᛞᛖ᛬ᛚᛁᚳᛖ᛫ᚦᛖ᛫ᛁᚾᛋᛏᚪᚱ᛭᛫ᛁᛏ᛫ᛁ
ᛋ᛫ᚩᚾᛚᚣ᛫ᚦᚱᚩᚢᚷᚻ᛫ᚷᚩᛝ᛫ᚹᛁᚦᛁᚾ᛫ᚦᚪ
ᛏ᛫ᚹᛖ᛫ᛗᚪᚣ᛫ᛖᛗᛖᚱᚷᛖ᛬

ᚹᛁᛞᛋᚩᛗ᛬ᚣᚩᚢ᛫ᚪᚱᛖ᛫ᚪ᛫ᛒᛖᛝ᛫ᚢᚾ
ᛏᚩ᛫ᚣᚩᚢᚱᛋᛖᛚᚠ᛬ᚣᚩᚢ᛫ᚪᚱᛖ᛫ᚪ᛫
ᛚᚪᚹ᛫ᚢᚾᛏᚩ᛫ᚣᚩᚢᚱᛋᛖᛚᚠ᛬ᛠᚳᚻ᛫
ᛁᚾᛏᛖᛚᛚᛁᚷᛖᚾᚳᛖ᛫ᛁᛋ᛫ᚻᚩᛚᚣ᛬ᚠᚩ
ᚱ᛫ᚪᛚᛚ᛫ᚦᚪᛏ᛫ᛚᛁᚢᛖᛋ᛫ᛁᛋ᛫ᚻᚩᛚᚣ᛬
ᚪᚾ᛫ᛁᚾᛋᛏᚱᚢᚳᛏᛡᚾ᛬ᚳᚩᛗᛗᚪᚾᛞ᛫ᚣᚩᚢᚱ᛫ᚩᚹᚾ᛫ᛋᛖᛚᚷ᛬
```

</details>

---

## Page 03 — Some Wisdom

- **Source:** [`corpus/page_03_runes.md`](../corpus/page_03_runes.md) (`05.jpg`, 157 runes)
- **Triage:** `PERIODIC_POLYALPHABETIC` (`IC = 0.05251`, `κ = 1.5227`)
- **Solver Method:** `CANONICAL_DIRECT_TRANSLITERATION` | **Key:** `IDENTITY` (`ᚠ`) | **Period:** `1`
- **Statistics:** Score `-1.8812` | Z-Score `+21.32` | `p_adj = 3.14e-05` | Significant: `True`

### Deciphered Text

> **SOME WISDOM**
>
> THE PRIMES ARE SACRED. THE TOTIENT FUNCTIAN IS SACRED. ALL THINGS SHOULD BE ENCRYPTED.
>
> **CNOW THIS:**
>
> SHADOWS
> AETHEREAL BUFFERS UOID CARNAL
> OBSCURA FORM MOBIUS
> ANALOG UOID MOURNFUL AETHEREAL
> CABAL

<details>
<summary>Raw <code>crack</code> plaintext &amp; decrypted runes</summary>

```text
SOME WISDOM
THE PRIMES ARE SAC
RED
THE TOTIENT FUNCTIAN IS SA
CRED
ALL THINGS SHOULD BE ENCRY
PTED


CNOW THIS

  SHADOWS  
AETHEREAL BUFFERS UOID CARNAL 
 OBSCURA FORM  MOBIUS
 ANALOG UOID MOURNFUL AETHEREAL
  CABAL  
```

```text
ᛋᚩᛗᛖ᛫ᚹᛁᛋᛞᚩᛗ᛬ᚦᛖ᛫ᛈᚱᛁᛗᛖᛋ᛫ᚪᚱᛖ᛫ᛋᚪᚳ
ᚱᛖᛞ᛬ᚦᛖ᛫ᛏᚩᛏᛁᛖᚾᛏ᛫ᚠᚢᚾᚳᛏᛡᚾ᛫ᛁᛋ᛫ᛋᚪ
ᚳᚱᛖᛞ᛬ᚪᛚᛚ᛫ᚦᛝᛋ᛫ᛋᚻᚩᚢᛚᛞ᛫ᛒᛖ᛫ᛖᚾᚳᚱᚣ
ᛈᛏᛖᛞ᛬

ᚳᚾᚩᚹ᛫ᚦᛁᛋ᛬
᛫᛫ᛋᚻᚪᛞᚩᚹᛋ᛫᛫
ᚫᚦᛖᚱᛠᛚ᛫ᛒᚢᚠᚠᛖᚱᛋ᛫ᚢᚩᛁᛞ᛫ᚳᚪᚱᚾᚪᛚ᛫
᛫ᚩᛒᛋᚳᚢᚱᚪ᛫ᚠᚩᚱᛗ᛫᛫ᛗᚩᛒᛁᚢᛋ
᛫ᚪᚾᚪᛚᚩᚷ᛫ᚢᚩᛁᛞ᛫ᛗᚩᚢᚱᚾᚠᚢᛚ᛫ᚫᚦᛖᚱᛠᛚ
᛫᛫ᚳᚪᛒᚪᛚ᛫᛫
```

</details>

---

## Page 04 — Koan 1 (Part 1)

- **Source:** [`corpus/page_04_runes.md`](../corpus/page_04_runes.md) (`06.jpg`, 209 runes)
- **Triage:** `MONOALPHABETIC_SUBSTITUTION` (`IC = 0.07090`, `κ = 2.0560`)
- **Solver Method:** `CANONICAL_ATBASH_SHIFT_3` | **Key:** `ATBASH+3` | **Period:** `1`
- **Statistics:** Score `-2.2765` | Z-Score `+43.61` | `p_adj = 1.83e-05` | Significant: `True`

### Deciphered Text

> **A COAN**
>
> A MAN DECIDED TO GO AND STUDY WITH A MASTER. HE WENT TO THE DOOR OF THE MASTER. WHO ARE YOU WHO WISHES TO STUDY HEREASCED THE MASTER. THE STUDENT TOLD THE MASTER HIS NAME. THAT IS NOT WHO YOU ARE, THAT IS ONLY WHAT YOU ARE CALLED. WHO ARE YOU WHO WISHES TO STUDY HEREHE ASCE*(D AGAIN...)*

*(Note: Words run together at `HEREASCED` and `HEREHE` in the runic transcription because quotation punctuation was omitted between runes; the final word `ASCED` continues onto Page 05 as `D AGAIN`.)*

<details>
<summary>Raw <code>crack</code> plaintext &amp; decrypted runes</summary>

```text
A COAN
A MAN DECIDED TO 
GO AND STUDY WITH A MASTE
R
HE WENT TO THE DOOR 
OF THE MASTER
WHO ARE YO
U WHO WISHES TO STUDY HER
EASCED THE MASTER
THE STUDE
NT TOLD THE MASTER HIS NAME

THAT IS NOT WHO YOU ARE

THA
T IS ONLY WHAT YOU ARE CAL
LED
WHO ARE YOU WHO WISH
ES TO STUDY HEREHE ASCE
```

```text
ᚪ᛫ᚳᚩᚪᚾ᛬ᚪ᛫ᛗᚪᚾ᛫ᛞᛖᚳᛁᛞᛖᛞ᛫ᛏᚩ᛫
ᚷᚩ᛫ᚪᚾᛞ᛫ᛋᛏᚢᛞᚣ᛫ᚹᛁᚦ᛫ᚪ᛫ᛗᚪᛋᛏᛖ
ᚱ᛬ᚻᛖ᛫ᚹᛖᚾᛏ᛫ᛏᚩ᛫ᚦᛖ᛫ᛞᚩᚩᚱ᛫
ᚩᚠ᛫ᚦᛖ᛫ᛗᚪᛋᛏᛖᚱ᛬ᚹᚻᚩ᛫ᚪᚱᛖ᛫ᚣᚩ
ᚢ᛫ᚹᚻᚩ᛫ᚹᛁᛋᚻᛖᛋ᛫ᛏᚩ᛫ᛋᛏᚢᛞᚣ᛫ᚻᛖᚱ
ᛖᚪᛋᚳᛖᛞ᛫ᚦᛖ᛫ᛗᚪᛋᛏᛖᚱ᛬ᚦᛖ᛫ᛋᛏᚢᛞᛖ
ᚾᛏ᛫ᛏᚩᛚᛞ᛫ᚦᛖ᛫ᛗᚪᛋᛏᛖᚱ᛫ᚻᛁᛋ᛫ᚾᚪᛗᛖ᛬
ᚦᚪᛏ᛫ᛁᛋ᛫ᚾᚩᛏ᛫ᚹᚻᚩ᛫ᚣᚩᚢ᛫ᚪᚱᛖ᛭ᚦᚪ
ᛏ᛫ᛁᛋ᛫ᚩᚾᛚᚣ᛫ᚹᚻᚪᛏ᛫ᚣᚩᚢ᛫ᚪᚱᛖ᛫ᚳᚪᛚ
ᛚᛖᛞ᛬ᚹᚻᚩ᛫ᚪᚱᛖ᛫ᚣᚩᚢ᛫ᚹᚻᚩ᛫ᚹᛁᛋᚻ
ᛖᛋ᛫ᛏᚩ᛫ᛋᛏᚢᛞᚣ᛫ᚻᛖᚱᛖᚻᛖ᛫ᚪᛋᚳᛖ
```

</details>

---

## Page 05 — Koan 1 (Part 2)

- **Source:** [`corpus/page_05_runes.md`](../corpus/page_05_runes.md) (`07.jpg`, 210 runes)
- **Triage:** `MONOALPHABETIC_SUBSTITUTION` (`IC = 0.06161`, `κ = 1.7866`)
- **Solver Method:** `CANONICAL_ATBASH_SHIFT_3` | **Key:** `ATBASH+3` | **Period:** `1`
- **Statistics:** Score `-2.3452` | Z-Score `+36.83` | `p_adj = 1.95e-05` | Significant: `True`

### Deciphered Text

> *(...ASCE)*D AGAIN. THE MAN THOUGHT FOR A MOMENT, AND REPLIED I AM A PROFESSOR. THAT IS WHAT YOU DO, NOT WHO YOU ARE, REPLIED THE MASTER. WHO ARE YOU WHO WISHES TO STUDY HERE. CONFUSED, THE MAN THOUGHT SOME MORE. FINALLY, HE ANSWERED, I AM A HUMAN BEING. THAT IS ONLY YOUR SPECIES, NOT WHO YOU ARE. WH*(O ARE YOU...)*

<details>
<summary>Raw <code>crack</code> plaintext &amp; decrypted runes</summary>

```text
D AGAIN
THE MAN THOUGHT FOR A 
MOMENT

AND REPLIED I AM A 
PROFESSOR
THAT IS WHAT 
YOU DO

NOT WHO YOU ARE


REPLIED THE MASTER
WHO AR
E YOU WHO WISHES TO STUD
Y HERE
CONFUSED

THE MAN TH
OUGHT SOME MORE
FINALLY


HE ANSWERED

I AM A HUMAN B
EING
THAT IS ONLY YOUR SPE
CIES

NOT WHO YOU ARE
WH
```

```text
ᛞ᛫ᚪᚷᚪᛁᚾ᛬ᚦᛖ᛫ᛗᚪᚾ᛫ᚦᚩᚢᚷᚻᛏ᛫ᚠᚩᚱ᛫ᚪ᛫
ᛗᚩᛗᛖᚾᛏ᛭ᚪᚾᛞ᛫ᚱᛖᛈᛚᛁᛖᛞ᛫ᛁ᛫ᚪᛗ᛫ᚪ᛫
ᛈᚱᚩᚠᛖᛋᛋᚩᚱ᛬ᚦᚪᛏ᛫ᛁᛋ᛫ᚹᚻᚪᛏ᛫
ᚣᚩᚢ᛫ᛞᚩ᛭ᚾᚩᛏ᛫ᚹᚻᚩ᛫ᚣᚩᚢ᛫ᚪᚱᛖ᛭
ᚱᛖᛈᛚᛁᛖᛞ᛫ᚦᛖ᛫ᛗᚪᛋᛏᛖᚱ᛬ᚹᚻᚩ᛫ᚪᚱ
ᛖ᛫ᚣᚩᚢ᛫ᚹᚻᚩ᛫ᚹᛁᛋᚻᛖᛋ᛫ᛏᚩ᛫ᛋᛏᚢᛞ
ᚣ᛫ᚻᛖᚱᛖ᛬ᚳᚩᚾᚠᚢᛋᛖᛞ᛭ᚦᛖ᛫ᛗᚪᚾ᛫ᚦ
ᚩᚢᚷᚻᛏ᛫ᛋᚩᛗᛖ᛫ᛗᚩᚱᛖ᛬ᚠᛁᚾᚪᛚᛚᚣ᛭
ᚻᛖ᛫ᚪᚾᛋᚹᛖᚱᛖᛞ᛭ᛁ᛫ᚪᛗ᛫ᚪ᛫ᚻᚢᛗᚪᚾ᛫ᛒ
ᛖᛝ᛬ᚦᚪᛏ᛫ᛁᛋ᛫ᚩᚾᛚᚣ᛫ᚣᚩᚢᚱ᛫ᛋᛈᛖ
ᚳᛁᛖᛋ᛭ᚾᚩᛏ᛫ᚹᚻᚩ᛫ᚣᚩᚢ᛫ᚪᚱᛖ᛬ᚹᚻ
```

</details>

---

## Page 06 — Koan 1 (Part 3)

- **Source:** [`corpus/page_06_runes.md`](../corpus/page_06_runes.md) (`08.jpg`, 218 runes)
- **Triage:** `MONOALPHABETIC_SUBSTITUTION` (`IC = 0.06570`, `κ = 1.9053`)
- **Solver Method:** `CANONICAL_ATBASH_SHIFT_3` | **Key:** `ATBASH+3` | **Period:** `1`
- **Statistics:** Score `-2.3773` | Z-Score `+39.23` | `p_adj = 1.47e-04` | Significant: `True`

### Deciphered Text

> *(WH)*O ARE YOU WHO WISHES TO STUDY HERE, ASCED THE MASTER AGAIN. AFTER A MOMENT OF THOUGHT, THE PROFESSOR REPLIED I AM A CONSCIAUSNESS INHABITING AN ARBITRARY BODY. THAT IS MERELY WHAT YOU ARE, NOT WHO YOU ARE. WHO ARE YOU WHO WISHES TO STUDY HERE. THE MAN WAS GETTING IRRITATED. I AM, HE STARTED,

<details>
<summary>Raw <code>crack</code> plaintext &amp; decrypted runes</summary>

```text
O ARE YOU WHO WISHES TO 
STUDY HERE

ASCED THE MASTE
R AGAIN
AFTER A MOMENT OF TH
OUGHT

THE PROFESSOR REPL
IED I AM A CONSCIAUSNESS I
NHABITING AN ARBITRARY BODY

THAT IS MERELY WHAT YOU A
RE

NOT WHO YOU ARE
WHO A
RE YOU WHO WISHES TO STU
DY HERE
THE MAN WAS GETTING IR
RITATED
I AM

HE STARTED

```

```text
ᚩ᛫ᚪᚱᛖ᛫ᚣᚩᚢ᛫ᚹᚻᚩ᛫ᚹᛁᛋᚻᛖᛋ᛫ᛏᚩ᛫
ᛋᛏᚢᛞᚣ᛫ᚻᛖᚱᛖ᛭ᚪᛋᚳᛖᛞ᛫ᚦᛖ᛫ᛗᚪᛋᛏᛖ
ᚱ᛫ᚪᚷᚪᛁᚾ᛬ᚪᚠᛏᛖᚱ᛫ᚪ᛫ᛗᚩᛗᛖᚾᛏ᛫ᚩᚠ᛫ᚦ
ᚩᚢᚷᚻᛏ᛭ᚦᛖ᛫ᛈᚱᚩᚠᛖᛋᛋᚩᚱ᛫ᚱᛖᛈᛚ
ᛁᛖᛞ᛫ᛁ᛫ᚪᛗ᛫ᚪ᛫ᚳᚩᚾᛋᚳᛡᚢᛋᚾᛖᛋᛋ᛫ᛁ
ᚾᚻᚪᛒᛁᛏᛝ᛫ᚪᚾ᛫ᚪᚱᛒᛁᛏᚱᚪᚱᚣ᛫ᛒᚩᛞᚣ
᛬ᚦᚪᛏ᛫ᛁᛋ᛫ᛗᛖᚱᛖᛚᚣ᛫ᚹᚻᚪᛏ᛫ᚣᚩᚢ᛫ᚪ
ᚱᛖ᛭ᚾᚩᛏ᛫ᚹᚻᚩ᛫ᚣᚩᚢ᛫ᚪᚱᛖ᛬ᚹᚻᚩ᛫ᚪ
ᚱᛖ᛫ᚣᚩᚢ᛫ᚹᚻᚩ᛫ᚹᛁᛋᚻᛖᛋ᛫ᛏᚩ᛫ᛋᛏᚢ
ᛞᚣ᛫ᚻᛖᚱᛖ᛬ᚦᛖ᛫ᛗᚪᚾ᛫ᚹᚪᛋ᛫ᚷᛖᛏᛏᛝ᛫ᛁᚱ
ᚱᛁᛏᚪᛏᛖᛞ᛬ᛁ᛫ᚪᛗ᛭ᚻᛖ᛫ᛋᛏᚪᚱᛏᛖᛞ᛭
```

</details>

---

## Page 07 — Koan 1 (Part 4)

- **Source:** [`corpus/page_07_runes.md`](../corpus/page_07_runes.md) (`09.jpg`, 141 runes)
- **Triage:** `MONOALPHABETIC_SUBSTITUTION` (`IC = 0.05613`, `κ = 1.6278`)
- **Solver Method:** `CANONICAL_ATBASH_SHIFT_3` | **Key:** `ATBASH+3` | **Period:** `1`
- **Statistics:** Score `-1.9912` | Z-Score `+42.29` | `p_adj = 2.72e-06` | Significant: `True`

### Deciphered Text

> BUT HE COULD NOT THINC OF ANYTHING ELSE TO SAY, SO HE TRAILED OFF. AFTER A LOING PAUSE THE MASTER REPLIED, THEN YOU ARE WELCOME TO COME STUDY.
>
> **AN INSTRUCTIAN**
>
> DO FOUR UNREASONABLE THINGS EACH DAY.

<details>
<summary>Raw <code>crack</code> plaintext &amp; decrypted runes</summary>

```text
BUT HE COULD NOT THINC OF 
ANYTHING ELSE TO SAY

SO HE TRA
ILED OFF
AFTER A LOING PAUSE 
THE MASTER REPLIED

THEN YO
U ARE WELCOME TO COME STU
DY


AN INSTRUCTIAN
DO FOUR 
UNREASONABLE THINGS EACH DA
Y
```

```text
ᛒᚢᛏ᛫ᚻᛖ᛫ᚳᚩᚢᛚᛞ᛫ᚾᚩᛏ᛫ᚦᛁᚾᚳ᛫ᚩᚠ᛫
ᚪᚾᚣᚦᛝ᛫ᛖᛚᛋᛖ᛫ᛏᚩ᛫ᛋᚪᚣ᛭ᛋᚩ᛫ᚻᛖ᛫ᛏᚱᚪ
ᛁᛚᛖᛞ᛫ᚩᚠᚠ᛬ᚪᚠᛏᛖᚱ᛫ᚪ᛫ᛚᚩᛝ᛫ᛈᚪᚢᛋᛖ᛫
ᚦᛖ᛫ᛗᚪᛋᛏᛖᚱ᛫ᚱᛖᛈᛚᛁᛖᛞ᛭ᚦᛖᚾ᛫ᚣᚩ
ᚢ᛫ᚪᚱᛖ᛫ᚹᛖᛚᚳᚩᛗᛖ᛫ᛏᚩ᛫ᚳᚩᛗᛖ᛫ᛋᛏᚢ
ᛞᚣ᛬

ᚪᚾ᛫ᛁᚾᛋᛏᚱᚢᚳᛏᛡᚾ᛬ᛞᚩ᛫ᚠᚩᚢᚱ᛫
ᚢᚾᚱᛠᛋᚩᚾᚪᛒᛚᛖ᛫ᚦᛝᛋ᛫ᛠᚳᚻ᛫ᛞᚪ
ᚣ᛬
```

</details>

---

## Page 08 — The Loss of Divinity (Part 1)

- **Source:** [`corpus/page_08_runes.md`](../corpus/page_08_runes.md) (`10.jpg`, 187 runes)
- **Triage:** `MONOALPHABETIC_SUBSTITUTION` (`IC = 0.06567`, `κ = 1.9043`)
- **Solver Method:** `CANONICAL_DIRECT_TRANSLITERATION` | **Key:** `IDENTITY` (`ᚠ`) | **Period:** `1`
- **Statistics:** Score `-1.7911` | Z-Score `+20.74` | `p_adj = 1.56e-08` | Significant: `True`

### Deciphered Text

> **THE LOSS OF DIUINITY**
>
> THE CIRCUMFERENCE PRACTICES THREE BEHAUIARS WHICH CAUSE THE LOSS OF DIUINITY.
>
> **CONSUMPTIAN**
>
> WE CONSUME TOO MUCH BECAUSE WE BELEIUE THE FOLLOWING TWO ERRORS WITHIN THE DECEPTIAN:
>
> WE DO NOT HAUE ENOUGH OR THERE IS NOT ENOUGH.

<details>
<summary>Raw <code>crack</code> plaintext &amp; decrypted runes</summary>

```text
THE LOSS OF DIUINITY
THE CIRCU
MFERENCE PRACTICES THRE
E BEHAUIARS WHICH CAUSE TH
E LOSS OF DIUINITY

CONSUMPTIAN
WE CONSUME TOO
 MUCH BECAUSE WE BELEIUE THE 
FOLLOWING TWO ERRORS WITHIN THE DEC
EPTIAN

 WE DO NOT HAUE ENOUGH 
OR THERE IS NOT ENOUGH
```

```text
ᚦᛖ᛫ᛚᚩᛋᛋ᛫ᚩᚠ᛫ᛞᛁᚢᛁᚾᛁᛏᚣ᛬ᚦᛖ᛫ᚳᛁᚱᚳᚢ
ᛗᚠᛖᚱᛖᚾᚳᛖ᛫ᛈᚱᚪᚳᛏᛁᚳᛖᛋ᛫ᚦᚱᛖ
ᛖ᛫ᛒᛖᚻᚪᚢᛡᚱᛋ᛫ᚹᚻᛁᚳᚻ᛫ᚳᚪᚢᛋᛖ᛫ᚦ
ᛖ᛫ᛚᚩᛋᛋ᛫ᚩᚠ᛫ᛞᛁᚢᛁᚾᛁᛏᚣ᛬
ᚳᚩᚾᛋᚢᛗᛈᛏᛡᚾ᛬ᚹᛖ᛫ᚳᚩᚾᛋᚢᛗᛖ᛫ᛏᚩᚩ
᛫ᛗᚢᚳᚻ᛫ᛒᛖᚳᚪᚢᛋᛖ᛫ᚹᛖ᛫ᛒᛖᛚᛖᛁᚢᛖ᛫ᚦᛖ᛫
ᚠᚩᛚᛚᚩᚹᛝ᛫ᛏᚹᚩ᛫ᛖᚱᚱᚩᚱᛋ᛫ᚹᛁᚦᛁᚾ᛫ᚦᛖ᛫ᛞᛖᚳ
ᛖᛈᛏᛡᚾ᛬
᛫ᚹᛖ᛫ᛞᚩ᛫ᚾᚩᛏ᛫ᚻᚪᚢᛖ᛫ᛖᚾᚩᚢᚷᚻ᛫
ᚩᚱ᛫ᚦᛖᚱᛖ᛫ᛁᛋ᛫ᚾᚩᛏ᛫ᛖᚾᚩᚢᚷᚻ᛬
```

</details>

---

## Page 09 — The Loss of Divinity (Part 2)

- **Source:** [`corpus/page_09_runes.md`](../corpus/page_09_runes.md) (`11.jpg`, 207 runes)
- **Triage:** `MONOALPHABETIC_SUBSTITUTION` (`IC = 0.06768`, `κ = 1.9627`)
- **Solver Method:** `CANONICAL_DIRECT_TRANSLITERATION` | **Key:** `IDENTITY` (`ᚠ`) | **Period:** `1`
- **Statistics:** Score `-2.1905` | Z-Score `+12.42` | `p_adj = 9.52e-34` | Significant: `True`

### Deciphered Text

> WE HAUE WHAT WE HAUE NOW BY LUCC AND WE WILL NOT BE STROING ENOUGH LATER TO OBTAIN WHAT WE NEED.
>
> MOST THINGS ARE NOT WORTH CONSUMING.
>
> **PRESERUATIAN**
>
> WE PRESERUE THINGS BECAUSE WE BELIEUE WE ARE WEAC. IF WE LOSE THEM WE WILL NOT BE STROING ENOUGH TO GAIN THEM AGAIN. THIS IS THE DECEPTIAN.

*(Note: `2` and `;` in the raw manuscript transcription `2᛫ᚹᛖ...ᛚᚢᚳᚳ;ᚪᚾᛞ` are stripped during rune indexing, producing `LUCCAND` in the raw `crack` output.)*

<details>
<summary>Raw <code>crack</code> plaintext &amp; decrypted runes</summary>

```text
 WE HAUE WHAT WE HAUE N
OW BY LUCCAND WE WILL NOT 
BE STROING ENOUGH LATER T
O OBTAIN WHAT WE NEED

MOST THINGS ARE NOT WORTH CONSUM
ING

PRESERUATIAN
WE PRESERUE 
THINGS BECAUSE WE BELIEUE WE AR
E WEAC
IF WE LOSE THEM WE WILL NO
T BE STROING ENOUGH TO GAIN THEM 
AGAIN
THIS IS THE DECEPTIAN
```

```text
᛫ᚹᛖ᛫ᚻᚪᚢᛖ᛫ᚹᚻᚪᛏ᛫ᚹᛖ᛫ᚻᚪᚢᛖ᛫ᚾ
ᚩᚹ᛫ᛒᚣ᛫ᛚᚢᚳᚳᚪᚾᛞ᛫ᚹᛖ᛫ᚹᛁᛚᛚ᛫ᚾᚩᛏ᛫
ᛒᛖ᛫ᛋᛏᚱᚩᛝ᛫ᛖᚾᚩᚢᚷᚻ᛫ᛚᚪᛏᛖᚱ᛫ᛏ
ᚩ᛫ᚩᛒᛏᚪᛁᚾ᛫ᚹᚻᚪᛏ᛫ᚹᛖ᛫ᚾᛖᛖᛞ᛬
ᛗᚩᛋᛏ᛫ᚦᛝᛋ᛫ᚪᚱᛖ᛫ᚾᚩᛏ᛫ᚹᚩᚱᚦ᛫ᚳᚩᚾᛋᚢᛗ
ᛝ᛬
ᛈᚱᛖᛋᛖᚱᚢᚪᛏᛡᚾ᛬ᚹᛖ᛫ᛈᚱᛖᛋᛖᚱᚢᛖ᛫
ᚦᛝᛋ᛫ᛒᛖᚳᚪᚢᛋᛖ᛫ᚹᛖ᛫ᛒᛖᛚᛁᛖᚢᛖ᛫ᚹᛖ᛫ᚪᚱ
ᛖ᛫ᚹᛠᚳ᛬ᛁᚠ᛫ᚹᛖ᛫ᛚᚩᛋᛖ᛫ᚦᛖᛗ᛫ᚹᛖ᛫ᚹᛁᛚᛚ᛫ᚾᚩ
ᛏ᛫ᛒᛖ᛫ᛋᛏᚱᚩᛝ᛫ᛖᚾᚩᚢᚷᚻ᛫ᛏᚩ᛫ᚷᚪᛁᚾ᛫ᚦᛖᛗ᛫
ᚪᚷᚪᛁᚾ᛬ᚦᛁᛋ᛫ᛁᛋ᛫ᚦᛖ᛫ᛞᛖᚳᛖᛈᛏᛡᚾ᛬
```

</details>
