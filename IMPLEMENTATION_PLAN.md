# Implementation plan

## Audit evidence and priorities

The audit was performed on the current checkout, including its existing local changes. Reproductions and the test suite ran in an isolated temporary copy. No project files were changed during the audit.

1. **High priority — F-skip key ranking.** A 62-rune ciphertext with known key `THORN` and a 14-key wordlist returned `JOY` with `--top-k 1`. When all 14 keys reached final scoring, `THORN` ranked first. The initial T-table ranking advances the key across symbols that the final F-skip decoder passes through. A correct candidate can therefore be discarded before final scoring.
2. **High priority — stale key-sweep deduplication.** A search of a ciphertext file tested one key. After the file contents changed while its name, key, and period stayed the same, a second search tested zero keys, skipped one as previously tested, and returned no candidates. The stored fingerprint does not identify the effective ciphertext.
3. **High priority — Hill dimension validation.** The CLI and REPL validator accept `--dim 6` although the documented solver range is 2 through 4. For an input of at least 18 runes, dimension 6 would generate 21,243,690 projective row tuples before the first cancellation check. The acceptance and row count were verified without running that allocation.
4. **Medium priority — ledger deduplication.** Recording the same page, word, method, and `parameters={"shift": 3}` once individually and once in a batch inserted two rows. The individual path adds the normalized word to the hashed parameters, while the batch path can omit it.
5. **Medium priority — incomplete skip-aware decode.** Decoding three symbols with a non-periodic key of length two returned two plaintext symbols, an ordinary score, and `cancelled=False`. Callers cannot distinguish key exhaustion from a complete result.
6. **Medium priority — command parity.** `nist-f29 56` defaults to 200 permutations in the CLI and 250 in the REPL. The validator also accepts `/crack "56` with an unmatched quote, allowing the TUI to start a malformed command.
7. **Optimization — repeated JPEG decoding.** For a 48 by 48 JPEG, the standard `stego-dct` request extracted the same input DCT coefficients three times, and `--incompat` extracted them four times. The JSteg detector already accepts extracted coefficients.

## Baseline verification

- The isolated full suite ran 480 tests. It reported 477 passes, two skips, and one failure.
- The failing `crack_0` golden reference contains an Apple M4 Metal device and buffer size, while the isolated run reported the CPU fallback. The expected output is hardware-dependent.
- SHA-256 checksums of the 11 inspected ignored runtime files matched before and after the audit. Metal and ANE hardware paths remain to be verified on accessible hardware.

## Scope and safeguards

- Preserve the existing local changes and work from the current checkout.
- Use `./venv/bin/python` and repository-relative paths in code, tests, and scripts.
- Capture SHA-256 checksums of ignored runtime state before and after testing. Run tests with isolated `TRITHEMIUS_LEDGER_DB` and `TRITHEMIUS_BENCH_DIR` paths.
- Add focused regression tests for each defect before implementing its fix. Check all callers and preserve existing public behavior where possible.
- Maintain CPU and pure-Python fallbacks, canonical Gematria Primus rune handling, and CLI, REPL, and TUI validation parity.

## Key sweep correctness

- Make the initial key ranking follow the same key advancement and pass-through rules as the final decoder when `--f-skip` is enabled. Include canonical solved-page skip positions and all supported cipher modes.
- Test the known 62-rune example where `THORN` is the correct key but `--top-k 1` currently selects `JOY`. Compare the prefilter with the actual decoded candidates.
- Include a digest of the effective ciphertext and a scoring version in persisted sweep fingerprints. Ensure previous fingerprints cannot suppress searches performed under the corrected scoring rules.
- Test repeated searches on identical input and searches after changing the contents of a file while retaining its name. Check period, mode, skip behavior, rotations, variants, and `--force`.

## Hill solver and command validation

- Reject unsupported Hill dimensions before generating projective rows. Accept dimensions 2, 3, and 4 for the Hill solver, and retain 0 as the disabled value for `crack --hill-dim`.
- Apply the same validation through CLI, REPL, TUI, service, and direct solver entry points. Verify invalid arguments are rejected before the TUI switches tabs or allocates large arrays.
- Give `nist-f29` the same default permutation count across CLI, REPL, and the shared command specification. Verify explicit values remain effective.
- Report malformed shell quoting instead of falling back to splitting the input. Test validation and dispatch, including TUI tab behavior.
- If help text, command specifications, or status output change, regenerate golden references only after all edits are final, using isolated runtime paths, and inspect their diff.

## Ledger consistency

- Normalize batch attempt parameters in the same way as individual attempts, including the canonical word, while preserving supplied parameters and page normalization.
- Verify deduplication for both insertion orders and account for historical rows created without the word in their parameter JSON. Preserve historical data and transaction safety.
- Test concurrent or retried writes where applicable and ensure distinct attempts remain distinct.

## Skip-aware decoder

- Expose keystream exhaustion or another incomplete decode explicitly when a non-periodic key runs out. Keep cancellation distinguishable and avoid presenting a partial plaintext as a completed result.
- Check direct callers, service results, renderers, and benchmark consumers. Test complete, exhausted, and cancelled decoding paths.

## JPEG analysis

- Extract JPEG DCT coefficients once per service request and reuse the result in the OutGuess, JSteg, F5, and optional incompatible-block detectors.
- Preserve the existing public detector inputs, native and pure-Python paths, and unsupported JPEG error handling.
- Compare detector results before and after the change and verify one extraction per request for both standard and `--incompat` analysis.

## Golden tests and final verification

- Make the `crack_0` golden comparison reproducible across hardware by controlling or normalizing the hardware-dependent Metal status. Review the resulting golden diff if reference output changes.
- Run targeted regressions followed by the relevant full test suite in an isolated environment. Verify canonical solved pages against raw encrypted transcripts and round-trip shift streams where affected.
- Inspect the complete diff, run `git diff --check`, and compare runtime-state checksums. Report test failures, skipped hardware paths, and any remaining limitations.
