/*
 * Trithemius Tier-2 CPU Hot-Path Engine (C99, GIL-free, thread-safe).
 * Zero mutable global/static state so ctypes.CDLL calls are safe under concurrency.
 */

#include <math.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define Z29_M 29

static inline uint8_t z29_decrypt_elem(uint8_t c, uint8_t k, int32_t mode) {
    int32_t cv = (int32_t)(c % Z29_M);
    int32_t kv = (int32_t)(k % Z29_M);
    int32_t res;
    if (mode == 0) {
        /* sub: (c - k) mod 29 */
        res = cv - kv;
        if (res < 0) res += Z29_M;
    } else if (mode == 1) {
        /* add: (c + k) mod 29 */
        res = cv + kv;
        if (res >= Z29_M) res -= Z29_M;
    } else {
        /* beaufort: (k - c) mod 29 */
        res = kv - cv;
        if (res < 0) res += Z29_M;
    }
    return (uint8_t)res;
}

/*
 * Stage-1 Z29 running-key scan over contiguous uint8_t buffers.
 * mode: 0 = sub, 1 = add, 2 = beaufort.
 * f_skip: 0 = standard, non-zero = advance key pointer only when plaintext != 0 (Fehu).
 * Returns 0 on success, -1 on invalid arguments.
 */
int32_t rk_scan_fskip_z29(
    const uint8_t *cipher,
    size_t cipher_len,
    const uint8_t *key,
    size_t key_len,
    size_t start_offset,
    size_t num_offsets,
    size_t step,
    int32_t mode,
    int32_t f_skip,
    const double *unigram_29,
    const double *bigram_841,
    double *out_scores
) {
    if (!cipher || !key || !unigram_29 || !bigram_841 || !out_scores) {
        return -1;
    }
    if (step == 0 || mode < 0 || mode > 2) {
        return -1;
    }
    if (cipher_len == 0) {
        for (size_t idx = 0; idx < num_offsets; ++idx) {
            out_scores[idx] = -999.0;
        }
        return 0;
    }
    if (key_len < cipher_len) {
        return -1;
    }

    const double inv_n = 1.0 / (double)cipher_len;
    const double inv_nm1 = (cipher_len > 1) ? (1.0 / (double)(cipher_len - 1)) : 0.0;

    const size_t max_valid_offset = key_len - cipher_len;
    for (size_t idx = 0; idx < num_offsets; ++idx) {
        if (start_offset > max_valid_offset || idx > (max_valid_offset - start_offset) / step) {
            out_scores[idx] = -999.0;
            continue;
        }
        size_t offset = start_offset + idx * step;

        double u_sum = 0.0;
        double b_sum = 0.0;
        uint8_t prev_p = 0;

        if (!f_skip) {
            const uint8_t *kptr = key + offset;
            for (size_t i = 0; i < cipher_len; ++i) {
                uint8_t p = z29_decrypt_elem(cipher[i], kptr[i], mode);
                u_sum += unigram_29[p];
                if (i > 0) {
                    b_sum += bigram_841[(size_t)prev_p * Z29_M + (size_t)p];
                }
                prev_p = p;
            }
        } else {
            size_t k_pos = offset;
            for (size_t i = 0; i < cipher_len; ++i) {
                uint8_t k_val = key[k_pos % key_len];
                uint8_t p = z29_decrypt_elem(cipher[i], k_val, mode);
                u_sum += unigram_29[p];
                if (i > 0) {
                    b_sum += bigram_841[(size_t)prev_p * Z29_M + (size_t)p];
                }
                prev_p = p;
                if (p != 0) {
                    k_pos++;
                }
            }
        }

        if (cipher_len == 1) {
            out_scores[idx] = u_sum;
        } else {
            out_scores[idx] = 0.3 * (u_sum * inv_n) + 0.7 * (b_sum * inv_nm1);
        }
    }

    return 0;
}

/*
 * O(1) incremental sliding-window Shannon entropy over byte buffer.
 * Uses precomputed term[c] = -(c/W)*log2(c/W) and recomputes from counts[256]
 * every 4096 steps to bound floating-point drift strictly < 1e-11.
 * out_entropies must have capacity >= ((data_len - window_size) / step) + 1.
 * Returns 0 on success, -1 on error.
 */
int32_t sliding_entropy_bytes(
    const uint8_t *data,
    size_t data_len,
    size_t window_size,
    size_t step,
    double *out_entropies
) {
    if (!data || !out_entropies || window_size == 0 || step == 0 || data_len < window_size) {
        return -1;
    }

    double *term = (double *)malloc((window_size + 1) * sizeof(double));
    if (!term) {
        return -1;
    }
    term[0] = 0.0;
    const double inv_w = 1.0 / (double)window_size;
    for (size_t c = 1; c <= window_size; ++c) {
        double p = (double)c * inv_w;
        term[c] = -p * log2(p);
    }

    uint32_t counts[256];
    memset(counts, 0, sizeof(counts));

    for (size_t j = 0; j < window_size; ++j) {
        counts[data[j]]++;
    }

    double h = 0.0;
    for (int b = 0; b < 256; ++b) {
        if (counts[b] > 0) {
            h += term[counts[b]];
        }
    }
    if (h < 0.0) h = 0.0;

    size_t out_idx = 0;
    out_entropies[out_idx++] = h;

    const size_t limit = data_len - window_size + 1;
    size_t step_count = 0;

    for (size_t i = step; i < limit; i += step) {
        size_t prev_i = i - step;
        if (step >= window_size) {
            memset(counts, 0, sizeof(counts));
            for (size_t j = 0; j < window_size; ++j) {
                counts[data[i + j]]++;
            }
            h = 0.0;
            for (int b = 0; b < 256; ++b) {
                if (counts[b] > 0) {
                    h += term[counts[b]];
                }
            }
        } else {
            for (size_t j = prev_i; j < i; ++j) {
                uint8_t evict = data[j];
                uint32_t old_c = counts[evict];
                uint32_t new_c = old_c - 1;
                counts[evict] = new_c;
                h += term[new_c] - term[old_c];
            }
            for (size_t j = prev_i + window_size; j < i + window_size; ++j) {
                uint8_t enter = data[j];
                uint32_t old_c = counts[enter];
                uint32_t new_c = old_c + 1;
                counts[enter] = new_c;
                h += term[new_c] - term[old_c];
            }
            step_count++;
            if ((step_count & 4095u) == 0u) {
                double exact_h = 0.0;
                for (int b = 0; b < 256; ++b) {
                    if (counts[b] > 0) {
                        exact_h += term[counts[b]];
                    }
                }
                h = exact_h;
            }
        }
        if (h < 0.0) h = 0.0;
        out_entropies[out_idx++] = h;
    }

    free(term);
    return 0;
}

#define U32_HASH(k) (((uint32_t)(k) * 2654435761u) & 4095u)

/*
 * Find existing occupied slot or insert into EMPTY slot.
 * Precondition: live distinct keys <= 2048 < 4096 (load <= 0.5),
 * so an EMPTY slot (used[idx] == 0) is strictly guaranteed to exist.
 */
static inline int32_t u32_find_or_insert(
    uint32_t *keys,
    uint32_t *counts,
    uint8_t *used,
    uint32_t k
) {
    uint32_t idx = U32_HASH(k);
    for (uint32_t p = 0; p < 4096u; ++p) {
        if (used[idx] == 0u) {
            used[idx] = 1u;
            keys[idx] = k;
            counts[idx] = 0u;
            return (int32_t)idx;
        }
        if (keys[idx] == k) {
            return (int32_t)idx;
        }
        idx = (idx + 1u) & 4095u;
    }
    return -1;
}

static inline int32_t u32_find_slot(
    const uint32_t *keys,
    const uint8_t *used,
    uint32_t k
) {
    uint32_t idx = U32_HASH(k);
    for (uint32_t p = 0; p < 4096u; ++p) {
        if (used[idx] == 0u) {
            return -1;
        }
        if (keys[idx] == k) {
            return (int32_t)idx;
        }
        idx = (idx + 1u) & 4095u;
    }
    return -1;
}

/*
 * Knuth Algorithm R (Backward-Shift Deletion): removes occupied slot `i`
 * with zero tombstones, preserving probe-chain invariants and O(1) lookup.
 */
static inline void u32_delete_slot(
    uint32_t *keys,
    uint32_t *counts,
    uint8_t *used,
    uint32_t i
) {
    used[i] = 0u;
    counts[i] = 0u;
    uint32_t j = (i + 1u) & 4095u;
    while (used[j] != 0u) {
        uint32_t h = U32_HASH(keys[j]);
        if (((i - h) & 4095u) < ((j - h) & 4095u)) {
            keys[i] = keys[j];
            counts[i] = counts[j];
            used[i] = 1u;
            used[j] = 0u;
            counts[j] = 0u;
            i = j;
        }
        j = (j + 1u) & 4095u;
    }
}

/*
 * O(1) incremental sliding-window Shannon entropy over UTF-32LE codepoints.
 * Uses a 4096-slot open-addressing hash table with Knuth backward-shift
 * deletion (supports window_size <= 2048 and unbounded distinct codepoints).
 * Returns 0 on success, -1 if window_size > 2048 or invalid args.
 */
int32_t sliding_entropy_u32(
    const uint32_t *data,
    size_t data_len,
    size_t window_size,
    size_t step,
    double *out_entropies
) {
    if (!data || !out_entropies || window_size == 0 || step == 0 || data_len < window_size || window_size > 2048u) {
        return -1;
    }

    double *term = (double *)malloc((window_size + 1) * sizeof(double));
    if (!term) return -1;
    term[0] = 0.0;
    const double inv_w = 1.0 / (double)window_size;
    for (size_t c = 1; c <= window_size; ++c) {
        double p = (double)c * inv_w;
        term[c] = -p * log2(p);
    }

    uint32_t keys[4096];
    uint32_t counts[4096];
    uint8_t used[4096];
    memset(used, 0, sizeof(used));

    for (size_t j = 0; j < window_size; ++j) {
        int32_t sl = u32_find_or_insert(keys, counts, used, data[j]);
        if (sl < 0) {
            free(term);
            return -1;
        }
        counts[sl]++;
    }

    double h = 0.0;
    for (int b = 0; b < 4096; ++b) {
        if (used[b] && counts[b] > 0) h += term[counts[b]];
    }
    if (h < 0.0) h = 0.0;

    size_t out_idx = 0;
    out_entropies[out_idx++] = h;
    const size_t limit = data_len - window_size + 1;
    size_t step_count = 0;

    for (size_t i = step; i < limit; i += step) {
        size_t prev_i = i - step;
        if (step >= window_size) {
            memset(used, 0, sizeof(used));
            for (size_t j = 0; j < window_size; ++j) {
                int32_t sl = u32_find_or_insert(keys, counts, used, data[i + j]);
                if (sl < 0) {
                    free(term);
                    return -1;
                }
                counts[sl]++;
            }
            h = 0.0;
            for (int b = 0; b < 4096; ++b) {
                if (used[b] && counts[b] > 0) h += term[counts[b]];
            }
        } else {
            for (size_t j = prev_i; j < i; ++j) {
                int32_t sl = u32_find_slot(keys, used, data[j]);
                if (sl < 0 || counts[sl] == 0u) {
                    free(term);
                    return -1;
                }
                uint32_t old_c = counts[sl];
                uint32_t new_c = old_c - 1u;
                counts[sl] = new_c;
                h += term[new_c] - term[old_c];
                if (new_c == 0u) {
                    u32_delete_slot(keys, counts, used, (uint32_t)sl);
                }
            }
            for (size_t j = prev_i + window_size; j < i + window_size; ++j) {
                int32_t sl = u32_find_or_insert(keys, counts, used, data[j]);
                if (sl < 0) {
                    free(term);
                    return -1;
                }
                uint32_t old_c = counts[sl];
                uint32_t new_c = old_c + 1u;
                counts[sl] = new_c;
                h += term[new_c] - term[old_c];
            }
            step_count++;
            if ((step_count & 4095u) == 0u) {
                double exact_h = 0.0;
                for (int b = 0; b < 4096; ++b) {
                    if (used[b] && counts[b] > 0) exact_h += term[counts[b]];
                }
                h = exact_h;
            }
        }
        if (h < 0.0) h = 0.0;
        out_entropies[out_idx++] = h;
    }

    free(term);
    return 0;
}

int32_t native_engine_abi_version(void) {
    return 4;
}

/*
 * Batch Stage-1 Z29 scoring over num_candidates contiguous uint8_t sequences.
 */
int32_t z29_score_bigram_batch(
    const uint8_t *seqs,
    size_t seqs_byte_len,
    size_t seq_len,
    size_t num_candidates,
    const double *unigram_29,
    const double *bigram_841,
    double *out_scores
) {
    if (num_candidates == 0) {
        return 0;
    }
    if (!seqs || !unigram_29 || !bigram_841 || !out_scores) {
        return -1;
    }
    if (seq_len == 0 || num_candidates > SIZE_MAX / seq_len || seq_len * num_candidates > seqs_byte_len) {
        return -2;
    }

    const double inv_n = 1.0 / (double)seq_len;
    const double inv_nm1 = (seq_len > 1) ? (1.0 / (double)(seq_len - 1)) : 0.0;

    for (size_t idx = 0; idx < num_candidates; ++idx) {
        const uint8_t *s = seqs + idx * seq_len;
        if (s[0] >= Z29_M) {
            return -3;
        }
        double u_sum = unigram_29[s[0]];
        double b_sum = 0.0;
        uint8_t prev = s[0];
        for (size_t i = 1; i < seq_len; ++i) {
            uint8_t cur = s[i];
            if (cur >= Z29_M) {
                return -3;
            }
            u_sum += unigram_29[cur];
            b_sum += bigram_841[(size_t)prev * Z29_M + (size_t)cur];
            prev = cur;
        }
        if (seq_len == 1) {
            out_scores[idx] = u_sum;
        } else {
            out_scores[idx] = 0.3 * (u_sum * inv_n) + 0.7 * (b_sum * inv_nm1);
        }
    }

    return 0;
}

/*
 * Batch Z29 trigram + optional Aho-Corasick canonical-word lexical bonus scoring.
 * Clamps/mods symbols >= 29; handles seq_len == 1 and 2 without division by zero.
 * Returns 0 on success, < 0 on invalid arguments or allocation failure.
 */
int32_t z29_score_trigram_batch(
    const uint8_t *seqs,
    int32_t num_candidates,
    int32_t seq_len,
    const double *unigram_29,
    const double *bigram_841,
    const double *trigram_24389,
    const int32_t *ac_next,
    const int32_t *ac_out_off,
    const int32_t *ac_out_words,
    const double *word_weights,
    int32_t num_words,
    int32_t num_states,
    int32_t ac_out_words_len,
    double *out_scores
) {
    if (num_candidates == 0) {
        return 0;
    }
    if (num_candidates < 0 || seq_len <= 0 || num_words < 0 || num_states < 0 || ac_out_words_len < 0) {
        return -2;
    }
    if (!seqs || !unigram_29 || !bigram_841 || !trigram_24389 || !out_scores) {
        return -1;
    }
    const int use_ac = (ac_next != NULL && num_words > 0);
    if (use_ac && (!ac_out_off || !ac_out_words || !word_weights || num_states <= 0)) {
        return -1;
    }

    uint8_t seen_stack[512];
    uint8_t *seen = NULL;
    if (use_ac) {
        if (num_words <= 512) {
            seen = seen_stack;
        } else {
            seen = (uint8_t *)malloc((size_t)num_words * sizeof(uint8_t));
            if (!seen) {
                return -4;
            }
        }
    }

    const size_t n = (size_t)seq_len;
    const double inv_n = 1.0 / (double)n;
    const double inv_nm1 = (n > 1u) ? (1.0 / (double)(n - 1u)) : 0.0;
    const double inv_nm2 = (n > 2u) ? (1.0 / (double)(n - 2u)) : 0.0;

    for (int32_t idx = 0; idx < num_candidates; ++idx) {
        const uint8_t *s = seqs + (size_t)idx * n;
        uint8_t s0 = (s[0] < Z29_M) ? s[0] : (uint8_t)(s[0] % Z29_M);
        double u_sum = unigram_29[s0];
        double b_sum = 0.0;
        double t_sum = 0.0;

        uint8_t prev2 = 0;
        uint8_t prev1 = s0;

        int32_t state = 0;
        double matched_chars = 0.0;
        double canon_bonus = 0.0;
        if (use_ac) {
            memset(seen, 0, (size_t)num_words * sizeof(uint8_t));
            state = ac_next[(size_t)state * Z29_M + (size_t)s0];
            if (state < 0 || state >= num_states) state = 0;
            int32_t o0 = ac_out_off[state];
            int32_t o1 = ac_out_off[state + 1];
            if (o0 < 0) o0 = 0;
            if (o1 > ac_out_words_len) o1 = ac_out_words_len;
            for (int32_t k = o0; k < o1; ++k) {
                int32_t wid = ac_out_words[k];
                if (wid >= 0 && wid < num_words && !seen[wid]) {
                    seen[wid] = 1u;
                    double wlen = word_weights[wid];
                    matched_chars += wlen;
                    canon_bonus += 0.15 * (wlen * 0.25);
                }
            }
        }

        for (size_t i = 1; i < n; ++i) {
            uint8_t cur = (s[i] < Z29_M) ? s[i] : (uint8_t)(s[i] % Z29_M);
            u_sum += unigram_29[cur];
            b_sum += bigram_841[(size_t)prev1 * Z29_M + (size_t)cur];
            if (i >= 2u) {
                t_sum += trigram_24389[((size_t)prev2 * Z29_M + (size_t)prev1) * Z29_M + (size_t)cur];
            }
            if (use_ac) {
                state = ac_next[(size_t)state * Z29_M + (size_t)cur];
                if (state < 0 || state >= num_states) state = 0;
                int32_t o0 = ac_out_off[state];
                int32_t o1 = ac_out_off[state + 1];
                if (o0 < 0) o0 = 0;
                if (o1 > ac_out_words_len) o1 = ac_out_words_len;
                for (int32_t k = o0; k < o1; ++k) {
                    int32_t wid = ac_out_words[k];
                    if (wid >= 0 && wid < num_words && !seen[wid]) {
                        seen[wid] = 1u;
                        double wlen = word_weights[wid];
                        matched_chars += wlen;
                        canon_bonus += 0.15 * (wlen * 0.25);
                    }
                }
            }
            prev2 = prev1;
            prev1 = cur;
        }

        double raw_ng;
        if (n == 1u) {
            raw_ng = u_sum;
        } else if (n == 2u) {
            raw_ng = 0.4 * (u_sum * inv_n) + 0.6 * (b_sum * inv_nm1);
        } else {
            raw_ng = 0.25 * (u_sum * inv_n) + 0.45 * (b_sum * inv_nm1) + 0.30 * (t_sum * inv_nm2);
        }

        double lex_bonus = 0.0;
        if (use_ac) {
            double coverage_bonus = 0.5 * (matched_chars * inv_n);
            if (coverage_bonus > 0.35) coverage_bonus = 0.35;
            if (canon_bonus > 0.65) canon_bonus = 0.65;
            lex_bonus = coverage_bonus + canon_bonus;
            if (lex_bonus > 0.85) lex_bonus = 0.85;
        }
        out_scores[idx] = raw_ng + lex_bonus;
    }

    if (seen != NULL && seen != seen_stack) {
        free(seen);
    }
    return 0;
}

static inline uint64_t splitmix64_next(uint64_t *state) {
    uint64_t z = (*state += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

static double masc_compute_exact(
    const double *c_uni,
    const double *c_bi,
    const uint8_t *tri_c1,
    const uint8_t *tri_c2,
    const uint8_t *tri_c3,
    const double *tri_w,
    int32_t num_tri,
    const double *lm_uni,
    const double *lm_bi,
    const double *lm_tri,
    double w_u,
    double w_b,
    double w_t,
    double entropy_reg,
    double h_target,
    const uint8_t *dmap,
    double *out_u,
    double *out_b,
    double *out_t,
    double *out_ent_pen
) {
    double u_val = 0.0;
    double b_val = 0.0;
    double t_val = 0.0;

    for (int i = 0; i < Z29_M; ++i) {
        u_val += c_uni[i] * lm_uni[dmap[i]];
        const double *c_row = c_bi + (size_t)i * Z29_M;
        const double *lm_row = lm_bi + (size_t)dmap[i] * Z29_M;
        for (int j = 0; j < Z29_M; ++j) {
            b_val += c_row[j] * lm_row[dmap[j]];
        }
    }

    if (num_tri > 0 && w_t != 0.0) {
        for (int32_t k = 0; k < num_tri; ++k) {
            size_t p1 = dmap[tri_c1[k]];
            size_t p2 = dmap[tri_c2[k]];
            size_t p3 = dmap[tri_c3[k]];
            t_val += tri_w[k] * lm_tri[(p1 * Z29_M + p2) * Z29_M + p3];
        }
    }

    double ent_pen = 0.0;
    if (entropy_reg > 0.0) {
        double p_emp[Z29_M];
        memset(p_emp, 0, sizeof(p_emp));
        for (int i = 0; i < Z29_M; ++i) {
            p_emp[dmap[i]] += c_uni[i];
        }
        double h_emp = 0.0;
        for (int i = 0; i < Z29_M; ++i) {
            if (p_emp[i] > 0.0) {
                h_emp -= p_emp[i] * log2(p_emp[i]);
            }
        }
        if (h_target > h_emp) {
            ent_pen = entropy_reg * (h_target - h_emp);
        }
    }

    if (out_u) *out_u = u_val;
    if (out_b) *out_b = b_val;
    if (out_t) *out_t = t_val;
    if (out_ent_pen) *out_ent_pen = ent_pen;
    return w_u * u_val + w_b * b_val + w_t * t_val - ent_pen;
}

/*
 * Simulated Annealing kernel over Z29 substitution permutations.
 * Uses O(29) incremental bigram delta, CSR trigram adjacency list for O(deg)
 * trigram delta, stack-local splitmix64 PRNG, and exact recompute every 1024
 * accepted swaps.
 * Returns 0 on success, < 0 on invalid arguments or allocation failure.
 */
int32_t z29_masc_sa_kernel(
    const double *c_uni,
    const double *c_bi,
    const uint8_t *tri_c1,
    const uint8_t *tri_c2,
    const uint8_t *tri_c3,
    const double *tri_w,
    int32_t num_tri,
    const double *lm_uni,
    const double *lm_bi,
    const double *lm_tri,
    double w_u,
    double w_b,
    double w_t,
    double entropy_reg,
    double h_target,
    uint8_t *map_io,
    int32_t steps,
    double t_start,
    double t_end,
    uint64_t seed,
    double *out_best_score
) {
    if (!c_uni || !c_bi || !lm_uni || !lm_bi || !map_io || !out_best_score) {
        return -1;
    }
    if (num_tri < 0 || steps < 0) {
        return -2;
    }
    if (num_tri > 0 && (!tri_c1 || !tri_c2 || !tri_c3 || !tri_w || !lm_tri)) {
        return -1;
    }

    uint8_t cur_map[Z29_M];
    uint8_t best_map[Z29_M];
    for (int i = 0; i < Z29_M; ++i) {
        if (map_io[i] >= Z29_M) {
            return -3;
        }
        cur_map[i] = map_io[i];
        best_map[i] = map_io[i];
    }

    int32_t csr_off[Z29_M + 1];
    memset(csr_off, 0, sizeof(csr_off));
    int32_t *csr_adj = NULL;
    uint32_t *tri_stamp = NULL;

    if (num_tri > 0 && w_t != 0.0) {
        int32_t deg[Z29_M];
        memset(deg, 0, sizeof(deg));
        for (int32_t k = 0; k < num_tri; ++k) {
            uint8_t c1 = tri_c1[k];
            uint8_t c2 = tri_c2[k];
            uint8_t c3 = tri_c3[k];
            if (c1 >= Z29_M || c2 >= Z29_M || c3 >= Z29_M) {
                return -3;
            }
            deg[c1]++;
            if (c2 != c1) deg[c2]++;
            if (c3 != c1 && c3 != c2) deg[c3]++;
        }
        for (int i = 0; i < Z29_M; ++i) {
            csr_off[i + 1] = csr_off[i] + deg[i];
        }
        int32_t total_adj = csr_off[Z29_M];
        csr_adj = (int32_t *)malloc((size_t)(total_adj > 0 ? total_adj : 1) * sizeof(int32_t));
        tri_stamp = (uint32_t *)calloc((size_t)num_tri, sizeof(uint32_t));
        if (!csr_adj || !tri_stamp) {
            free(csr_adj);
            free(tri_stamp);
            return -4;
        }
        int32_t cursor[Z29_M];
        memcpy(cursor, csr_off, sizeof(cursor));
        for (int32_t k = 0; k < num_tri; ++k) {
            uint8_t c1 = tri_c1[k];
            uint8_t c2 = tri_c2[k];
            uint8_t c3 = tri_c3[k];
            csr_adj[cursor[c1]++] = k;
            if (c2 != c1) csr_adj[cursor[c2]++] = k;
            if (c3 != c1 && c3 != c2) csr_adj[cursor[c3]++] = k;
        }
    }

    double u_val = 0.0, b_val = 0.0, t_val = 0.0, ent_pen = 0.0;
    double cur_val = masc_compute_exact(
        c_uni, c_bi, tri_c1, tri_c2, tri_c3, tri_w, num_tri,
        lm_uni, lm_bi, lm_tri, w_u, w_b, w_t, entropy_reg, h_target,
        cur_map, &u_val, &b_val, &t_val, &ent_pen
    );
    double best_val = cur_val;

    uint64_t rng_state = seed ^ 0x9e3779b97f4a7c15ULL;
    uint32_t cur_stamp = 1u;
    uint32_t accepted_count = 0u;
    const double inv_steps_m1 = (steps > 1) ? (1.0 / (double)(steps - 1)) : 1.0;
    const int use_exp_temp = (t_start > 0.0 && t_end > 0.0);
    const double t_ratio = use_exp_temp ? (t_end / t_start) : 1.0;

    for (int32_t step = 0; step < steps; ++step) {
        int a = (int)((splitmix64_next(&rng_state) >> 32) * 29ULL >> 32);
        int b = (int)((splitmix64_next(&rng_state) >> 32) * 28ULL >> 32);
        if (b >= a) b += 1;

        uint8_t pa = cur_map[a];
        uint8_t pb = cur_map[b];

        /* Unigram delta */
        double du = c_uni[a] * (lm_uni[pb] - lm_uni[pa])
                  + c_uni[b] * (lm_uni[pa] - lm_uni[pb]);

        /* O(29) Bigram delta with zero double-counting */
        double db = 0.0;
        const double *c_row_a = c_bi + (size_t)a * Z29_M;
        const double *c_row_b = c_bi + (size_t)b * Z29_M;
        const double *lm_row_pa = lm_bi + (size_t)pa * Z29_M;
        const double *lm_row_pb = lm_bi + (size_t)pb * Z29_M;

        for (int k = 0; k < Z29_M; ++k) {
            if (k == a || k == b) continue;
            uint8_t pk = cur_map[k];
            db += c_row_a[k] * (lm_row_pb[pk] - lm_row_pa[pk]);
            db += c_row_b[k] * (lm_row_pa[pk] - lm_row_pb[pk]);
            db += c_bi[(size_t)k * Z29_M + (size_t)a] * (lm_bi[(size_t)pk * Z29_M + pb] - lm_bi[(size_t)pk * Z29_M + pa]);
            db += c_bi[(size_t)k * Z29_M + (size_t)b] * (lm_bi[(size_t)pk * Z29_M + pa] - lm_bi[(size_t)pk * Z29_M + pb]);
        }
        db += c_row_a[a] * (lm_row_pb[pb] - lm_row_pa[pa]);
        db += c_row_b[b] * (lm_row_pa[pa] - lm_row_pb[pb]);
        db += c_row_a[b] * (lm_row_pb[pa] - lm_row_pa[pb]);
        db += c_row_b[a] * (lm_row_pa[pb] - lm_row_pb[pa]);

        /* O(deg) Trigram delta via CSR adjacency list */
        double dt = 0.0;
        if (csr_adj != NULL) {
            if (cur_stamp == 0u) {
                memset(tri_stamp, 0, (size_t)num_tri * sizeof(uint32_t));
                cur_stamp = 1u;
            }
            for (int32_t idx = csr_off[a]; idx < csr_off[a + 1]; ++idx) {
                int32_t t = csr_adj[idx];
                tri_stamp[t] = cur_stamp;
                uint8_t c1 = tri_c1[t], c2 = tri_c2[t], c3 = tri_c3[t];
                uint8_t o1 = cur_map[c1], o2 = cur_map[c2], o3 = cur_map[c3];
                uint8_t n1 = (c1 == (uint8_t)a) ? pb : ((c1 == (uint8_t)b) ? pa : o1);
                uint8_t n2 = (c2 == (uint8_t)a) ? pb : ((c2 == (uint8_t)b) ? pa : o2);
                uint8_t n3 = (c3 == (uint8_t)a) ? pb : ((c3 == (uint8_t)b) ? pa : o3);
                double l_old = lm_tri[((size_t)o1 * Z29_M + o2) * Z29_M + o3];
                double l_new = lm_tri[((size_t)n1 * Z29_M + n2) * Z29_M + n3];
                dt += tri_w[t] * (l_new - l_old);
            }
            for (int32_t idx = csr_off[b]; idx < csr_off[b + 1]; ++idx) {
                int32_t t = csr_adj[idx];
                if (tri_stamp[t] == cur_stamp) continue;
                uint8_t c1 = tri_c1[t], c2 = tri_c2[t], c3 = tri_c3[t];
                uint8_t o1 = cur_map[c1], o2 = cur_map[c2], o3 = cur_map[c3];
                uint8_t n1 = (c1 == (uint8_t)b) ? pa : o1;
                uint8_t n2 = (c2 == (uint8_t)b) ? pa : o2;
                uint8_t n3 = (c3 == (uint8_t)b) ? pa : o3;
                double l_old = lm_tri[((size_t)o1 * Z29_M + o2) * Z29_M + o3];
                double l_new = lm_tri[((size_t)n1 * Z29_M + n2) * Z29_M + n3];
                dt += tri_w[t] * (l_new - l_old);
            }
            cur_stamp++;
        }

        double delta = w_u * du + w_b * db + w_t * dt;
        int accept = 0;
        if (delta >= 0.0) {
            accept = 1;
        } else if (use_exp_temp) {
            double temp = t_start * pow(t_ratio, (double)step * inv_steps_m1);
            if (temp > 0.0) {
                double u01 = (double)(splitmix64_next(&rng_state) >> 11) * 0x1.0p-53;
                if (u01 < exp(delta / temp)) {
                    accept = 1;
                }
            }
        }

        if (accept) {
            cur_map[a] = pb;
            cur_map[b] = pa;
            u_val += du;
            b_val += db;
            t_val += dt;
            cur_val += delta;
            accepted_count++;
            if ((accepted_count & 1023u) == 0u) {
                cur_val = masc_compute_exact(
                    c_uni, c_bi, tri_c1, tri_c2, tri_c3, tri_w, num_tri,
                    lm_uni, lm_bi, lm_tri, w_u, w_b, w_t, entropy_reg, h_target,
                    cur_map, &u_val, &b_val, &t_val, &ent_pen
                );
            }
            if (cur_val > best_val) {
                best_val = cur_val;
                memcpy(best_map, cur_map, Z29_M);
            }
        }
    }

    memcpy(map_io, best_map, Z29_M);
    *out_best_score = best_val;
    free(csr_adj);
    free(tri_stamp);
    return 0;
}
