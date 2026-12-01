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

    for (size_t idx = 0; idx < num_offsets; ++idx) {
        size_t offset = start_offset + idx * step;
        if (offset + cipher_len > key_len) {
            out_scores[idx] = -999.0;
            continue;
        }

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
    return 2;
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
