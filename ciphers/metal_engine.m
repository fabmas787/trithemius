// =============================================================================
// Trithemius Cryptanalytic Metal GPU & Apple Accelerate Compute Engine
// Optimized for Apple Silicon (M-Series: M1/M2/M3/M4) Unified Memory Architecture
// =============================================================================

#import <Foundation/Foundation.h>
#import <Metal/Metal.h>
#include <dispatch/dispatch.h>

static id<MTLDevice> g_device = nil;
static id<MTLCommandQueue> g_queue = nil;
static id<MTLComputePipelineState> g_pipe_score_keys = nil;
static id<MTLComputePipelineState> g_pipe_sweep_2words = nil;
static id<MTLComputePipelineState> g_pipe_sweep_3words = nil;
static id<MTLComputePipelineState> g_pipe_surrogate = nil;
static id<MTLComputePipelineState> g_pipe_running_key = nil;

static NSString *const kMetalSource = @""
"#include <metal_stdlib>\n"
"using namespace metal;\n"
"\n"
"struct WordMeta {\n"
"    uint offset;\n"
"    uint length;\n"
"};\n"
"\n"
"// 1. Batch T-Table Key Scoring Kernel\n"
"kernel void score_keys_kernel(\n"
"    device const float *t_table        [[buffer(0)]], // m * 29\n"
"    device const uchar *keys           [[buffer(1)]], // num_keys * period\n"
"    device float *scores               [[buffer(2)]], // num_keys\n"
"    constant uint &period              [[buffer(3)]],\n"
"    constant uint &num_keys            [[buffer(4)]],\n"
"    uint id                            [[thread_position_in_grid]])\n"
"{\n"
"    if (id >= num_keys) return;\n"
"    float sum = 0.0f;\n"
"    uint base = id * period;\n"
"    for (uint j = 0; j < period; ++j) {\n"
"        uchar c = keys[base + j] % 29;\n"
"        sum += t_table[j * 29 + c];\n"
"    }\n"
"    scores[id] = sum / float(period);\n"
"}\n"
"\n"
"// 2. Parallel 2-Word Compound Phrase Sweep Kernel\n"
"kernel void sweep_2words_kernel(\n"
"    device const float *t_table        [[buffer(0)]], // m * 29\n"
"    device const uchar *words_chars     [[buffer(1)]], // flat char array\n"
"    device const WordMeta *word_metas  [[buffer(2)]], // num_words\n"
"    constant uint &num_words           [[buffer(3)]],\n"
"    constant uint &period              [[buffer(4)]],\n"
"    constant float &threshold          [[buffer(5)]],\n"
"    constant uint &max_hits            [[buffer(6)]],\n"
"    device atomic_uint *hit_count      [[buffer(7)]],\n"
"    device uint2 *out_pairs            [[buffer(8)]],\n"
"    device float *out_scores           [[buffer(9)]],\n"
"    uint id                            [[thread_position_in_grid]])\n"
"{\n"
"    ulong total_pairs = ulong(num_words) * ulong(num_words);\n"
"    if (ulong(id) >= total_pairs) return;\n"
"\n"
"    uint i = id / num_words;\n"
"    uint j = id % num_words;\n"
"\n"
"    WordMeta w1 = word_metas[i];\n"
"    WordMeta w2 = word_metas[j];\n"
"    uint comb_len = w1.length + w2.length;\n"
"    if (comb_len == 0) return;\n"
"\n"
"    float sum = 0.0f;\n"
"    for (uint k = 0; k < period; ++k) {\n"
"        uint p_idx = k % comb_len;\n"
"        uchar c;\n"
"        if (p_idx < w1.length) {\n"
"            c = words_chars[w1.offset + p_idx];\n"
"        } else {\n"
"            c = words_chars[w2.offset + (p_idx - w1.length)];\n"
"        }\n"
"        sum += t_table[k * 29 + (c % 29)];\n"
"    }\n"
"    float score = sum / float(period);\n"
"\n"
"    if (score >= threshold) {\n"
"        uint slot = atomic_fetch_add_explicit(hit_count, 1, memory_order_relaxed);\n"
"        if (slot < max_hits) {\n"
"            out_pairs[slot] = uint2(i, j);\n"
"            out_scores[slot] = score;\n"
"        }\n"
"    }\n"
"}\n"
"\n"
"// 3. Parallel 3-Word Compound Phrase Sweep Kernel\n"
"kernel void sweep_3words_kernel(\n"
"    device const float *t_table        [[buffer(0)]], // m * 29\n"
"    device const uchar *words_chars     [[buffer(1)]],\n"
"    device const WordMeta *word_metas  [[buffer(2)]],\n"
"    constant uint &num_words           [[buffer(3)]],\n"
"    constant uint &period              [[buffer(4)]],\n"
"    constant float &threshold          [[buffer(5)]],\n"
"    constant uint &max_hits            [[buffer(6)]],\n"
"    device atomic_uint *hit_count      [[buffer(7)]],\n"
"    device uint *out_triplets          [[buffer(8)]],\n"
"    device float *out_scores           [[buffer(9)]],\n"
"    uint2 gid                          [[thread_position_in_grid]])\n"
"{\n"
"    ulong w_cnt = (ulong)num_words;\n"
"    ulong w_sq = w_cnt * w_cnt;\n"
"    if ((ulong)gid.x >= w_cnt || (ulong)gid.y >= w_sq) return;\n"
"\n"
"    uint i = gid.x;\n"
"    uint j = (uint)((ulong)gid.y / w_cnt);\n"
"    uint l = (uint)((ulong)gid.y % w_cnt);\n"
"\n"
"    WordMeta w1 = word_metas[i];\n"
"    WordMeta w2 = word_metas[j];\n"
"    WordMeta w3 = word_metas[l];\n"
"    uint comb_len = w1.length + w2.length + w3.length;\n"
"    if (comb_len == 0) return;\n"
"\n"
"    float sum = 0.0f;\n"
"    for (uint k = 0; k < period; ++k) {\n"
"        uint p_idx = k % comb_len;\n"
"        uchar c;\n"
"        if (p_idx < w1.length) {\n"
"            c = words_chars[w1.offset + p_idx];\n"
"        } else if (p_idx < w1.length + w2.length) {\n"
"            c = words_chars[w2.offset + (p_idx - w1.length)];\n"
"        } else {\n"
"            c = words_chars[w3.offset + (p_idx - w1.length - w2.length)];\n"
"        }\n"
"        sum += t_table[k * 29 + (c % 29)];\n"
"    }\n"
"    float score = sum / float(period);\n"
"\n"
"    if (score >= threshold) {\n"
"        uint slot = atomic_fetch_add_explicit(hit_count, 1, memory_order_relaxed);\n"
"        if (slot < max_hits) {\n"
"            uint base = slot * 3u;\n"
"            out_triplets[base] = i;\n"
"            out_triplets[base + 1u] = j;\n"
"            out_triplets[base + 2u] = l;\n"
"            out_scores[slot] = score;\n"
"        }\n"
"    }\n"
"}\n"
"\n"
"// 4. Counter-based Per-Column Surrogate Shift Scorer for Monte Carlo Null-Distribution\n"
"inline uint splitmix32(uint x) {\n"
"    x += 0x9E3779B9u;\n"
"    x = (x ^ (x >> 16)) * 0x85EBCA6Bu;\n"
"    x = (x ^ (x >> 13)) * 0xC2B2AE35u;\n"
"    return x ^ (x >> 16);\n"
"}\n"
"\n"
"kernel void surrogate_shuffle_kernel(\n"
"    device const uchar *ciphertext     [[buffer(0)]], // length N\n"
"    device const float *unigram_logp   [[buffer(1)]], // 29\n"
"    constant uint &n                   [[buffer(2)]],\n"
"    constant uint &period              [[buffer(3)]],\n"
"    constant uint &num_trials          [[buffer(4)]],\n"
"    constant uint &base_seed           [[buffer(5)]],\n"
"    device float *out_scores           [[buffer(6)]],\n"
"    uint id                            [[thread_position_in_grid]])\n"
"{\n"
"    if (id >= num_trials || period == 0) return;\n"
"    float total_score = 0.0f;\n"
"    for (uint col = 0; col < period; ++col) {\n"
"        float col_sum = 0.0f;\n"
"        uint count = 0;\n"
"        uint h = splitmix32(base_seed ^ (id * 0x9E3779B9u) ^ (col * 0x85EBCA6Bu));\n"
"        uint shift = (uint)(((ulong)h * 29ul) >> 32);\n"
"        for (uint pos = col; pos < n; pos += period) {\n"
"            uchar c = (uchar)((ciphertext[pos] + shift) % 29u);\n"
"            col_sum += unigram_logp[c];\n"
"            count++;\n"
"        }\n"
"        if (count > 0) total_score += (col_sum / float(count));\n"
"    }\n"
"    out_scores[id] = total_score / float(period);\n"
"}\n"
"\n"
"// 5. Branchless O(L) Z29 Running-Key Scan Kernel\n"
"kernel void running_key_scan_kernel(\n"
"    device const uchar *cipher_indices [[buffer(0)]],\n"
"    device const uchar *key_stream     [[buffer(1)]],\n"
"    constant float *unigram_table      [[buffer(2)]], // 29\n"
"    constant float *bigram_table       [[buffer(3)]], // 841\n"
"    constant uint &cipher_len          [[buffer(4)]],\n"
"    constant uint &start_offset        [[buffer(5)]],\n"
"    constant uint &num_offsets         [[buffer(6)]],\n"
"    constant uint &step                [[buffer(7)]],\n"
"    constant uint &mode                [[buffer(8)]], // 0=sub, 1=add, 2=beaufort\n"
"    device float *out_scores           [[buffer(9)]],\n"
"    uint id                            [[thread_position_in_grid]])\n"
"{\n"
"    if (id >= num_offsets) return;\n"
"    if (cipher_len == 0) { out_scores[id] = -999.0f; return; }\n"
"    uint offset = start_offset + id * step;\n"
"    float u_sum = 0.0f;\n"
"    float b_sum = 0.0f;\n"
"    uchar prev_p = 0;\n"
"    for (uint i = 0; i < cipher_len; ++i) {\n"
"        int cv = int(cipher_indices[i] % 29);\n"
"        int kv = int(key_stream[offset + i] % 29);\n"
"        int p_int;\n"
"        if (mode == 0) {\n"
"            p_int = cv - kv;\n"
"            if (p_int < 0) p_int += 29;\n"
"        } else if (mode == 1) {\n"
"            p_int = cv + kv;\n"
"            if (p_int >= 29) p_int -= 29;\n"
"        } else {\n"
"            p_int = kv - cv;\n"
"            if (p_int < 0) p_int += 29;\n"
"        }\n"
"        uchar p = uchar(p_int);\n"
"        u_sum += unigram_table[p];\n"
"        if (i > 0) {\n"
"            b_sum += bigram_table[uint(prev_p) * 29 + uint(p)];\n"
"        }\n"
"        prev_p = p;\n"
"    }\n"
"    if (cipher_len == 1) {\n"
"        out_scores[id] = u_sum;\n"
"    } else {\n"
"        out_scores[id] = 0.3f * (u_sum / float(cipher_len)) + 0.7f * (b_sum / float(cipher_len - 1));\n"
"    }\n"
"}\n";

int metal_engine_abi_version(void) {
    return 3;
}

static int metal_commit_and_check(id<MTLCommandBuffer> cmd) {
    if (!cmd) return -3;
    [cmd commit];
    [cmd waitUntilCompleted];
    if (cmd.status != MTLCommandBufferStatusCompleted || cmd.error != nil) {
        return -3;
    }
    return 0;
}

int metal_init(void) {
    static dispatch_once_t onceToken;
    static int init_rc = 0;
    dispatch_once(&onceToken, ^{
        @autoreleasepool {
            g_device = MTLCreateSystemDefaultDevice();
            if (!g_device) { init_rc = -1; return; }
            g_queue = [g_device newCommandQueue];
            if (!g_queue) { init_rc = -2; return; }

            NSError *err = nil;
            id<MTLLibrary> lib = [g_device newLibraryWithSource:kMetalSource options:nil error:&err];
            if (!lib) {
                NSLog(@"Metal shader compilation error: %@", err);
                init_rc = -3;
                return;
            }

            id<MTLFunction> fn_score = [lib newFunctionWithName:@"score_keys_kernel"];
            g_pipe_score_keys = [g_device newComputePipelineStateWithFunction:fn_score error:&err];

            id<MTLFunction> fn_2w = [lib newFunctionWithName:@"sweep_2words_kernel"];
            g_pipe_sweep_2words = [g_device newComputePipelineStateWithFunction:fn_2w error:&err];

            id<MTLFunction> fn_3w = [lib newFunctionWithName:@"sweep_3words_kernel"];
            g_pipe_sweep_3words = [g_device newComputePipelineStateWithFunction:fn_3w error:&err];

            id<MTLFunction> fn_surr = [lib newFunctionWithName:@"surrogate_shuffle_kernel"];
            g_pipe_surrogate = [g_device newComputePipelineStateWithFunction:fn_surr error:&err];

            id<MTLFunction> fn_rk = [lib newFunctionWithName:@"running_key_scan_kernel"];
            g_pipe_running_key = [g_device newComputePipelineStateWithFunction:fn_rk error:&err];

            if (!g_pipe_score_keys || !g_pipe_sweep_2words || !g_pipe_sweep_3words || !g_pipe_surrogate || !g_pipe_running_key) {
                init_rc = -4;
                return;
            }
            init_rc = 0;
        }
    });
    return init_rc;
}

const char* metal_get_device_name(void) {
    static char name_buf[256] = "No Metal GPU Device";
    if (!g_device) metal_init();
    if (!g_device) return "No Metal GPU Device";
    @autoreleasepool {
        const char *utf8 = [[g_device name] UTF8String];
        if (utf8) {
            snprintf(name_buf, sizeof(name_buf), "%s", utf8);
        }
    }
    return name_buf;
}

uint64_t metal_get_max_buffer_size(void) {
    if (!g_device) metal_init();
    if (!g_device) return 0;
    return [g_device maxBufferLength];
}

// -----------------------------------------------------------------------------
// 1. Batch T-Table Key Scoring
// -----------------------------------------------------------------------------
int metal_score_keys_batch(
    const float *t_table,
    const unsigned char *keys,
    int num_keys,
    int period,
    float *out_scores)
{
    @autoreleasepool {
        int rc = metal_init();
        if (rc != 0) return rc;
        if (!t_table || !keys || !out_scores || num_keys <= 0 || period <= 0) return -1;

        id<MTLBuffer> bufTable = [g_device newBufferWithBytes:t_table length:(NSUInteger)period * 29 * sizeof(float) options:MTLResourceStorageModeShared];
        id<MTLBuffer> bufKeys = [g_device newBufferWithBytes:keys length:(NSUInteger)num_keys * (NSUInteger)period * sizeof(unsigned char) options:MTLResourceStorageModeShared];
        id<MTLBuffer> bufScores = [g_device newBufferWithLength:(NSUInteger)num_keys * sizeof(float) options:MTLResourceStorageModeShared];

        uint32_t u_period = (uint32_t)period;
        uint32_t u_num_keys = (uint32_t)num_keys;
        id<MTLBuffer> bufPeriod = [g_device newBufferWithBytes:&u_period length:sizeof(uint32_t) options:MTLResourceStorageModeShared];
        id<MTLBuffer> bufCount = [g_device newBufferWithBytes:&u_num_keys length:sizeof(uint32_t) options:MTLResourceStorageModeShared];
        if (!bufTable || !bufKeys || !bufScores || !bufPeriod || !bufCount) return -2;

        id<MTLCommandBuffer> cmd = [g_queue commandBuffer];
        id<MTLComputeCommandEncoder> enc = [cmd computeCommandEncoder];
        if (!cmd || !enc) return -3;
        [enc setComputePipelineState:g_pipe_score_keys];
        [enc setBuffer:bufTable offset:0 atIndex:0];
        [enc setBuffer:bufKeys offset:0 atIndex:1];
        [enc setBuffer:bufScores offset:0 atIndex:2];
        [enc setBuffer:bufPeriod offset:0 atIndex:3];
        [enc setBuffer:bufCount offset:0 atIndex:4];

        MTLSize grid = MTLSizeMake((NSUInteger)num_keys, 1, 1);
        NSUInteger maxThreads = g_pipe_score_keys.maxTotalThreadsPerThreadgroup;
        if (maxThreads > (NSUInteger)num_keys) maxThreads = (NSUInteger)num_keys;
        MTLSize tg = MTLSizeMake(maxThreads, 1, 1);

        [enc dispatchThreads:grid threadsPerThreadgroup:tg];
        [enc endEncoding];

        if (metal_commit_and_check(cmd) != 0) return -3;

        memcpy(out_scores, [bufScores contents], (NSUInteger)num_keys * sizeof(float));
        return 0;
    }
}

// -----------------------------------------------------------------------------
// 2. Parallel 2-Word Compound Phrase Sweep
// -----------------------------------------------------------------------------
int metal_sweep_2words(
    const float *t_table,
    const unsigned char *words_chars,
    int total_chars,
    const unsigned int *offsets,
    const unsigned int *lengths,
    int num_words,
    int period,
    float threshold,
    int max_hits,
    unsigned int *out_i,
    unsigned int *out_j,
    float *out_scores,
    int *out_num_hits)
{
    @autoreleasepool {
        int rc = metal_init();
        if (rc != 0) return rc;
        if (!t_table || !words_chars || !offsets || !lengths || !out_i || !out_j || !out_scores || !out_num_hits) return -1;
        if (total_chars <= 0 || num_words <= 0 || period <= 0 || max_hits <= 0) return -1;

        struct WordMeta { uint32_t offset; uint32_t length; };
        struct WordMeta *metas = (struct WordMeta*)malloc((size_t)num_words * sizeof(struct WordMeta));
        if (!metas) return -2;
        for (int i = 0; i < num_words; ++i) {
            metas[i].offset = offsets[i];
            metas[i].length = lengths[i];
        }

        id<MTLBuffer> bufTable = [g_device newBufferWithBytes:t_table length:(NSUInteger)period * 29 * sizeof(float) options:MTLResourceStorageModeShared];
        id<MTLBuffer> bufChars = [g_device newBufferWithBytes:words_chars length:(NSUInteger)total_chars * sizeof(unsigned char) options:MTLResourceStorageModeShared];
        id<MTLBuffer> bufMetas = [g_device newBufferWithBytes:metas length:(NSUInteger)num_words * sizeof(struct WordMeta) options:MTLResourceStorageModeShared];

        uint32_t u_num_words = (uint32_t)num_words;
        uint32_t u_period = (uint32_t)period;
        float f_thresh = threshold;
        uint32_t u_max_hits = (uint32_t)max_hits;
        uint32_t zero = 0;

        id<MTLBuffer> bufNumWords = [g_device newBufferWithBytes:&u_num_words length:sizeof(uint32_t) options:MTLResourceStorageModeShared];
        id<MTLBuffer> bufPeriod = [g_device newBufferWithBytes:&u_period length:sizeof(uint32_t) options:MTLResourceStorageModeShared];
        id<MTLBuffer> bufThresh = [g_device newBufferWithBytes:&f_thresh length:sizeof(float) options:MTLResourceStorageModeShared];
        id<MTLBuffer> bufMaxHits = [g_device newBufferWithBytes:&u_max_hits length:sizeof(uint32_t) options:MTLResourceStorageModeShared];
        id<MTLBuffer> bufCount = [g_device newBufferWithBytes:&zero length:sizeof(uint32_t) options:MTLResourceStorageModeShared];

        id<MTLBuffer> bufPairs = [g_device newBufferWithLength:(NSUInteger)max_hits * 2 * sizeof(uint32_t) options:MTLResourceStorageModeShared];
        id<MTLBuffer> bufScores = [g_device newBufferWithLength:(NSUInteger)max_hits * sizeof(float) options:MTLResourceStorageModeShared];
        if (!bufTable || !bufChars || !bufMetas || !bufNumWords || !bufPeriod || !bufThresh || !bufMaxHits || !bufCount || !bufPairs || !bufScores) {
            free(metas);
            return -2;
        }

        id<MTLCommandBuffer> cmd = [g_queue commandBuffer];
        id<MTLComputeCommandEncoder> enc = [cmd computeCommandEncoder];
        if (!cmd || !enc) { free(metas); return -3; }
        [enc setComputePipelineState:g_pipe_sweep_2words];
        [enc setBuffer:bufTable offset:0 atIndex:0];
        [enc setBuffer:bufChars offset:0 atIndex:1];
        [enc setBuffer:bufMetas offset:0 atIndex:2];
        [enc setBuffer:bufNumWords offset:0 atIndex:3];
        [enc setBuffer:bufPeriod offset:0 atIndex:4];
        [enc setBuffer:bufThresh offset:0 atIndex:5];
        [enc setBuffer:bufMaxHits offset:0 atIndex:6];
        [enc setBuffer:bufCount offset:0 atIndex:7];
        [enc setBuffer:bufPairs offset:0 atIndex:8];
        [enc setBuffer:bufScores offset:0 atIndex:9];

        uint64_t total_pairs = (uint64_t)num_words * (uint64_t)num_words;
        if (total_pairs > (uint64_t)UINT32_MAX) {
            free(metas);
            return -1;
        }
        MTLSize grid = MTLSizeMake((NSUInteger)total_pairs, 1, 1);
        NSUInteger maxThreads = g_pipe_sweep_2words.maxTotalThreadsPerThreadgroup;
        if (maxThreads > total_pairs) maxThreads = (NSUInteger)total_pairs;
        MTLSize tg = MTLSizeMake(maxThreads, 1, 1);

        [enc dispatchThreads:grid threadsPerThreadgroup:tg];
        [enc endEncoding];

        if (metal_commit_and_check(cmd) != 0) {
            free(metas);
            return -3;
        }

        uint32_t actual_hits = *(uint32_t*)[bufCount contents];
        if (actual_hits > (uint32_t)max_hits) actual_hits = (uint32_t)max_hits;
        *out_num_hits = (int)actual_hits;

        uint32_t *pairs_ptr = (uint32_t*)[bufPairs contents];
        float *scores_ptr = (float*)[bufScores contents];
        for (uint32_t k = 0; k < actual_hits; ++k) {
            out_i[k] = pairs_ptr[k * 2];
            out_j[k] = pairs_ptr[k * 2 + 1];
            out_scores[k] = scores_ptr[k];
        }

        free(metas);
        return 0;
    }
}

// -----------------------------------------------------------------------------
// 3. Parallel 3-Word Compound Phrase Sweep
// -----------------------------------------------------------------------------
int metal_sweep_3words(
    const float *t_table,
    const unsigned char *words_chars,
    int total_chars,
    const unsigned int *offsets,
    const unsigned int *lengths,
    int num_words,
    int period,
    float threshold,
    int max_hits,
    unsigned int *out_i,
    unsigned int *out_j,
    unsigned int *out_l,
    float *out_scores,
    int *out_num_hits)
{
    @autoreleasepool {
        int rc = metal_init();
        if (rc != 0) return rc;
        if (!t_table || !words_chars || !offsets || !lengths || !out_i || !out_j || !out_l || !out_scores || !out_num_hits) return -1;
        if (total_chars <= 0 || num_words <= 0 || period <= 0 || max_hits <= 0) return -1;

        struct WordMeta { uint32_t offset; uint32_t length; };
        struct WordMeta *metas = (struct WordMeta*)malloc((size_t)num_words * sizeof(struct WordMeta));
        if (!metas) return -2;
        for (int i = 0; i < num_words; ++i) {
            metas[i].offset = offsets[i];
            metas[i].length = lengths[i];
        }

        id<MTLBuffer> bufTable = [g_device newBufferWithBytes:t_table length:(NSUInteger)period * 29 * sizeof(float) options:MTLResourceStorageModeShared];
        id<MTLBuffer> bufChars = [g_device newBufferWithBytes:words_chars length:(NSUInteger)total_chars * sizeof(unsigned char) options:MTLResourceStorageModeShared];
        id<MTLBuffer> bufMetas = [g_device newBufferWithBytes:metas length:(NSUInteger)num_words * sizeof(struct WordMeta) options:MTLResourceStorageModeShared];

        uint32_t u_num_words = (uint32_t)num_words;
        uint32_t u_period = (uint32_t)period;
        float f_thresh = threshold;
        uint32_t u_max_hits = (uint32_t)max_hits;
        uint32_t zero = 0;

        id<MTLBuffer> bufNumWords = [g_device newBufferWithBytes:&u_num_words length:sizeof(uint32_t) options:MTLResourceStorageModeShared];
        id<MTLBuffer> bufPeriod = [g_device newBufferWithBytes:&u_period length:sizeof(uint32_t) options:MTLResourceStorageModeShared];
        id<MTLBuffer> bufThresh = [g_device newBufferWithBytes:&f_thresh length:sizeof(float) options:MTLResourceStorageModeShared];
        id<MTLBuffer> bufMaxHits = [g_device newBufferWithBytes:&u_max_hits length:sizeof(uint32_t) options:MTLResourceStorageModeShared];
        id<MTLBuffer> bufCount = [g_device newBufferWithBytes:&zero length:sizeof(uint32_t) options:MTLResourceStorageModeShared];

        id<MTLBuffer> bufTriplets = [g_device newBufferWithLength:(NSUInteger)max_hits * 3 * sizeof(uint32_t) options:MTLResourceStorageModeShared];
        id<MTLBuffer> bufScores = [g_device newBufferWithLength:(NSUInteger)max_hits * sizeof(float) options:MTLResourceStorageModeShared];
        if (!bufTable || !bufChars || !bufMetas || !bufNumWords || !bufPeriod || !bufThresh || !bufMaxHits || !bufCount || !bufTriplets || !bufScores) {
            free(metas);
            return -2;
        }

        id<MTLCommandBuffer> cmd = [g_queue commandBuffer];
        id<MTLComputeCommandEncoder> enc = [cmd computeCommandEncoder];
        if (!cmd || !enc) { free(metas); return -3; }
        [enc setComputePipelineState:g_pipe_sweep_3words];
        [enc setBuffer:bufTable offset:0 atIndex:0];
        [enc setBuffer:bufChars offset:0 atIndex:1];
        [enc setBuffer:bufMetas offset:0 atIndex:2];
        [enc setBuffer:bufNumWords offset:0 atIndex:3];
        [enc setBuffer:bufPeriod offset:0 atIndex:4];
        [enc setBuffer:bufThresh offset:0 atIndex:5];
        [enc setBuffer:bufMaxHits offset:0 atIndex:6];
        [enc setBuffer:bufCount offset:0 atIndex:7];
        [enc setBuffer:bufTriplets offset:0 atIndex:8];
        [enc setBuffer:bufScores offset:0 atIndex:9];

        uint64_t w_sq = (uint64_t)num_words * (uint64_t)num_words;
        if (w_sq > (uint64_t)UINT32_MAX) {
            free(metas);
            return -2;
        }
        MTLSize grid = MTLSizeMake((NSUInteger)num_words, (NSUInteger)w_sq, 1);
        NSUInteger tgW = g_pipe_sweep_3words.threadExecutionWidth;
        if (tgW == 0) tgW = 32;
        if (tgW > (NSUInteger)num_words) tgW = (NSUInteger)num_words;
        NSUInteger tgH = g_pipe_sweep_3words.maxTotalThreadsPerThreadgroup / (tgW > 0 ? tgW : 1);
        if (tgH == 0) tgH = 1;
        if (tgH > (NSUInteger)w_sq) tgH = (NSUInteger)w_sq;
        MTLSize tg = MTLSizeMake(tgW, tgH, 1);

        [enc dispatchThreads:grid threadsPerThreadgroup:tg];
        [enc endEncoding];

        if (metal_commit_and_check(cmd) != 0) {
            free(metas);
            return -3;
        }

        uint32_t actual_hits = *(uint32_t*)[bufCount contents];
        if (actual_hits > (uint32_t)max_hits) actual_hits = (uint32_t)max_hits;
        *out_num_hits = (int)actual_hits;

        uint32_t *trip_ptr = (uint32_t*)[bufTriplets contents];
        float *scores_ptr = (float*)[bufScores contents];
        for (uint32_t k = 0; k < actual_hits; ++k) {
            out_i[k] = trip_ptr[k * 3];
            out_j[k] = trip_ptr[k * 3 + 1];
            out_l[k] = trip_ptr[k * 3 + 2];
            out_scores[k] = scores_ptr[k];
        }

        free(metas);
        return 0;
    }
}

// -----------------------------------------------------------------------------
// 4. Parallel Monte Carlo Surrogate Shuffle Scorer
// -----------------------------------------------------------------------------
int metal_surrogate_shuffles(
    const unsigned char *ciphertext,
    int n,
    const float *unigram_logp,
    int period,
    int num_trials,
    unsigned int base_seed,
    float *out_scores)
{
    @autoreleasepool {
        int rc = metal_init();
        if (rc != 0) return rc;
        if (!ciphertext || !unigram_logp || !out_scores || n <= 0 || period <= 0 || num_trials <= 0) return -1;

        id<MTLBuffer> bufCipher = [g_device newBufferWithBytes:ciphertext length:(NSUInteger)n * sizeof(unsigned char) options:MTLResourceStorageModeShared];
        id<MTLBuffer> bufLogP = [g_device newBufferWithBytes:unigram_logp length:29 * sizeof(float) options:MTLResourceStorageModeShared];
        id<MTLBuffer> bufScores = [g_device newBufferWithLength:(NSUInteger)num_trials * sizeof(float) options:MTLResourceStorageModeShared];

        uint32_t u_n = (uint32_t)n;
        uint32_t u_period = (uint32_t)period;
        uint32_t u_trials = (uint32_t)num_trials;
        uint32_t u_seed = base_seed;

        id<MTLBuffer> bufN = [g_device newBufferWithBytes:&u_n length:sizeof(uint32_t) options:MTLResourceStorageModeShared];
        id<MTLBuffer> bufP = [g_device newBufferWithBytes:&u_period length:sizeof(uint32_t) options:MTLResourceStorageModeShared];
        id<MTLBuffer> bufTr = [g_device newBufferWithBytes:&u_trials length:sizeof(uint32_t) options:MTLResourceStorageModeShared];
        id<MTLBuffer> bufSd = [g_device newBufferWithBytes:&u_seed length:sizeof(uint32_t) options:MTLResourceStorageModeShared];
        if (!bufCipher || !bufLogP || !bufScores || !bufN || !bufP || !bufTr || !bufSd) return -2;

        id<MTLCommandBuffer> cmd = [g_queue commandBuffer];
        id<MTLComputeCommandEncoder> enc = [cmd computeCommandEncoder];
        if (!cmd || !enc) return -3;
        [enc setComputePipelineState:g_pipe_surrogate];
        [enc setBuffer:bufCipher offset:0 atIndex:0];
        [enc setBuffer:bufLogP offset:0 atIndex:1];
        [enc setBuffer:bufN offset:0 atIndex:2];
        [enc setBuffer:bufP offset:0 atIndex:3];
        [enc setBuffer:bufTr offset:0 atIndex:4];
        [enc setBuffer:bufSd offset:0 atIndex:5];
        [enc setBuffer:bufScores offset:0 atIndex:6];

        MTLSize grid = MTLSizeMake((NSUInteger)num_trials, 1, 1);
        NSUInteger maxThreads = g_pipe_surrogate.maxTotalThreadsPerThreadgroup;
        if (maxThreads > (NSUInteger)num_trials) maxThreads = (NSUInteger)num_trials;
        MTLSize tg = MTLSizeMake(maxThreads, 1, 1);

        [enc dispatchThreads:grid threadsPerThreadgroup:tg];
        [enc endEncoding];

        if (metal_commit_and_check(cmd) != 0) return -3;

        memcpy(out_scores, [bufScores contents], (NSUInteger)num_trials * sizeof(float));
        return 0;
    }
}

// -----------------------------------------------------------------------------
// 5. Branchless O(L) Z29 Running-Key Scan
// -----------------------------------------------------------------------------
int metal_scan_running_key_chunk(
    const unsigned char *cipher_indices,
    uint32_t cipher_len,
    const unsigned char *key_stream,
    uint32_t key_len,
    const float *unigram_table,
    const float *bigram_table,
    uint32_t start_offset,
    uint32_t num_offsets,
    uint32_t step,
    uint32_t mode,
    float *out_scores)
{
    @autoreleasepool {
        int rc = metal_init();
        if (rc != 0) return rc;
        if (!cipher_indices || !key_stream || !unigram_table || !bigram_table || !out_scores) return -1;
        if (num_offsets == 0 || cipher_len == 0 || key_len < cipher_len || step == 0 || mode > 2) return -1;
        if (start_offset > key_len - cipher_len) return -1;
        if ((uint64_t)(num_offsets - 1) > (uint64_t)(key_len - cipher_len - start_offset) / (uint64_t)step) return -1;

        id<MTLBuffer> bufCipher = [g_device newBufferWithBytes:cipher_indices length:(NSUInteger)cipher_len * sizeof(unsigned char) options:MTLResourceStorageModeShared];
        id<MTLBuffer> bufKey = [g_device newBufferWithBytes:key_stream length:(NSUInteger)key_len * sizeof(unsigned char) options:MTLResourceStorageModeShared];
        id<MTLBuffer> bufUni = [g_device newBufferWithBytes:unigram_table length:29 * sizeof(float) options:MTLResourceStorageModeShared];
        id<MTLBuffer> bufBi = [g_device newBufferWithBytes:bigram_table length:841 * sizeof(float) options:MTLResourceStorageModeShared];
        id<MTLBuffer> bufScores = [g_device newBufferWithLength:(NSUInteger)num_offsets * sizeof(float) options:MTLResourceStorageModeShared];

        id<MTLBuffer> bufCLen = [g_device newBufferWithBytes:&cipher_len length:sizeof(uint32_t) options:MTLResourceStorageModeShared];
        id<MTLBuffer> bufStart = [g_device newBufferWithBytes:&start_offset length:sizeof(uint32_t) options:MTLResourceStorageModeShared];
        id<MTLBuffer> bufNum = [g_device newBufferWithBytes:&num_offsets length:sizeof(uint32_t) options:MTLResourceStorageModeShared];
        id<MTLBuffer> bufStep = [g_device newBufferWithBytes:&step length:sizeof(uint32_t) options:MTLResourceStorageModeShared];
        id<MTLBuffer> bufMode = [g_device newBufferWithBytes:&mode length:sizeof(uint32_t) options:MTLResourceStorageModeShared];
        if (!bufCipher || !bufKey || !bufUni || !bufBi || !bufScores || !bufCLen || !bufStart || !bufNum || !bufStep || !bufMode) return -2;

        id<MTLCommandBuffer> cmd = [g_queue commandBuffer];
        id<MTLComputeCommandEncoder> enc = [cmd computeCommandEncoder];
        if (!cmd || !enc) return -3;
        [enc setComputePipelineState:g_pipe_running_key];
        [enc setBuffer:bufCipher offset:0 atIndex:0];
        [enc setBuffer:bufKey offset:0 atIndex:1];
        [enc setBuffer:bufUni offset:0 atIndex:2];
        [enc setBuffer:bufBi offset:0 atIndex:3];
        [enc setBuffer:bufCLen offset:0 atIndex:4];
        [enc setBuffer:bufStart offset:0 atIndex:5];
        [enc setBuffer:bufNum offset:0 atIndex:6];
        [enc setBuffer:bufStep offset:0 atIndex:7];
        [enc setBuffer:bufMode offset:0 atIndex:8];
        [enc setBuffer:bufScores offset:0 atIndex:9];

        MTLSize grid = MTLSizeMake((NSUInteger)num_offsets, 1, 1);
        NSUInteger maxThreads = g_pipe_running_key.maxTotalThreadsPerThreadgroup;
        if (maxThreads > (NSUInteger)num_offsets) maxThreads = (NSUInteger)num_offsets;
        MTLSize tg = MTLSizeMake(maxThreads, 1, 1);

        [enc dispatchThreads:grid threadsPerThreadgroup:tg];
        [enc endEncoding];

        if (metal_commit_and_check(cmd) != 0) return -3;

        memcpy(out_scores, [bufScores contents], (NSUInteger)num_offsets * sizeof(float));
        return 0;
    }
}
