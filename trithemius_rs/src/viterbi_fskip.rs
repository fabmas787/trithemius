use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;

const M: usize = 29;
const SKIP_BIT: u32 = 1u32 << 31;
const PREV_MASK: u32 = SKIP_BIT - 1;
const MAX_BACKPOINTER_BYTES: usize = 256 * 1024 * 1024;
const MAX_NUM_STATES: usize = 1 << 25;

// Backpointer bit packing for list-Viterbi top-K:
// bits 27..31 (5 bits): prev_rank (0..31)
// bits 25..26 (2 bits): trans_tag (0=normal, 1=pause, 2=reset, 3=double_advance)
// bits 0..24  (25 bits): prev_state
const STATE_MASK: u32 = (1u32 << 25) - 1;

#[inline]
fn pack_bp(prev_state: usize, trans_tag: u8, prev_rank: usize) -> u32 {
    ((prev_rank as u32 & 0x1F) << 27)
        | ((trans_tag as u32 & 0x3) << 25)
        | (prev_state as u32 & STATE_MASK)
}

#[inline]
fn unpack_bp(bp: u32) -> (usize, u8, usize) {
    let prev_state = (bp & STATE_MASK) as usize;
    let trans_tag = ((bp >> 25) & 0x3) as u8;
    let prev_rank = ((bp >> 27) & 0x1F) as usize;
    (prev_state, trans_tag, prev_rank)
}

fn is_cancelled(py: Python<'_>, cancel_event: &Option<PyObject>) -> PyResult<bool> {
    if let Some(ev) = cancel_event {
        let res = ev.call_method0(py, "is_set")?;
        return res.is_truthy(py);
    }
    Ok(false)
}

#[derive(Clone, Copy)]
struct Entry {
    score: f64,
    bp: u32,
}

#[inline]
fn cmp_entry(a: &Entry, b: &Entry) -> std::cmp::Ordering {
    match b.score.partial_cmp(&a.score) {
        Some(ord) if ord != std::cmp::Ordering::Equal => ord,
        _ => a.bp.cmp(&b.bp),
    }
}

#[inline]
fn insert_topk(slot: &mut [Entry], lens: &mut [usize], state: usize, k_cap: usize, cand: Entry) {
    let cur_len = lens[state];
    let base = state * k_cap;
    if cur_len == k_cap && cmp_entry(&cand, &slot[base + cur_len - 1]) != std::cmp::Ordering::Less {
        return;
    }
    let slice = &mut slot[base..base + cur_len];
    let mut pos = cur_len;
    for (idx, existing) in slice.iter().enumerate() {
        if cmp_entry(&cand, existing) == std::cmp::Ordering::Less {
            pos = idx;
            break;
        }
    }
    let new_len = (cur_len + 1).min(k_cap);
    if pos < new_len {
        for j in (pos + 1..new_len).rev() {
            slot[base + j] = slot[base + j - 1];
        }
        slot[base + pos] = cand;
        lens[state] = new_len;
    }
}

#[pyfunction]
pub fn rust_viterbi_f_skip_decode(
    py: Python<'_>,
    indices: Vec<u8>,
    key_shifts: Vec<u8>,
    u_tbl: Vec<f64>,
    b_tbl: Vec<f64>,
) -> PyResult<(Vec<u8>, Vec<usize>, f64)> {
    if u_tbl.len() != M {
        return Err(PyValueError::new_err(format!(
            "u_tbl must have length {M}, got {}",
            u_tbl.len()
        )));
    }
    if b_tbl.len() != M * M {
        return Err(PyValueError::new_err(format!(
            "b_tbl must have length {}, got {}",
            M * M,
            b_tbl.len()
        )));
    }

    let n = indices.len();
    let p = key_shifts.len();
    if n == 0 || p == 0 {
        return Ok((Vec::new(), Vec::new(), -999.0));
    }

    let idx_mod: Vec<u8> = indices.iter().map(|&x| x % (M as u8)).collect();
    let ks_mod: Vec<u8> = key_shifts.iter().map(|&x| x % (M as u8)).collect();

    Ok(py.allow_threads(move || {
        let num_states = p * M;
        let mut cur_sc = vec![f64::NEG_INFINITY; num_states];
        let mut nxt_sc = vec![f64::NEG_INFINITY; num_states];
        let mut back = vec![0u32; n * num_states];

        let c0 = idx_mod[0] as usize;
        let k0 = ks_mod[0] as usize;
        if c0 != 0 {
            let p0 = (c0 + M - k0) % M;
            let st = (1 % p) * M + p0;
            cur_sc[st] = 0.4 * u_tbl[p0];
            back[st] = 0;
        } else {
            cur_sc[0] = 0.4 * u_tbl[0];
            back[0] = SKIP_BIT;
            let p0_ns = (M - k0) % M;
            if p0_ns != 0 {
                let st = (1 % p) * M + p0_ns;
                cur_sc[st] = 0.4 * u_tbl[p0_ns];
                back[st] = 0;
            }
        }

        for i in 1..n {
            let ci = idx_mod[i] as usize;
            let row_off = i * num_states;
            nxt_sc.fill(f64::NEG_INFINITY);

            for ptr in 0..p {
                let k_ptr = ks_mod[ptr] as usize;
                let ptr_base = ptr * M;
                if ci != 0 {
                    let pi = (ci + M - k_ptr) % M;
                    let nptr = (ptr + 1) % p;
                    let st = nptr * M + pi;
                    let u_term = 0.4 * u_tbl[pi];
                    for prev_p in 0..M {
                        let prev_st = ptr_base + prev_p;
                        let sc = cur_sc[prev_st];
                        if sc == f64::NEG_INFINITY {
                            continue;
                        }
                        let nsc = sc + 0.6 * b_tbl[prev_p * M + pi] + u_term;
                        if nsc > nxt_sc[st] {
                            nxt_sc[st] = nsc;
                            back[row_off + st] = prev_st as u32;
                        }
                    }
                } else {
                    let st_s = ptr_base;
                    let u_zero = 0.4 * u_tbl[0];
                    let pi_ns = (M - k_ptr) % M;
                    let nptr = (ptr + 1) % p;
                    let st_ns = nptr * M + pi_ns;
                    let u_ns = 0.4 * u_tbl[pi_ns];

                    for prev_p in 0..M {
                        let prev_st = ptr_base + prev_p;
                        let sc = cur_sc[prev_st];
                        if sc == f64::NEG_INFINITY {
                            continue;
                        }
                        let nsc_s = sc + 0.6 * b_tbl[prev_p * M] + u_zero;
                        if nsc_s > nxt_sc[st_s] {
                            nxt_sc[st_s] = nsc_s;
                            back[row_off + st_s] = SKIP_BIT | (prev_st as u32);
                        }
                        if pi_ns != 0 {
                            let nsc_ns = sc + 0.6 * b_tbl[prev_p * M + pi_ns] + u_ns;
                            if nsc_ns > nxt_sc[st_ns] {
                                nxt_sc[st_ns] = nsc_ns;
                                back[row_off + st_ns] = prev_st as u32;
                            }
                        }
                    }
                }
            }

            std::mem::swap(&mut cur_sc, &mut nxt_sc);
        }

        let mut best_st: Option<usize> = None;
        let mut best_val = f64::NEG_INFINITY;
        for (st, &sc) in cur_sc.iter().enumerate() {
            if sc > best_val {
                best_val = sc;
                best_st = Some(st);
            }
        }

        let Some(mut curr) = best_st else {
            return (idx_mod, Vec::new(), -999.0);
        };

        let mut dec = vec![0u8; n];
        let mut skips = Vec::new();
        for i in (0..n).rev() {
            dec[i] = (curr % M) as u8;
            let bp = back[i * num_states + curr];
            if (bp & SKIP_BIT) != 0 {
                skips.push(i);
            }
            curr = (bp & PREV_MASK) as usize;
        }
        skips.reverse();

        (dec, skips, best_val / (n as f64))
    }))
}

#[pyfunction]
#[pyo3(signature = (indices, key_shifts, u_tbl, b_tbl, trigger_mask=1, allow_reset=false, allow_double_advance=false, top_k=1, cancel_event=None))]
#[allow(clippy::too_many_arguments, clippy::type_complexity)]
pub fn rust_viterbi_f_skip_decode_topk(
    py: Python<'_>,
    indices: Vec<u8>,
    key_shifts: Vec<u8>,
    u_tbl: Vec<f64>,
    b_tbl: Vec<f64>,
    trigger_mask: u32,
    allow_reset: bool,
    allow_double_advance: bool,
    top_k: usize,
    cancel_event: Option<PyObject>,
) -> PyResult<(Vec<(Vec<u8>, Vec<usize>, f64)>, bool)> {
    if u_tbl.len() != M {
        return Err(PyValueError::new_err(format!(
            "u_tbl must have length {M}, got {}",
            u_tbl.len()
        )));
    }
    if b_tbl.len() != M * M {
        return Err(PyValueError::new_err(format!(
            "b_tbl must have length {}, got {}",
            M * M,
            b_tbl.len()
        )));
    }

    let eff_k = top_k.clamp(1, 32);
    let n = indices.len();
    let p = key_shifts.len();
    if n == 0 || p == 0 {
        return Ok((Vec::new(), false));
    }

    let num_states = p.checked_mul(M).ok_or_else(|| PyValueError::new_err("state space overflow"))?;
    if num_states > MAX_NUM_STATES {
        return Err(PyValueError::new_err(format!(
            "num_states {num_states} exceeds 2^25 limit"
        )));
    }
    let bp_elems = n
        .checked_mul(num_states)
        .and_then(|v| v.checked_mul(eff_k))
        .ok_or_else(|| PyValueError::new_err("backpointer buffer overflow"))?;
    let bp_bytes = bp_elems
        .checked_mul(std::mem::size_of::<u32>())
        .ok_or_else(|| PyValueError::new_err("backpointer byte size overflow"))?;
    if bp_bytes > MAX_BACKPOINTER_BYTES {
        return Err(PyValueError::new_err(format!(
            "Viterbi backpointer buffer {bp_bytes} bytes exceeds 256 MB guard"
        )));
    }

    if is_cancelled(py, &cancel_event)? {
        return Ok((Vec::new(), true));
    }

    let idx_mod: Vec<u8> = indices.iter().map(|&x| x % (M as u8)).collect();
    let ks_mod: Vec<u8> = key_shifts.iter().map(|&x| x % (M as u8)).collect();

    let state_k = num_states * eff_k;
    let empty_entry = Entry {
        score: f64::NEG_INFINITY,
        bp: 0,
    };
    let mut cur_entries = vec![empty_entry; state_k];
    let mut nxt_entries = vec![empty_entry; state_k];
    let mut cur_lens = vec![0usize; num_states];
    let mut nxt_lens = vec![0usize; num_states];
    let mut back = vec![0u32; bp_elems];

    // Step 0 initialization
    let c0 = idx_mod[0] as usize;
    let k0 = ks_mod[0] as usize;
    let trig0 = ((trigger_mask >> c0) & 1) == 1;
    if !trig0 {
        let p0 = (c0 + M - k0) % M;
        let st = (1 % p) * M + p0;
        let bp = pack_bp(0, 0, 0);
        insert_topk(&mut cur_entries, &mut cur_lens, st, eff_k, Entry { score: 0.4 * u_tbl[p0], bp });
    } else {
        // Pause: emit c0 unshifted, ptr stays 0
        let st_pause = c0;
        let bp_pause = pack_bp(0, 1, 0);
        insert_topk(&mut cur_entries, &mut cur_lens, st_pause, eff_k, Entry { score: 0.4 * u_tbl[c0], bp: bp_pause });

        // Double advance if enabled and distinct from pause
        if allow_double_advance {
            let nptr2 = 2 % p;
            if nptr2 != 0 {
                let st_da = nptr2 * M + c0;
                let bp_da = pack_bp(0, 3, 0);
                insert_topk(&mut cur_entries, &mut cur_lens, st_da, eff_k, Entry { score: 0.4 * u_tbl[c0], bp: bp_da });
            }
        }

        // Normal decryption
        let p0_ns = (c0 + M - k0) % M;
        let nptr = 1 % p;
        if p0_ns != c0 || nptr != 0 {
            let st_ns = nptr * M + p0_ns;
            let bp_ns = pack_bp(0, 0, 0);
            insert_topk(&mut cur_entries, &mut cur_lens, st_ns, eff_k, Entry { score: 0.4 * u_tbl[p0_ns], bp: bp_ns });
        }
    }
    for st in 0..num_states {
        let cnt = cur_lens[st];
        for r in 0..cnt {
            back[st * eff_k + r] = cur_entries[st * eff_k + r].bp;
        }
    }

    // Steps 1..n in 64-step GIL-released blocks with cooperative cancellation polling
    let mut step = 1usize;
    while step < n {
        if is_cancelled(py, &cancel_event)? {
            return Ok((Vec::new(), true));
        }
        let chunk_end = (step + 64).min(n);
        py.allow_threads(|| {
            for i in step..chunk_end {
                let ci = idx_mod[i] as usize;
                let triggered = ((trigger_mask >> ci) & 1) == 1;
                let step_off = i * state_k;
                nxt_lens.fill(0);

                for ptr in 0..p {
                    let k_ptr = ks_mod[ptr] as usize;
                    let ptr_base = ptr * M;
                    for prev_p in 0..M {
                        let prev_st = ptr_base + prev_p;
                        let prev_cnt = cur_lens[prev_st];
                        if prev_cnt == 0 {
                            continue;
                        }
                        let prev_base = prev_st * eff_k;
                        for r in 0..prev_cnt {
                            let sc = cur_entries[prev_base + r].score;
                            if !triggered {
                                let pi = (ci + M - k_ptr) % M;
                                let nptr = (ptr + 1) % p;
                                let st = nptr * M + pi;
                                let nsc = sc + 0.6 * b_tbl[prev_p * M + pi] + 0.4 * u_tbl[pi];
                                let bp = pack_bp(prev_st, 0, r);
                                insert_topk(&mut nxt_entries, &mut nxt_lens, st, eff_k, Entry { score: nsc, bp });
                            } else {
                                let b_score_pass = 0.6 * b_tbl[prev_p * M + ci] + 0.4 * u_tbl[ci];
                                // 1. Pause
                                let st_pause = ptr * M + ci;
                                insert_topk(
                                    &mut nxt_entries,
                                    &mut nxt_lens,
                                    st_pause,
                                    eff_k,
                                    Entry { score: sc + b_score_pass, bp: pack_bp(prev_st, 1, r) },
                                );
                                // 2. Reset (ptr -> 0)
                                if allow_reset && ptr != 0 {
                                    let st_rst = ci;
                                    insert_topk(
                                        &mut nxt_entries,
                                        &mut nxt_lens,
                                        st_rst,
                                        eff_k,
                                        Entry { score: sc + b_score_pass, bp: pack_bp(prev_st, 2, r) },
                                    );
                                }
                                // 3. Double advance (ptr -> (ptr + 2) % p)
                                if allow_double_advance {
                                    let nptr2 = (ptr + 2) % p;
                                    if nptr2 != ptr && !(allow_reset && nptr2 == 0) {
                                        let st_da = nptr2 * M + ci;
                                        insert_topk(
                                            &mut nxt_entries,
                                            &mut nxt_lens,
                                            st_da,
                                            eff_k,
                                            Entry { score: sc + b_score_pass, bp: pack_bp(prev_st, 3, r) },
                                        );
                                    }
                                }
                                // 4. Normal decryption
                                let pi_ns = (ci + M - k_ptr) % M;
                                let nptr = (ptr + 1) % p;
                                if pi_ns != ci || (nptr != ptr && !(allow_reset && nptr == 0)) {
                                    let st_ns = nptr * M + pi_ns;
                                    let nsc_ns = sc + 0.6 * b_tbl[prev_p * M + pi_ns] + 0.4 * u_tbl[pi_ns];
                                    insert_topk(
                                        &mut nxt_entries,
                                        &mut nxt_lens,
                                        st_ns,
                                        eff_k,
                                        Entry { score: nsc_ns, bp: pack_bp(prev_st, 0, r) },
                                    );
                                }
                            }
                        }
                    }
                }

                for st in 0..num_states {
                    let cnt = nxt_lens[st];
                    for r in 0..cnt {
                        back[step_off + st * eff_k + r] = nxt_entries[st * eff_k + r].bp;
                    }
                }
                std::mem::swap(&mut cur_entries, &mut nxt_entries);
                std::mem::swap(&mut cur_lens, &mut nxt_lens);
            }
        });
        step = chunk_end;
    }

    let paths = py.allow_threads(|| {
        let mut finals: Vec<(f64, usize, usize)> = Vec::new();
        for st in 0..num_states {
            for r in 0..cur_lens[st] {
                let sc = cur_entries[st * eff_k + r].score;
                if sc.is_finite() {
                    finals.push((sc, st, r));
                }
            }
        }
        finals.sort_by(|a, b| {
            match b.0.partial_cmp(&a.0) {
                Some(ord) if ord != std::cmp::Ordering::Equal => ord,
                _ => a.1.cmp(&b.1).then(a.2.cmp(&b.2)),
            }
        });
        finals.truncate(eff_k);

        let mut out: Vec<(Vec<u8>, Vec<usize>, f64)> = Vec::with_capacity(finals.len());
        for (best_val, start_st, start_rank) in finals {
            let mut dec = vec![0u8; n];
            let mut interrupts = Vec::new();
            let mut curr_st = start_st;
            let mut curr_rank = start_rank;
            for i in (0..n).rev() {
                dec[i] = (curr_st % M) as u8;
                let bp = back[i * state_k + curr_st * eff_k + curr_rank];
                let (pst, tag, prank) = unpack_bp(bp);
                if tag != 0 {
                    interrupts.push(i);
                }
                curr_st = pst;
                curr_rank = prank;
            }
            interrupts.reverse();
            out.push((dec, interrupts, best_val / (n as f64)));
        }
        out
    });

    Ok((paths, false))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bp_pack_roundtrip() {
        for (st, tag, rk) in [(0usize, 0u8, 0usize), (12345, 1, 7), ((1 << 25) - 1, 3, 31)] {
            let packed = pack_bp(st, tag, rk);
            assert_eq!(unpack_bp(packed), (st, tag, rk));
        }
    }

    #[test]
    fn test_topk_insertion_tiebreak() {
        let mut slot = vec![Entry { score: f64::NEG_INFINITY, bp: 0 }; 3];
        let mut lens = vec![0usize; 1];
        insert_topk(&mut slot, &mut lens, 0, 3, Entry { score: -2.0, bp: 10 });
        insert_topk(&mut slot, &mut lens, 0, 3, Entry { score: -1.0, bp: 20 });
        insert_topk(&mut slot, &mut lens, 0, 3, Entry { score: -2.0, bp: 5 });
        insert_topk(&mut slot, &mut lens, 0, 3, Entry { score: -3.0, bp: 1 });
        assert_eq!(lens[0], 3);
        assert_eq!(slot[0].score, -1.0);
        assert_eq!(slot[1].bp, 5);
        assert_eq!(slot[2].bp, 10);
    }
}
