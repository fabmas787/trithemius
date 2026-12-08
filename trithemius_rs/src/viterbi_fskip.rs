use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;

const M: usize = 29;
const SKIP_BIT: u32 = 1u32 << 31;
const PREV_MASK: u32 = SKIP_BIT - 1;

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
