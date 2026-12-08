use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use rustc_hash::FxHashMap;

const M: usize = 29;

#[derive(Clone, Copy)]
struct SkipNode {
    plain_sym: u8,
    skip_used: u16,
    parent: i32,
}

#[derive(Clone, Copy)]
struct BeamEntry {
    score: f64,
    real_ptr: usize,
    node_id: i32,
    ctx_len: u8,
    c0: u8,
    c1: u8,
}

#[inline]
fn dec_scalar(c: u8, k: u8, mode_code: i32) -> u8 {
    let cv = c as i32;
    let kv = k as i32;
    let r = match mode_code {
        0 => (cv - kv).rem_euclid(M as i32),
        1 => (cv + kv).rem_euclid(M as i32),
        _ => (kv - cv).rem_euclid(M as i32),
    };
    r as u8
}

#[inline]
fn pack_ctx(ctx_len: u8, c0: u8, c1: u8) -> u16 {
    match ctx_len {
        0 => 0,
        1 => 1 + (c1 as u16),
        _ => 30 + (c0 as u16) * (M as u16) + (c1 as u16),
    }
}

#[inline]
fn advance_ctx(target_len: usize, ctx_len: u8, c1: u8, pi: u8) -> (u8, u8, u8) {
    match target_len {
        0 => (0, 0, 0),
        1 => (1, 0, pi),
        _ => {
            if ctx_len == 0 {
                (1, 0, pi)
            } else {
                (2, c1, pi)
            }
        }
    }
}

#[inline]
fn lm_step_score(
    ctx_len: u8,
    c0: u8,
    c1: u8,
    p_val: u8,
    lm_order: usize,
    u_tbl: &[f64; M],
    b_tbl: &[f64],
    t_tbl: Option<&[f64]>,
) -> f64 {
    let pu = p_val as usize;
    let u_s = u_tbl[pu];
    if lm_order <= 1 || ctx_len == 0 {
        return u_s;
    }
    let b_s = b_tbl[(c1 as usize) * M + pu];
    if lm_order == 2 || ctx_len < 2 {
        return 0.35 * u_s + 0.65 * b_s;
    }
    if let Some(tt) = t_tbl {
        let t_s = tt[((c0 as usize) * M + (c1 as usize)) * M + pu];
        0.25 * u_s + 0.45 * b_s + 0.30 * t_s
    } else {
        0.35 * u_s + 0.65 * b_s
    }
}

fn is_cancelled(py: Python<'_>, cancel_event: &Option<PyObject>) -> PyResult<bool> {
    if let Some(ev) = cancel_event {
        let res = ev.call_method0(py, "is_set")?;
        return res.is_truthy(py);
    }
    Ok(false)
}

#[pyfunction]
#[pyo3(signature = (cipher, keystream, beam_width, max_skip, skip_penalty, lm_order, mode_code, strict_rejection, periodic, u_tbl, b_tbl, t_tbl=None, cancel_event=None))]
pub fn rust_decode_skip_aware_beam(
    py: Python<'_>,
    cipher: Vec<u8>,
    keystream: Vec<u8>,
    beam_width: usize,
    max_skip: usize,
    skip_penalty: f64,
    lm_order: usize,
    mode_code: i32,
    strict_rejection: bool,
    periodic: bool,
    u_tbl: Vec<f64>,
    b_tbl: Vec<f64>,
    t_tbl: Option<Vec<f64>>,
    cancel_event: Option<PyObject>,
) -> PyResult<(Vec<u8>, Vec<u16>, usize, f64, bool)> {
    if !(0..=2).contains(&mode_code) {
        return Err(PyValueError::new_err("mode_code must be 0, 1, or 2"));
    }
    if max_skip > u16::MAX as usize {
        return Err(PyValueError::new_err(format!(
            "max_skip exceeds u16::MAX: {max_skip}"
        )));
    }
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
    if let Some(ref tt) = t_tbl {
        if tt.len() != M * M * M {
            return Err(PyValueError::new_err(format!(
                "t_tbl must have length {}, got {}",
                M * M * M,
                tt.len()
            )));
        }
    }

    let n = cipher.len();
    let k_len = keystream.len();
    if n == 0 || k_len == 0 || beam_width == 0 {
        return Ok((Vec::new(), Vec::new(), 0, -999.0, false));
    }

    let mut u_arr = [0.0_f64; M];
    u_arr.copy_from_slice(&u_tbl);
    let c_list: Vec<u8> = cipher.iter().map(|&x| x % (M as u8)).collect();
    let k_list: Vec<u8> = keystream.iter().map(|&x| x % (M as u8)).collect();
    let ctx_target_len = lm_order.saturating_sub(1).min(2);

    let k_at = |ptr: usize| -> Option<u8> {
        if periodic {
            Some(k_list[ptr % k_len])
        } else if ptr < k_len {
            Some(k_list[ptr])
        } else {
            None
        }
    };

    let k0 = match k_at(0) {
        Some(v) => v,
        None => return Ok((c_list, Vec::new(), 0, -999.0, false)),
    };

    let p0 = dec_scalar(c_list[0], k0, mode_code);
    let sc0 = lm_step_score(0, 0, 0, p0, lm_order, &u_arr, &b_tbl, t_tbl.as_deref());
    let (init_len, init_c0, init_c1) = advance_ctx(ctx_target_len, 0, 0, p0);

    let mut nodes: Vec<SkipNode> = Vec::with_capacity(n * beam_width.min(64));
    nodes.push(SkipNode {
        plain_sym: p0,
        skip_used: 0,
        parent: -1,
    });

    let mut beam: Vec<BeamEntry> = vec![BeamEntry {
        score: sc0,
        real_ptr: 0,
        node_id: 0,
        ctx_len: init_len,
        c0: init_c0,
        c1: init_c1,
    }];

    let mut next_map: FxHashMap<(usize, u16), BeamEntry> = FxHashMap::default();
    let mut cancelled = is_cancelled(py, &cancel_event)?;
    let mut pos: usize = 1;

    while pos < n && !cancelled {
        if pos > 1 && is_cancelled(py, &cancel_event)? {
            cancelled = true;
            break;
        }
        let chunk_end = (pos + 16).min(n);

        py.allow_threads(|| {
            let tt_ref = t_tbl.as_deref();
            for i in pos..chunk_end {
                if beam.is_empty() {
                    break;
                }
                let ci = c_list[i];
                let c_prev = c_list[i - 1];
                next_map.clear();

                for entry in &beam {
                    let base_ptr = entry.real_ptr + 1;
                    for s in 0..=max_skip {
                        let cand_ptr = base_ptr + s;
                        let k_cand = if periodic {
                            k_list[cand_ptr % k_len]
                        } else if cand_ptr < k_len {
                            k_list[cand_ptr]
                        } else {
                            break;
                        };
                        let pi = dec_scalar(ci, k_cand, mode_code);

                        if s > 0 && strict_rejection {
                            let mut valid_reject = true;
                            for r in 0..s {
                                let rej_ptr = base_ptr + r;
                                let k_rej = if periodic {
                                    Some(k_list[rej_ptr % k_len])
                                } else if rej_ptr < k_len {
                                    Some(k_list[rej_ptr])
                                } else {
                                    None
                                };
                                match k_rej {
                                    Some(kr) if dec_scalar(c_prev, kr, mode_code) == pi => {}
                                    _ => {
                                        valid_reject = false;
                                        break;
                                    }
                                }
                            }
                            if !valid_reject {
                                continue;
                            }
                        }

                        let step_sc = lm_step_score(
                            entry.ctx_len,
                            entry.c0,
                            entry.c1,
                            pi,
                            lm_order,
                            &u_arr,
                            &b_tbl,
                            tt_ref,
                        );
                        let new_sc =
                            entry.score + step_sc + if s > 0 { (s as f64) * skip_penalty } else { 0.0 };
                        let (n_len, n_c0, n_c1) =
                            advance_ctx(ctx_target_len, entry.ctx_len, entry.c1, pi);
                        let state_k = if periodic { cand_ptr % k_len } else { cand_ptr };
                        let ctx_key = pack_ctx(n_len, n_c0, n_c1);
                        let map_key = (state_k, ctx_key);

                        match next_map.get_mut(&map_key) {
                            Some(existing) => {
                                if new_sc > existing.score {
                                    let node_id = nodes.len() as i32;
                                    nodes.push(SkipNode {
                                        plain_sym: pi,
                                        skip_used: s as u16,
                                        parent: entry.node_id,
                                    });
                                    *existing = BeamEntry {
                                        score: new_sc,
                                        real_ptr: cand_ptr,
                                        node_id,
                                        ctx_len: n_len,
                                        c0: n_c0,
                                        c1: n_c1,
                                    };
                                }
                            }
                            None => {
                                let node_id = nodes.len() as i32;
                                nodes.push(SkipNode {
                                    plain_sym: pi,
                                    skip_used: s as u16,
                                    parent: entry.node_id,
                                });
                                next_map.insert(
                                    map_key,
                                    BeamEntry {
                                        score: new_sc,
                                        real_ptr: cand_ptr,
                                        node_id,
                                        ctx_len: n_len,
                                        c0: n_c0,
                                        c1: n_c1,
                                    },
                                );
                            }
                        }
                    }
                }

                beam.clear();
                beam.extend(next_map.values().copied());
                if beam.len() > beam_width {
                    beam.select_nth_unstable_by(beam_width - 1, |a, b| {
                        b.score.total_cmp(&a.score)
                    });
                    beam.truncate(beam_width);
                }
            }
        });

        if beam.is_empty() {
            break;
        }
        pos = chunk_end;
    }

    if beam.is_empty() {
        return Ok((c_list, Vec::new(), 0, -999.0, cancelled));
    }

    let best = beam
        .iter()
        .max_by(|a, b| a.score.total_cmp(&b.score))
        .expect("beam non-empty");

    let mut dec: Vec<u8> = Vec::with_capacity(n);
    let mut skips: Vec<u16> = Vec::with_capacity(n);
    let mut cur = best.node_id;
    while cur != -1 {
        let nd = nodes[cur as usize];
        dec.push(nd.plain_sym);
        skips.push(nd.skip_used);
        cur = nd.parent;
    }
    dec.reverse();
    skips.reverse();

    let total_skips: usize = skips.iter().map(|&s| s as usize).sum();
    let norm_score = best.score / (dec.len().max(1) as f64);

    Ok((dec, skips, total_skips, norm_score, cancelled))
}
