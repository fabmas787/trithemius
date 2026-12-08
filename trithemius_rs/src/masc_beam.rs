use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use rayon::prelude::*;

use crate::ngram_lm::RustNgramLM;

const M: usize = 29;

#[derive(Clone, Copy)]
struct BeamState {
    f_bound: f64,
    g_score: f64,
    used_mask: u32,
    assign: [u8; M],
}

fn is_cancelled(py: Python<'_>, cancel_event: &Option<PyObject>) -> PyResult<bool> {
    if let Some(ev) = cancel_event {
        let res = ev.call_method0(py, "is_set")?;
        return res.is_truthy(py);
    }
    Ok(false)
}

#[inline]
fn eval_2opt_score(
    inv_map: &[u8; M],
    active_syms: &[u8],
    c_counts: &[usize; M],
    nz_pairs: &[(u8, u8, f64)],
    u_logp: &[f64; M],
    b_logp: &[f64],
    inv_n: f64,
    inv_nm1: f64,
) -> f64 {
    let mut u_sum = 0.0_f64;
    for &ca in active_syms {
        let cnt = c_counts[ca as usize];
        if cnt > 0 {
            u_sum += (cnt as f64) * u_logp[inv_map[ca as usize] as usize];
        }
    }
    let mut b_sum = 0.0_f64;
    for &(ca, cb, w) in nz_pairs {
        let pa = inv_map[ca as usize] as usize;
        let pb = inv_map[cb as usize] as usize;
        b_sum += w * b_logp[pa * M + pb];
    }
    0.35 * (u_sum * inv_n) + 0.65 * (b_sum * inv_nm1)
}

pub type MascCandidateTuple = (Vec<u8>, Vec<(u8, u8)>, f64);

#[pyfunction]
#[pyo3(signature = (seq, sym_order, c_vowels_mask, u_logp, b_logp, beam_width, early_abort, lm=None, cancel_event=None))]
pub fn rust_solve_masc_beam_search(
    py: Python<'_>,
    seq: Vec<u8>,
    sym_order: Vec<u8>,
    c_vowels_mask: u32,
    u_logp: Vec<f64>,
    b_logp: Vec<f64>,
    beam_width: usize,
    early_abort: bool,
    lm: Option<PyRef<'_, RustNgramLM>>,
    cancel_event: Option<PyObject>,
) -> PyResult<(bool, Vec<MascCandidateTuple>)> {
    if u_logp.len() != M {
        return Err(PyValueError::new_err(format!(
            "u_logp must have length {M}, got {}",
            u_logp.len()
        )));
    }
    if b_logp.len() != M * M {
        return Err(PyValueError::new_err(format!(
            "b_logp must have length {}, got {}",
            M * M,
            b_logp.len()
        )));
    }
    let n = seq.len();
    let n_syms = sym_order.len();
    if n < 6 || n_syms == 0 || n_syms > M || beam_width == 0 {
        return Ok((false, Vec::new()));
    }

    let mut u_arr = [0.0_f64; M];
    u_arr.copy_from_slice(&u_logp);

    let seq_mod: Vec<u8> = seq.iter().map(|&x| x % (M as u8)).collect();
    let sym_order_mod: Vec<u8> = sym_order.iter().map(|&x| x % (M as u8)).collect();

    let mut rank_of = [255u8; M];
    for (r, &s) in sym_order_mod.iter().enumerate() {
        let su = s as usize;
        if rank_of[su] != 255 {
            return Err(PyValueError::new_err(format!(
                "duplicate symbol {s} in sym_order"
            )));
        }
        rank_of[su] = r as u8;
    }

    let mut c_counts = [0usize; M];
    for &c in &seq_mod {
        let cu = c as usize;
        if rank_of[cu] == 255 {
            return Err(PyValueError::new_err(format!(
                "symbol {c} in seq is missing from sym_order"
            )));
        }
        c_counts[cu] += 1;
    }

    let mut pair_counts = [0usize; M * M];
    for i in 0..(n - 1) {
        let ca = seq_mod[i] as usize;
        let cb = seq_mod[i + 1] as usize;
        pair_counts[ca * M + cb] += 1;
    }

    let mut self_loops = [0usize; M];
    let mut closed_pairs: Vec<Vec<(usize, bool, usize)>> = vec![Vec::new(); n_syms];
    let mut nz_pairs: Vec<(u8, u8, f64)> = Vec::new();
    for ca in 0..M {
        for cb in 0..M {
            let w = pair_counts[ca * M + cb];
            if w == 0 {
                continue;
            }
            nz_pairs.push((ca as u8, cb as u8, w as f64));
            let ra = rank_of[ca] as usize;
            let rb = rank_of[cb] as usize;
            if ra == rb {
                self_loops[ra] += w;
            } else if ra > rb {
                closed_pairs[ra].push((rb, false, w));
            } else {
                closed_pairs[rb].push((ra, true, w));
            }
        }
    }

    let mut p_order_desc: Vec<u8> = (0..M as u8).collect();
    p_order_desc.sort_by(|&a, &b| {
        u_arr[b as usize]
            .total_cmp(&u_arr[a as usize])
            .then_with(|| a.cmp(&b))
    });

    let max_uni = u_arr.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    let max_b = b_logp.iter().copied().fold(f64::NEG_INFINITY, f64::max);

    let total_bigrams = n.saturating_sub(1);
    let mut beam: Vec<BeamState> = vec![BeamState {
        f_bound: (n as f64) * max_uni + (total_bigrams as f64) * max_b,
        g_score: 0.0,
        used_mask: 0,
        assign: [0u8; M],
    }];

    let mut cancelled = false;
    let mut cov_uni: usize = 0;
    let mut cov_bi: usize = 0;
    let mut completed_steps: usize = 0;

    for t in 0..n_syms {
        if is_cancelled(py, &cancel_event)? {
            cancelled = true;
            break;
        }

        let c_sym = sym_order_mod[t] as usize;
        let cnt_t = c_counts[c_sym];
        cov_uni += cnt_t;
        let n_self = self_loops[t];
        let edges_t = &closed_pairs[t];
        cov_bi += n_self + edges_t.iter().map(|e| e.2).sum::<usize>();

        let rem_uni = n.saturating_sub(cov_uni);
        let rem_bi = total_bigrams.saturating_sub(cov_bi);
        let h_rest = 0.25 * (rem_uni as f64) * max_uni + 0.75 * (rem_bi as f64) * max_b;
        let vc_bonus = if (c_vowels_mask & (1u32 << c_sym)) != 0 {
            0.15
        } else {
            0.0
        };

        let next_beam = py.allow_threads(|| {
            let expand_one = |st: &BeamState, out: &mut Vec<BeamState>| {
                for &p_cand in &p_order_desc {
                    let p_bit = 1u32 << p_cand;
                    if (st.used_mask & p_bit) != 0 {
                        continue;
                    }
                    let pu = p_cand as usize;
                    let step_u = (cnt_t as f64) * u_arr[pu];
                    let mut step_b = (n_self as f64) * b_logp[pu * M + pu];
                    for &(r_other, is_left_new, w) in edges_t {
                        let p_other = st.assign[r_other] as usize;
                        let b_val = if is_left_new {
                            b_logp[pu * M + p_other]
                        } else {
                            b_logp[p_other * M + pu]
                        };
                        step_b += (w as f64) * b_val;
                    }
                    let vowel_bon = if pu == 3 || pu == 10 || pu == 18 || pu == 24 {
                        vc_bonus
                    } else {
                        0.0
                    };
                    let g_new = st.g_score + 0.25 * step_u + 0.75 * step_b + vowel_bon;
                    let f_new = g_new + h_rest;
                    let mut next_assign = st.assign;
                    next_assign[t] = p_cand;
                    out.push(BeamState {
                        f_bound: f_new,
                        g_score: g_new,
                        used_mask: st.used_mask | p_bit,
                        assign: next_assign,
                    });
                }
            };

            let mut next_beam: Vec<BeamState> = if beam.len() >= 64 {
                beam.par_iter()
                    .map(|st| {
                        let mut local = Vec::with_capacity(M);
                        expand_one(st, &mut local);
                        local
                    })
                    .flatten()
                    .collect()
            } else {
                let mut local = Vec::with_capacity(beam.len() * M);
                for st in &beam {
                    expand_one(st, &mut local);
                }
                local
            };

            if next_beam.len() > beam_width {
                let prefix_len = if early_abort {
                    (beam_width * 2).min(next_beam.len())
                } else {
                    beam_width
                };
                if prefix_len < next_beam.len() {
                    next_beam.select_nth_unstable_by(prefix_len - 1, |a, b| {
                        b.f_bound.total_cmp(&a.f_bound)
                    });
                    next_beam.truncate(prefix_len);
                }
                next_beam.sort_by(|a, b| b.f_bound.total_cmp(&a.f_bound));
                if early_abort && !next_beam.is_empty() {
                    let top_bound = next_beam[0].f_bound;
                    let cutoff = top_bound - (12.0_f64).max(0.20 * top_bound.abs());
                    let keep_cnt = next_beam
                        .iter()
                        .take(beam_width)
                        .filter(|st| st.f_bound >= cutoff)
                        .count();
                    if keep_cnt > 0 {
                        next_beam.truncate(keep_cnt);
                    } else {
                        next_beam.truncate(beam_width);
                    }
                } else {
                    next_beam.truncate(beam_width);
                }
            } else {
                next_beam.sort_by(|a, b| b.f_bound.total_cmp(&a.f_bound));
            }
            next_beam
        });

        beam = next_beam;
        completed_steps += 1;
    }

    if beam.is_empty() || completed_steps < n_syms {
        let mut partial_map = [0u8; M];
        for i in 0..M {
            partial_map[i] = i as u8;
        }
        let mut pairs = Vec::with_capacity(completed_steps);
        if let Some(top) = beam.first() {
            for t_idx in 0..completed_steps {
                let c = sym_order_mod[t_idx];
                let p = top.assign[t_idx];
                partial_map[c as usize] = p;
                pairs.push((c, p));
            }
        }
        let dec: Vec<u8> = seq_mod.iter().map(|&c| partial_map[c as usize]).collect();
        return Ok((cancelled, vec![(dec, pairs, -999.0)]));
    }

    let lm_ref = lm.as_deref();
    let inv_n = 1.0 / (n as f64);
    let inv_nm1 = 1.0 / ((n - 1) as f64);
    let top_k = beam.len().min(16);

    let candidates = py.allow_threads(|| {
        let mut out: Vec<MascCandidateTuple> = Vec::with_capacity(top_k);
        for st in &beam[..top_k] {
            let mut inv_map = [0u8; M];
            for i in 0..M {
                inv_map[i] = i as u8;
            }
            for (t_idx, &c) in sym_order_mod.iter().enumerate() {
                inv_map[c as usize] = st.assign[t_idx];
            }

            let mut unused_p: Vec<u8> = (0..M as u8)
                .filter(|&p| (st.used_mask & (1u32 << p)) == 0)
                .collect();

            let mut base_sc = eval_2opt_score(
                &inv_map,
                &sym_order_mod,
                &c_counts,
                &nz_pairs,
                &u_arr,
                &b_logp,
                inv_n,
                inv_nm1,
            );

            let mut improved = true;
            let mut iters = 0;
            while improved && iters < 3 {
                improved = false;
                iters += 1;
                for i_pos in 0..n_syms {
                    let ca = sym_order_mod[i_pos] as usize;
                    let mut pa = inv_map[ca];

                    for j_pos in (i_pos + 1)..n_syms {
                        let cb = sym_order_mod[j_pos] as usize;
                        let pb = inv_map[cb];
                        inv_map[ca] = pb;
                        inv_map[cb] = pa;
                        let sc_t = eval_2opt_score(
                            &inv_map,
                            &sym_order_mod,
                            &c_counts,
                            &nz_pairs,
                            &u_arr,
                            &b_logp,
                            inv_n,
                            inv_nm1,
                        );
                        if sc_t > base_sc + 1e-6 {
                            pa = pb;
                            base_sc = sc_t;
                            improved = true;
                        } else {
                            inv_map[ca] = pa;
                            inv_map[cb] = pb;
                        }
                    }

                    for u_i in 0..unused_p.len() {
                        let pu = unused_p[u_i];
                        inv_map[ca] = pu;
                        let sc_t = eval_2opt_score(
                            &inv_map,
                            &sym_order_mod,
                            &c_counts,
                            &nz_pairs,
                            &u_arr,
                            &b_logp,
                            inv_n,
                            inv_nm1,
                        );
                        if sc_t > base_sc + 1e-6 {
                            unused_p[u_i] = pa;
                            pa = pu;
                            base_sc = sc_t;
                            improved = true;
                        } else {
                            inv_map[ca] = pa;
                        }
                    }
                }
            }

            let dec_list: Vec<u8> = seq_mod.iter().map(|&c| inv_map[c as usize]).collect();
            let lm_sc = match lm_ref {
                Some(m) => m.score_slice(&dec_list),
                None => 0.0,
            };
            let pairs: Vec<(u8, u8)> = sym_order_mod
                .iter()
                .map(|&c| (c, inv_map[c as usize]))
                .collect();
            out.push((dec_list, pairs, lm_sc));
        }
        out
    });

    Ok((cancelled, candidates))
}
