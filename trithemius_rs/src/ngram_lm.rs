use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use rayon::prelude::*;
use rustc_hash::FxHashMap;

const M: usize = 29;
const M_U32: u32 = 29;
const POW29: [u32; 6] = [1, 29, 841, 24_389, 707_281, 20_511_149];

/// Packed base-29 high-order Stupid Backoff N-gram language model over GF(29).
/// Stores up to 6-grams losslessly in u32 keys (29^6 = 594,823,321 < 2^32).
#[pyclass]
pub struct RustNgramLM {
    order: usize,
    alpha: f64,
    log_alpha: f64,
    unigram_logp: [f64; M],
    max_step_logp: f64,
    ngram_counts: Vec<FxHashMap<u32, u32>>,
    ctx_totals: Vec<FxHashMap<u32, u32>>,
}

impl RustNgramLM {
    #[inline]
    pub fn step_logp_slice(&self, context: &[u8], tok: u8) -> f64 {
        let tok_u = (tok as usize) % M;
        let max_hist = (self.order - 1).min(context.len());
        if max_hist == 0 {
            return self.unigram_logp[tok_u];
        }

        let start = context.len() - max_hist;
        let mut ctx_key: u32 = 0;
        for &c in &context[start..] {
            ctx_key = ctx_key * M_U32 + ((c as u32) % M_U32);
        }

        let mut penalty = 0.0_f64;
        for k in (1..=max_hist).rev() {
            let full_key = ctx_key * M_U32 + (tok_u as u32);
            if let Some(&full_cnt) = self.ngram_counts[k].get(&full_key) {
                if full_cnt > 0 {
                    if let Some(&denom) = self.ctx_totals[k].get(&ctx_key) {
                        if denom > 0 {
                            return penalty + ((full_cnt as f64) / (denom as f64)).ln();
                        }
                    }
                }
            }
            penalty += self.log_alpha;
            if k > 1 {
                ctx_key %= POW29[k - 1];
            }
        }
        penalty + self.unigram_logp[tok_u]
    }

    #[inline]
    pub fn score_slice(&self, seq: &[u8]) -> f64 {
        let n = seq.len();
        if n == 0 {
            return -999.0;
        }
        let max_h = self.order - 1;
        let mut total = 0.0_f64;
        for (i, &tok) in seq.iter().enumerate() {
            let start = i.saturating_sub(max_h);
            total += self.step_logp_slice(&seq[start..i], tok);
        }
        total / (n as f64)
    }
}

#[pymethods]
impl RustNgramLM {
    #[staticmethod]
    pub fn train(
        py: Python<'_>,
        weighted_seqs: Vec<(Vec<u8>, u32)>,
        order: usize,
        alpha: f64,
        base_unigram_logp: Vec<f64>,
    ) -> PyResult<Self> {
        if base_unigram_logp.len() != M {
            return Err(PyValueError::new_err(format!(
                "base_unigram_logp must have length {M}, got {}",
                base_unigram_logp.len()
            )));
        }
        if !(alpha > 0.0 && alpha.is_finite()) {
            return Err(PyValueError::new_err("alpha must be positive finite"));
        }

        let eff_order = order.clamp(2, 6);
        let log_alpha = alpha.ln();

        let (uni_counts, ngram_counts, ctx_totals) = py.allow_threads(move || {
            let mut uni_counts = [0.5_f64; M];
            let mut ngram_counts: Vec<FxHashMap<u32, u32>> =
                (0..eff_order).map(|_| FxHashMap::default()).collect();
            let mut ctx_totals: Vec<FxHashMap<u32, u32>> =
                (0..eff_order).map(|_| FxHashMap::default()).collect();

            for (seq, weight) in &weighted_seqs {
                let w = *weight;
                if w == 0 {
                    continue;
                }
                let w_f = w as f64;
                for &tok in seq {
                    uni_counts[(tok as usize) % M] += w_f;
                }
                let n = seq.len();
                for k in 1..eff_order {
                    if n <= k {
                        continue;
                    }
                    let gram_map = &mut ngram_counts[k];
                    let tot_map = &mut ctx_totals[k];
                    // Rolling base-29 Horner window of length k+1 and context length k.
                    let mod_ctx = POW29[k - 1];
                    let mut ctx_key: u32 = 0;
                    for &c in &seq[..k] {
                        ctx_key = ctx_key * M_U32 + ((c as u32) % M_U32);
                    }
                    for i in k..n {
                        let tok = (seq[i] as u32) % M_U32;
                        let gram_key = ctx_key * M_U32 + tok;
                        let g_entry = gram_map.entry(gram_key).or_insert(0);
                        *g_entry = g_entry.saturating_add(w);
                        let t_entry = tot_map.entry(ctx_key).or_insert(0);
                        *t_entry = t_entry.saturating_add(w);
                        if k == 1 {
                            ctx_key = tok;
                        } else {
                            ctx_key = (ctx_key % mod_ctx) * M_U32 + tok;
                        }
                    }
                }
            }

            // Mirror Python's >250k memory cap for order >= 5 tables (k >= 4).
            for k in 4..eff_order {
                if ngram_counts[k].len() > 250_000 {
                    ngram_counts[k].retain(|_, c| *c >= 2);
                    let mut tots: FxHashMap<u32, u32> = FxHashMap::default();
                    for (&g, &c) in &ngram_counts[k] {
                        let ctx = g / M_U32;
                        let t_entry = tots.entry(ctx).or_insert(0);
                        *t_entry = t_entry.saturating_add(c);
                    }
                    ctx_totals[k] = tots;
                }
            }

            (uni_counts, ngram_counts, ctx_totals)
        });

        let uni_tot: f64 = uni_counts.iter().sum();
        let mut unigram_logp = [0.0_f64; M];
        let mut max_step = f64::NEG_INFINITY;
        for i in 0..M {
            let val = 0.5 * (uni_counts[i] / uni_tot).ln() + 0.5 * base_unigram_logp[i];
            unigram_logp[i] = val;
            if val > max_step {
                max_step = val;
            }
        }

        Ok(Self {
            order: eff_order,
            alpha,
            log_alpha,
            unigram_logp,
            max_step_logp: max_step,
            ngram_counts,
            ctx_totals,
        })
    }

    #[getter]
    pub fn order(&self) -> usize {
        self.order
    }

    #[getter]
    pub fn alpha(&self) -> f64 {
        self.alpha
    }

    #[getter]
    pub fn max_step_logp(&self) -> f64 {
        self.max_step_logp
    }

    #[getter]
    pub fn unigram_logp(&self) -> Vec<f64> {
        self.unigram_logp.to_vec()
    }

    pub fn step_logp(&self, context: Vec<u8>, tok: u8) -> f64 {
        self.step_logp_slice(&context, tok)
    }

    pub fn score_sequence(&self, indices: Vec<u8>) -> f64 {
        self.score_slice(&indices)
    }

    pub fn score_batch_par(&self, py: Python<'_>, seqs: Vec<Vec<u8>>) -> Vec<f64> {
        py.allow_threads(|| seqs.par_iter().map(|s| self.score_slice(s)).collect())
    }
}
