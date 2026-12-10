use pyo3::exceptions::{PyInterruptedError, PyTimeoutError, PyValueError};
use pyo3::prelude::*;
use rayon::prelude::*;
use std::time::{Duration, Instant};

const M: usize = 29;

const INV_F29: [u8; M] = [
    0, 1, 15, 10, 22, 6, 5, 25, 11, 13, 3, 8, 17, 9, 27, 2, 20, 12, 21, 26, 16, 18, 4, 24, 23, 7,
    19, 14, 28,
];

fn is_cancelled(py: Python<'_>, cancel_event: &Option<PyObject>) -> PyResult<bool> {
    if let Some(ev) = cancel_event {
        let res = ev.call_method0(py, "is_set")?;
        return res.is_truthy(py);
    }
    Ok(false)
}

pub fn f29_rank_pure(rows: &[Vec<u8>]) -> usize {
    if rows.is_empty() {
        return 0;
    }
    let n_cols = rows[0].len();
    if n_cols == 0 {
        return 0;
    }
    let mut mat: Vec<Vec<u8>> = rows
        .iter()
        .map(|r| r.iter().map(|&v| v % (M as u8)).collect())
        .collect();
    let n_rows = mat.len();
    let mut rank = 0usize;
    for col in 0..n_cols {
        let mut piv = None;
        for (r, row) in mat.iter().enumerate().skip(rank) {
            if row[col] != 0 {
                piv = Some(r);
                break;
            }
        }
        let Some(p) = piv else {
            continue;
        };
        if p != rank {
            mat.swap(rank, p);
        }
        let inv_p = INV_F29[mat[rank][col] as usize] as u16;
        if inv_p != 1 {
            for v in &mut mat[rank][col..n_cols] {
                *v = ((*v as u16 * inv_p) % (M as u16)) as u8;
            }
        }
        let piv_tail: Vec<u8> = mat[rank][col..n_cols].to_vec();
        for r in (rank + 1)..n_rows {
            let factor = mat[r][col] as u16;
            if factor != 0 {
                for (j, &pv) in piv_tail.iter().enumerate() {
                    let cur = mat[r][col + j] as u16;
                    let sub = (factor * (pv as u16)) % (M as u16);
                    mat[r][col + j] = ((cur + (M as u16) - sub) % (M as u16)) as u8;
                }
            }
        }
        rank += 1;
        if rank == n_rows {
            break;
        }
    }
    rank
}

#[pyfunction]
#[pyo3(signature = (rows, cancel_event=None, timeout_ms=None))]
pub fn rust_f29_rref(
    py: Python<'_>,
    rows: Vec<Vec<u8>>,
    cancel_event: Option<PyObject>,
    timeout_ms: Option<u64>,
) -> PyResult<(Vec<Vec<u8>>, usize)> {
    if rows.is_empty() {
        return Ok((Vec::new(), 0));
    }
    let n_cols = rows[0].len();
    if rows.iter().any(|r| r.len() != n_cols) {
        return Err(PyValueError::new_err("All matrix rows must have equal length"));
    }
    if n_cols == 0 {
        return Ok((vec![Vec::new(); rows.len()], 0));
    }

    let deadline = timeout_ms.map(|ms| Instant::now() + Duration::from_millis(ms));
    let n_rows = rows.len();
    let mut mat: Vec<Vec<u8>> = rows
        .into_iter()
        .map(|r| r.into_iter().map(|v| v % (M as u8)).collect())
        .collect();
    let mut rank = 0usize;

    let mut col = 0usize;
    while col < n_cols && rank < n_rows {
        if is_cancelled(py, &cancel_event)? {
            return Err(PyInterruptedError::new_err("rust_f29_rref cancelled"));
        }
        if let Some(dl) = deadline {
            if Instant::now() >= dl {
                return Err(PyTimeoutError::new_err("rust_f29_rref timed out"));
            }
        }
        let col_end = (col + 16).min(n_cols);
        let timed_out = py.allow_threads(|| {
            for c in col..col_end {
                if let Some(dl) = deadline {
                    if Instant::now() >= dl {
                        return true;
                    }
                }
                if rank >= n_rows {
                    break;
                }
                let mut piv = None;
                for (r, row) in mat.iter().enumerate().skip(rank) {
                    if row[c] != 0 {
                        piv = Some(r);
                        break;
                    }
                }
                let Some(p) = piv else {
                    continue;
                };
                if p != rank {
                    mat.swap(rank, p);
                }
                let inv_p = INV_F29[mat[rank][c] as usize] as u16;
                if inv_p != 1 {
                    for v in &mut mat[rank][c..n_cols] {
                        *v = ((*v as u16 * inv_p) % (M as u16)) as u8;
                    }
                }
                let piv_tail: Vec<u8> = mat[rank][c..n_cols].to_vec();
                for r in 0..n_rows {
                    if r == rank {
                        continue;
                    }
                    let factor = mat[r][c] as u16;
                    if factor != 0 {
                        for (j, &pv) in piv_tail.iter().enumerate() {
                            let cur = mat[r][c + j] as u16;
                            let sub = (factor * (pv as u16)) % (M as u16);
                            mat[r][c + j] = ((cur + (M as u16) - sub) % (M as u16)) as u8;
                        }
                    }
                }
                rank += 1;
            }
            false
        });
        if timed_out {
            return Err(PyTimeoutError::new_err("rust_f29_rref timed out"));
        }
        col = col_end;
    }

    Ok((mat, rank))
}

#[pyfunction]
pub fn rust_f29_batch_rank(
    py: Python<'_>,
    matrices: Vec<Vec<Vec<u8>>>,
) -> PyResult<Vec<usize>> {
    for mat in &matrices {
        if let Some(first) = mat.first() {
            let w = first.len();
            if mat.iter().any(|r| r.len() != w) {
                return Err(PyValueError::new_err("All matrix rows must have equal length"));
            }
        }
    }
    Ok(py.allow_threads(|| {
        if matrices.len() >= 16 {
            matrices.par_iter().map(|m| f29_rank_pure(m)).collect()
        } else {
            matrices.iter().map(|m| f29_rank_pure(m)).collect()
        }
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rref_pure(mut mat: Vec<Vec<u8>>) -> (Vec<Vec<u8>>, usize) {
        if mat.is_empty() {
            return (mat, 0);
        }
        let n_rows = mat.len();
        let n_cols = mat[0].len();
        for row in &mut mat {
            for v in row {
                *v %= M as u8;
            }
        }
        let mut rank = 0usize;
        for c in 0..n_cols {
            if rank >= n_rows {
                break;
            }
            let piv = (rank..n_rows).find(|&r| mat[r][c] != 0);
            let Some(p) = piv else { continue };
            mat.swap(rank, p);
            let inv_p = INV_F29[mat[rank][c] as usize] as u16;
            for v in &mut mat[rank][c..n_cols] {
                *v = ((*v as u16 * inv_p) % (M as u16)) as u8;
            }
            let piv_tail: Vec<u8> = mat[rank][c..n_cols].to_vec();
            for r in 0..n_rows {
                if r == rank {
                    continue;
                }
                let factor = mat[r][c] as u16;
                if factor != 0 {
                    for (j, &pv) in piv_tail.iter().enumerate() {
                        let cur = mat[r][c + j] as u16;
                        let sub = (factor * (pv as u16)) % (M as u16);
                        mat[r][c + j] = ((cur + (M as u16) - sub) % (M as u16)) as u8;
                    }
                }
            }
            rank += 1;
        }
        (mat, rank)
    }

    #[test]
    fn test_f29_inv_table_correctness() {
        for x in 1..29u16 {
            assert_eq!((x * (INV_F29[x as usize] as u16)) % 29, 1);
        }
    }

    #[test]
    fn test_f29_rref_and_rank_cases() {
        let full = vec![vec![3, 5, 7], vec![1, 4, 2], vec![9, 11, 13]];
        let (r_full, rk_full) = rref_pure(full.clone());
        assert_eq!(rk_full, 3);
        assert_eq!(f29_rank_pure(&full), 3);
        assert_eq!(r_full, vec![vec![1, 0, 0], vec![0, 1, 0], vec![0, 0, 1]]);

        let singular = vec![vec![1, 2, 3], vec![2, 4, 6], vec![28, 27, 26]];
        assert_eq!(f29_rank_pure(&singular), 1);

        let zero = vec![vec![0, 29, 58], vec![0, 0, 0]];
        assert_eq!(f29_rank_pure(&zero), 0);

        let rect = vec![vec![1, 2, 3, 4], vec![2, 5, 1, 0]];
        let (r_rect, rk_rect) = rref_pure(rect.clone());
        assert_eq!(rk_rect, 2);
        assert_eq!(f29_rank_pure(&rect), 2);
        assert_eq!(r_rect[0][0], 1);
        assert_eq!(r_rect[0][1], 0);
        assert_eq!(r_rect[1][1], 1);
    }
}
