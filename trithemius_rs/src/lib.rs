mod masc_beam;
mod ngram_lm;
mod skip_beam;
mod viterbi_fskip;

use pyo3::prelude::*;

use masc_beam::rust_solve_masc_beam_search;
use ngram_lm::RustNgramLM;
use skip_beam::rust_decode_skip_aware_beam;
use viterbi_fskip::rust_viterbi_f_skip_decode;

#[pyfunction]
fn abi_version() -> u32 {
    1
}

#[pymodule]
fn trithemius_rs(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(abi_version, m)?)?;
    m.add_class::<RustNgramLM>()?;
    m.add_function(wrap_pyfunction!(rust_solve_masc_beam_search, m)?)?;
    m.add_function(wrap_pyfunction!(rust_decode_skip_aware_beam, m)?)?;
    m.add_function(wrap_pyfunction!(rust_viterbi_f_skip_decode, m)?)?;
    Ok(())
}
