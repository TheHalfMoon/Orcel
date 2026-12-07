//! Feasibility prototype for Windows Filtering Platform (WFP) confinement of
//! a browser lifetime's network, as designed in
//! `docs/orcel/implementation-readiness/prep/WFP_BROWSER_CONFINEMENT.md`.
//!
//! This crate is not production code. Its only module compiles on Windows
//! with the non-default `wfp-prototype` feature, no Orcel binary depends on
//! it, and its only caller is the elevated CI test
//! `tests/wfp_confinement.rs`. Without the feature the crate is empty.

#[cfg(all(windows, feature = "wfp-prototype"))]
pub mod wfp;
