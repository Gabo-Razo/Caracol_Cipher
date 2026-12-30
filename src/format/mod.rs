//! format/mod.rs - Formatos de archivo para Caracol Cipher.

pub mod snail;
pub mod bundle;

pub use snail::{open_snail, seal_snail};
pub use bundle::{pack_directory, is_directory_bundle, unpack_directory};
