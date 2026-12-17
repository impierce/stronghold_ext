// The procedure module for the es256, es256k, rs256 and ML-DSA algorithms.
#[cfg(feature = "es256")]
pub mod es256;
#[cfg(feature = "es256k")]
pub mod es256k;
#[cfg(feature = "ml-dsa")]
mod ml_dsa;
#[cfg(feature = "ml-dsa")]
pub use ml_dsa::{ml_dsa_44, ml_dsa_65, ml_dsa_87};
#[cfg(feature = "rs256")]
pub mod rs256;
