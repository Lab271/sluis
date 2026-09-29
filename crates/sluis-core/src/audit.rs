//! The standalone audit (E2b): checks of a project's locked dependencies that
//! need no sluis server. Each check is its own module; `sluis audit` (E2b-S5)
//! runs them all and prints one line per failure.

pub mod metadata;
