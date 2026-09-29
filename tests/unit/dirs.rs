//! XDG locations (spec 001, Req 13): whatever the environment, each one ends
//! in `sluis`. (The environment itself isn't changed here: that's global to
//! the test process; the integration tests sandbox it per child.)

use sluis_core::dirs;

#[test]
fn every_directory_is_a_sluis_directory() {
    for dir in [
        dirs::config_dir(),
        dirs::store_dir(),
        dirs::state_dir(),
        dirs::credentials_dir(),
    ] {
        // `HOME` is set wherever the tests run.
        assert!(dir.is_some_and(|d| d.ends_with("sluis")));
    }
}

#[test]
fn the_runtime_directory_is_sluis_or_under_the_state_directory() {
    let runtime = dirs::runtime_dir();
    assert!(runtime.is_some_and(|d| d.ends_with("sluis") || d.ends_with("sluis/run")));
}
