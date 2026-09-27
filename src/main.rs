//! The sluis binary: the CLI and the wiring of the three layers (ADR-0006).

#![forbid(unsafe_code)]

mod cli;

#[mvl::total]
#[mvl::effect(Console)]
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    std::process::exit(cli::run(&args));
}
