//! `sluis status`: this machine's certificate expiry and last renewal (#306).

use super::layers::{client_files, fail};
use super::login::enrolled;

/// Run `sluis status`; `args` follow `status`.
#[mvl::partial]
#[mvl::effect(Console, Env, Fs, Clock)]
pub fn command(args: &[String]) -> i32 {
    let mut stderr = std::io::stderr();
    if !args.is_empty() {
        return fail(&mut stderr, "sluis status", "takes no arguments", 2);
    }
    let files = match client_files(None, None, None) {
        Ok(files) => files,
        Err(e) => return fail(&mut stderr, "sluis status", &e, 1),
    };
    match enrolled(&files) {
        Some((record, _)) => {
            for line in record.describe(sluis_core::clock::now_unix()) {
                println!("{line}");
            }
            0
        }
        None => {
            println!("not enrolled (run `sluis login`)");
            0
        }
    }
}
