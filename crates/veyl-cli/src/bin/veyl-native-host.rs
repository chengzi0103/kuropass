use std::env;
use std::path::PathBuf;

fn main() {
    let db = env::var_os("VEYL_DB")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    if let Err(e) = veyl_cli::native_host::run_stdio_host(db) {
        eprintln!("veyl-native-host fatal error: {e}");
        std::process::exit(1);
    }
}
