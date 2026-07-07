#![forbid(unsafe_code)]

fn main() -> std::process::ExitCode {
    fed_module::cli::run_from_env()
}
