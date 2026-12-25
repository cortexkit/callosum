//! A program without this information builds and runs as before, so nobody would
//! notice if the build script stopped adding it.

use cortexkit_windows_program_info::{check_program, module_name, Program};

#[test]
fn windows_shows_the_programs_name_version_and_icon() {
    check_program(
        env!("CARGO_BIN_EXE_ck-callosum").as_ref(),
        &Program {
            file: "ck-callosum",
            description: module_name("callosum"),
            version: env!("CARGO_PKG_VERSION"),
        },
    )
    .unwrap_or_else(|wrong| panic!("{wrong}"));
}
