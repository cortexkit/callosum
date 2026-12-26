//! The update that people get: the last public version has signed the computer in, paired a
//! phone and written its store and settings. Then this version starts over them.
//!
//! `scripts/e2e-remote.sh` builds that version from its tag and names the program.

use std::path::PathBuf;

use crate::{common::ckdev_binary, first_day::first_day};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires CALLOSUM_PREVIOUS_PROGRAM and CALLOSUM_OPERATOR_TEST_DAEMON"]
async fn this_version_goes_on_where_the_last_public_one_stopped() {
    let previous = PathBuf::from(
        std::env::var_os("CALLOSUM_PREVIOUS_PROGRAM")
            .expect("set CALLOSUM_PREVIOUS_PROGRAM to ck-callosum of the last public version"),
    );
    first_day(ckdev_binary(previous)).await;
}
