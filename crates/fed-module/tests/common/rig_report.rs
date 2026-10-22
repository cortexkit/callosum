//! Post-mortem text for a daemon rig whose test failed.
//!
//! The rig directory survives a failing test, but on a disposable build
//! server it is deleted with the job, so the logs inside it are never read.
//! This report copies the useful part of them into the test's own output:
//! the tail of every log file under the rig (callosum's fleet log, the
//! daemon's `subc` log, each module's captured stderr, and the daemon
//! process's own stderr), a listing of the rig's live processes, and the
//! host's CPU load. Every part is bounded so a runaway log cannot flood the
//! job output.

use std::{
    fmt::Write as _,
    io::{Read, Seek, SeekFrom},
    path::{Path, PathBuf},
};

/// The daemon process's stderr, redirected into the rig so the report can
/// carry it. The daemon writes its routine log to `subc.<date>.log`; stderr
/// only carries the reports that cannot go there (a logging failure, a panic).
pub(crate) const DAEMON_STDERR_FILE: &str = "subc-core.stderr";

/// Lines kept from a fleet log: callosum's or the daemon's dated segment.
const FLEET_LOG_LINES: usize = 200;
/// Lines kept from a captured stderr file or any other log.
const OTHER_LOG_LINES: usize = 100;
/// Bytes read from the end of one file before splitting it into lines.
const TAIL_READ_BYTES: u64 = 256 * 1024;
/// Characters kept from one line.
const LINE_CHARS: usize = 1000;
/// Log files reported per rig; the rest are only counted.
const MAX_FILES: usize = 12;
/// Process rows reported per rig.
const MAX_PROCESSES: usize = 50;
/// Upper bound on the whole report.
const REPORT_BYTES: usize = 512 * 1024;

/// One `ps` row per process in the rig's process group, or descended from the
/// daemon. Taken while the processes still run, before teardown signals them.
///
/// `WCHAN` names the kernel function a sleeping process waits in. For a
/// process in state `D` (uninterruptible disk wait) it tells an fsync stall
/// from a page fault on its executable.
pub(crate) fn process_listing(daemon_pid: u32) -> String {
    // procps cuts WCHAN to six characters unless given a width; BSD ps
    // takes no width suffix.
    let columns = if cfg!(target_os = "linux") {
        "pid=,ppid=,pgid=,stat=,etime=,time=,wchan:32=,args="
    } else {
        "pid=,ppid=,pgid=,stat=,etime=,time=,wchan=,args="
    };
    let output = std::process::Command::new("ps")
        .args(["-eo", columns])
        .output();
    let output = match output {
        Ok(output) => String::from_utf8_lossy(&output.stdout).into_owned(),
        Err(error) => return format!("ps failed: {error}\n"),
    };
    let rows: Vec<(u32, u32, u32, &str)> = output
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let pid = fields.next()?.parse().ok()?;
            let ppid = fields.next()?.parse().ok()?;
            let pgid = fields.next()?.parse().ok()?;
            Some((pid, ppid, pgid, line.trim()))
        })
        .collect();
    // A module the daemon moved into its own process group is still found
    // through its parent chain.
    let mut members: Vec<u32> = vec![daemon_pid];
    loop {
        let before = members.len();
        for (pid, ppid, pgid, _) in &rows {
            if !members.contains(pid) && (*pgid == daemon_pid || members.contains(ppid)) {
                members.push(*pid);
            }
        }
        if members.len() == before {
            break;
        }
    }
    let mut listing = String::from("PID PPID PGID STAT ELAPSED CPU WCHAN COMMAND\n");
    let mut shown = 0;
    for (pid, _, _, line) in &rows {
        if members.contains(pid) {
            if shown == MAX_PROCESSES {
                let _ = writeln!(listing, "... more processes not shown");
                break;
            }
            let _ = writeln!(listing, "{}", clip(line));
            shown += 1;
        }
    }
    if shown == 0 {
        let _ = writeln!(listing, "(no live process for daemon pid {daemon_pid})");
    }
    listing
}

/// The full post-mortem for `rig`. `processes` is the listing taken before
/// teardown, if the daemon was still running then.
pub(crate) fn failure_report(rig: &Path, processes: Option<&str>) -> String {
    let mut report = String::new();
    let _ = writeln!(
        report,
        "==== rig post-mortem: {} (report taken at unix {:.3}s) ====",
        rig.display(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs_f64()
    );
    let _ = writeln!(report, "---- host load ----");
    let _ = writeln!(
        report,
        "cpus: {}",
        std::thread::available_parallelism().map_or(0, usize::from)
    );
    for path in ["/proc/loadavg", "/proc/pressure/cpu", "/proc/pressure/io"] {
        if let Ok(text) = std::fs::read_to_string(path) {
            for line in text.lines().take(4) {
                let _ = writeln!(report, "{path}: {}", clip(line));
            }
        }
    }
    let _ = writeln!(report, "---- rig processes before teardown ----");
    report.push_str(processes.unwrap_or("(daemon had already exited)\n"));

    let mut logs = Vec::new();
    collect_logs(rig, 0, &mut logs);
    logs.sort_by_key(|path| (log_rank(path), path.clone()));
    if logs.is_empty() {
        let _ = writeln!(report, "---- no log files under the rig ----");
    }
    for path in logs.iter().take(MAX_FILES) {
        let lines = if log_rank(path) < 2 {
            FLEET_LOG_LINES
        } else {
            OTHER_LOG_LINES
        };
        let size = std::fs::metadata(path).map_or(0, |meta| meta.len());
        let shown = path.strip_prefix(rig).unwrap_or(path);
        let _ = writeln!(
            report,
            "---- {} ({size} bytes, last {lines} lines) ----",
            shown.display()
        );
        match tail_lines(path, lines) {
            Ok(tail) => {
                for line in tail {
                    let _ = writeln!(report, "{}", clip(&line));
                }
            }
            Err(error) => {
                let _ = writeln!(report, "(unreadable: {error})");
            }
        }
        if report.len() > REPORT_BYTES {
            break;
        }
    }
    if logs.len() > MAX_FILES {
        let _ = writeln!(
            report,
            "---- {} more log files not shown ----",
            logs.len() - MAX_FILES
        );
    }
    if report.len() > REPORT_BYTES {
        let mut cut = REPORT_BYTES;
        while !report.is_char_boundary(cut) {
            cut -= 1;
        }
        report.truncate(cut);
        report.push_str("\n... report truncated\n");
    }
    let _ = writeln!(report, "==== end of rig post-mortem ====");
    report
}

/// Lower ranks print first: callosum's fleet log, then the daemon's, then
/// captured stderr and anything else.
fn log_rank(path: &Path) -> u8 {
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default();
    if name.contains("stderr") {
        2
    } else if name.starts_with("callosum.") {
        0
    } else if name.starts_with("subc.") {
        1
    } else {
        3
    }
}

fn collect_logs(dir: &Path, depth: usize, logs: &mut Vec<PathBuf>) {
    // The deepest log under a rig is data/cortexkit/run/logs/<file>.
    if depth > 6 {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        if kind.is_dir() {
            collect_logs(&path, depth + 1, logs);
        } else if kind.is_file() {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if name.ends_with(".log") || name == DAEMON_STDERR_FILE {
                logs.push(path);
            }
        }
    }
}

/// The last `count` lines of `path`, read from at most its last
/// `TAIL_READ_BYTES`.
fn tail_lines(path: &Path, count: usize) -> std::io::Result<Vec<String>> {
    let mut file = std::fs::File::open(path)?;
    let len = file.metadata()?.len();
    let start = len.saturating_sub(TAIL_READ_BYTES);
    file.seek(SeekFrom::Start(start))?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    let text = String::from_utf8_lossy(&bytes);
    let mut lines: Vec<&str> = text.lines().collect();
    if start > 0 && !lines.is_empty() {
        // The read began mid-line.
        lines.remove(0);
    }
    let skip = lines.len().saturating_sub(count);
    Ok(lines[skip..]
        .iter()
        .map(|line| (*line).to_string())
        .collect())
}

fn clip(line: &str) -> String {
    if line.chars().count() <= LINE_CHARS {
        line.to_string()
    } else {
        let kept: String = line.chars().take(LINE_CHARS).collect();
        format!("{kept} ... [line cut]")
    }
}
