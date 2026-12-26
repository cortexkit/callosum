//! Process-wide `tracing` sink for unit tests, shared by every test module
//! (and by the `ck-callosum` binary's tests) in this crate's test builds.
//!
//! A test installs the sink once and reads only what was recorded after its
//! own mark. Reads never remove lines: every test in the binary shares this
//! sink and tests run in parallel, so a reading test that cleared the log
//! would take lines another test had emitted but not yet read. Other tests'
//! lines can still appear after a mark, so assertions match on content unique
//! to the test (a peer fingerprint, a name).
//!
//! DEBUG is captured only from our own component targets (no `::` in the
//! target): dependency chatter through the `tracing` facade stays out, while
//! the DEBUG lines under test are all emitted with explicit short targets.

use std::fmt::Write;
use std::sync::{Arc, LazyLock, Mutex};

/// One captured `tracing` event: its target, severity and line. The line is
/// written as in the log file, see [`rendered_line`].
#[derive(Clone, Debug)]
pub struct TestLogRecord {
    pub target: String,
    pub level: tracing::Level,
    pub message: String,
}

/// A process-wide sink that records every event the filter keeps, so tests
/// can assert on what the control path SAYS. It is installed as the GLOBAL
/// subscriber because the lines under test may be emitted from spawned
/// tasks on other threads, which a thread-scoped subscriber would miss.
static TEST_LOG: LazyLock<Arc<Mutex<Vec<TestLogRecord>>>> = LazyLock::new(Arc::default);

struct TestLogLayer(Arc<Mutex<Vec<TestLogRecord>>>);

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for TestLogLayer {
    fn enabled(
        &self,
        metadata: &tracing::Metadata<'_>,
        _context: tracing_subscriber::layer::Context<'_, S>,
    ) -> bool {
        if metadata.is_span() || *metadata.level() <= tracing::Level::INFO {
            return true;
        }
        // Our components log with explicit short targets (`runtime`,
        // `callosum`, ...); dependency crates carry their module path
        // (`hyper::...`), which always contains `::`.
        *metadata.level() == tracing::Level::DEBUG && !metadata.target().contains("::")
    }

    fn on_event(
        &self,
        event: &tracing::Event<'_>,
        _context: tracing_subscriber::layer::Context<'_, S>,
    ) {
        let message = rendered_line(event);
        self.0.lock().unwrap().push(TestLogRecord {
            target: event.metadata().target().to_owned(),
            level: *event.metadata().level(),
            message,
        });
    }
}

/// An event as the log file shows it: the sentence, then each field as
/// ` name=value`, with quotes around a value that has a space or a quote.
///
/// Panics on a value that a public problem report would drop because it is
/// not the single lowercase word that the field's name promises. Such a value
/// is free text, which belongs in `error` or `detail`.
pub fn rendered_line(event: &tracing::Event<'_>) -> String {
    let mut line = LineVisitor::default();
    event.record(&mut line);
    // Lines of the client crate and of dependencies are not in the report.
    let ours = event
        .metadata()
        .module_path()
        .is_some_and(|path| path.starts_with("fed_") || path.starts_with("ck_callosum"));
    if let Some(value) = line.free_text.filter(|_| ours) {
        panic!(
            "the log line \"{}\" has free text in a public field: {value}",
            line.message
        );
    }
    line.message + &line.fields
}

#[derive(Default)]
struct LineVisitor {
    message: String,
    fields: String,
    free_text: Option<String>,
}

impl LineVisitor {
    fn push(&mut self, name: &str, value: &str) {
        if name == "message" {
            self.message = value.to_owned();
            return;
        }
        if cortexkit_doctor::field_kind(name) == Some(cortexkit_doctor::EvidenceKind::Code)
            && !is_code(value)
        {
            self.free_text = Some(format!("{name}={value:?}"));
        }
        if value.is_empty() || value.contains([' ', '"', '\n', '\r', ']']) {
            write!(self.fields, " {name}={value:?}").unwrap();
        } else {
            write!(self.fields, " {name}={value}").unwrap();
        }
    }
}

/// The form a problem report requires of a one-word value.
fn is_code(value: &str) -> bool {
    (1..=64).contains(&value.len())
        && value
            .bytes()
            .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'.' | b'-'))
}

impl tracing::field::Visit for LineVisitor {
    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        self.push(field.name(), value);
    }

    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        self.push(field.name(), &format!("{value:?}"));
    }
}

/// Installs the sink once and returns the current end of the shared log.
/// A test reads only what was recorded after its own mark.
pub fn install_test_logger() -> usize {
    use tracing_subscriber::layer::SubscriberExt;
    static INSTALL: std::sync::Once = std::sync::Once::new();
    // Only the first caller installs; every later caller shares the same
    // static sink, so parallel tests all capture into TEST_LOG.
    INSTALL.call_once(|| {
        let subscriber =
            tracing_subscriber::Registry::default().with(TestLogLayer(TEST_LOG.clone()));
        tracing::subscriber::set_global_default(subscriber)
            .expect("no other global subscriber in the unit-test binary");
    });
    TEST_LOG.lock().unwrap().len()
}

pub fn test_records_since(mark: usize) -> Vec<TestLogRecord> {
    TEST_LOG.lock().unwrap()[mark..].to_vec()
}

/// A second subscriber, to keep alive while a test captures the log of its
/// own thread.
///
/// While the process has only one subscriber, tracing asks just the thread
/// that reaches a log call first whether its line is wanted, and keeps that
/// answer for every thread. A test without a subscriber that reaches the call
/// first would switch the line off for the test that captures it. With a
/// second one alive, tracing asks all subscribers.
pub fn second_subscriber() -> tracing::Dispatch {
    tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default())
}

/// The log lines of one test's own thread, up to a level. Lines of tasks that
/// run on other threads need [`install_test_logger`].
pub struct CapturedLog {
    records: Arc<Mutex<Vec<TestLogRecord>>>,
    dispatch: tracing::Dispatch,
    _second: tracing::Dispatch,
}

impl CapturedLog {
    pub fn up_to(level: tracing::Level) -> Self {
        use tracing_subscriber::layer::SubscriberExt;
        let records = Arc::default();
        let subscriber = tracing_subscriber::Registry::default()
            .with(TestLogLayer(Arc::clone(&records)))
            .with(tracing_subscriber::filter::LevelFilter::from_level(level));
        Self {
            records,
            dispatch: tracing::Dispatch::new(subscriber),
            _second: second_subscriber(),
        }
    }

    /// Captures what `work` logs.
    pub fn during<T>(&self, work: impl FnOnce() -> T) -> T {
        tracing::dispatcher::with_default(&self.dispatch, work)
    }

    /// Captures what this thread logs until the guard is dropped.
    pub fn start(&self) -> tracing::subscriber::DefaultGuard {
        tracing::dispatcher::set_default(&self.dispatch)
    }

    /// The subscriber for a future that is captured with `with_subscriber`.
    pub fn dispatch(&self) -> tracing::Dispatch {
        self.dispatch.clone()
    }

    pub fn records(&self) -> Vec<TestLogRecord> {
        self.records.lock().unwrap().clone()
    }

    /// One `LEVEL target: sentence name=value` line per event.
    pub fn text(&self) -> String {
        self.records()
            .iter()
            .map(|record| format!("{} {}: {}\n", record.level, record.target, record.message))
            .collect()
    }
}

pub fn test_log_since(mark: usize) -> Vec<String> {
    test_records_since(mark)
        .into_iter()
        .map(|record| record.message)
        .collect()
}
