//! The consumer of the instrumentation hook of the tests: it keeps each event of the process in
//! its order. Nextest runs each test in a process of its own, so each test installs it once.

use std::sync::Mutex;

use rsnetwork::hook::{self, ConnectionId, Event, Hook};

/// The events so far, in a list with room for each event of a test, so a record allocates
/// nothing.
struct Recorder(Mutex<Vec<Event>>);

impl Hook for Recorder {
    fn event(&self, event: Event) {
        self.0.lock().unwrap().push(event);
    }
}

static RECORDER: Recorder = Recorder(Mutex::new(Vec::new()));

/// Installs the recorder.
pub(crate) fn record() {
    RECORDER.0.lock().unwrap().reserve(4096);
    hook::install(&RECORDER).unwrap();
}

/// The events of `connection` so far.
pub(crate) fn of(connection: ConnectionId) -> Vec<Event> {
    let events = RECORDER.0.lock().unwrap();
    events
        .iter()
        .copied()
        .filter(|event| self::connection(event) == connection)
        .collect()
}

/// Each event so far.
pub(crate) fn all() -> Vec<Event> {
    RECORDER.0.lock().unwrap().clone()
}

/// The connection of `event`.
pub(crate) fn connection(event: &Event) -> ConnectionId {
    match *event {
        Event::Established { connection }
        | Event::Selected { connection, .. }
        | Event::Closed { connection }
        | Event::Opened { connection, .. }
        | Event::Head { connection, .. }
        | Event::Reset { connection, .. }
        | Event::Ended { connection, .. }
        | Event::Blocked { connection, .. }
        | Event::Unblocked { connection, .. } => connection,
        _ => panic!("an event that the tests do not know: {event:?}"),
    }
}
