//! Read-only GNOME font change subscriptions through the system GSettings CLI.
use crate::{
    error::{FontError, Result},
    gnome::{SystemGsettings, INTERFACE_SCHEMA, WM_SCHEMA},
};
use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::thread::{self, JoinHandle};

const INTERFACE_KEYS: &[&[u8]] = &[
    b"font-name",
    b"document-font-name",
    b"monospace-font-name",
    b"text-scaling-factor",
    b"font-antialiasing",
    b"font-hinting",
    b"font-rgba-order",
];
const WINDOW_KEYS: &[&[u8]] = &[b"titlebar-font"];
const PREFIX_LIMIT: usize = 64;

/// Watches the GNOME font keys while it is held. Dropping it stops both monitors.
pub struct GnomeFontWatch {
    changed: Arc<AtomicBool>,
    monitors: [Monitor; 2],
}

impl GnomeFontWatch {
    /// Starts subscriptions to the interface and window-manager font schemas.
    pub fn start() -> Result<Self> {
        let changed = Arc::new(AtomicBool::new(false));
        let monitors = [
            Monitor::start(INTERFACE_SCHEMA, INTERFACE_KEYS, changed.clone())?,
            Monitor::start(WM_SCHEMA, WINDOW_KEYS, changed.clone())?,
        ];
        Ok(Self { changed, monitors })
    }

    /// Returns and clears the pending change flag. Multiple changes are coalesced.
    pub fn take_changed(&self) -> bool {
        self.changed.swap(false, Ordering::Relaxed)
    }

    /// Whether both subscriptions are still receiving events.
    pub fn is_running(&self) -> bool {
        self.monitors.iter().all(|monitor| {
            monitor
                .reader
                .as_ref()
                .is_some_and(|reader| !reader.is_finished())
        })
    }
}

struct Monitor {
    child: Child,
    reader: Option<JoinHandle<()>>,
}

impl Monitor {
    fn start(
        schema: &str,
        keys: &'static [&'static [u8]],
        changed: Arc<AtomicBool>,
    ) -> Result<Self> {
        let mut child = Command::new(SystemGsettings::program())
            .args(["monitor", schema])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|error| FontError::Tool(format!("cannot monitor {schema}: {error}")))?;
        let Some(stdout) = child.stdout.take() else {
            stop(&mut child);
            return Err(FontError::Tool(format!("no stdout for {schema} monitor")));
        };
        match thread::Builder::new()
            .name("font-settings-watch".into())
            .spawn(move || read_changes(BufReader::new(stdout), keys, &changed))
        {
            Ok(reader) => Ok(Self {
                child,
                reader: Some(reader),
            }),
            Err(error) => {
                stop(&mut child);
                Err(FontError::Tool(format!(
                    "cannot read {schema} monitor: {error}"
                )))
            }
        }
    }
}

impl Drop for Monitor {
    fn drop(&mut self) {
        // Closing the writer releases the reader. Child's Drop would leave it running.
        stop(&mut self.child);
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
    }
}

fn stop(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

fn read_changes(mut input: impl BufRead, keys: &[&[u8]], changed: &AtomicBool) {
    let mut prefix = Vec::with_capacity(PREFIX_LIMIT);
    while let Ok(bytes) = input.fill_buf() {
        if bytes.is_empty() {
            break;
        }
        let newline = bytes.iter().position(|&byte| byte == b'\n');
        let end = newline.unwrap_or(bytes.len());
        prefix.extend_from_slice(&bytes[..end.min(PREFIX_LIMIT - prefix.len())]);
        if newline.is_some() {
            if let Some(colon) = prefix.iter().position(|&byte| byte == b':') {
                if keys.contains(&&prefix[..colon]) {
                    changed.store(true, Ordering::Relaxed);
                }
            }
            prefix.clear();
        }
        input.consume(end + usize::from(newline.is_some()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ignores_other_keys_and_reports_changes_after_a_long_line() {
        let changed = AtomicBool::new(false);
        let mut input = vec![b'x'; 16_384];
        input.extend_from_slice(b": 'irrelevant'\ncolor-scheme: 'default'\n");
        read_changes(
            BufReader::with_capacity(9, input.as_slice()),
            INTERFACE_KEYS,
            &changed,
        );
        assert!(!changed.load(Ordering::Relaxed));
        input.extend_from_slice(b"text-scaling-factor: 1.1799999999999999\n");
        read_changes(
            BufReader::with_capacity(9, input.as_slice()),
            INTERFACE_KEYS,
            &changed,
        );
        assert!(changed.load(Ordering::Relaxed));
    }
}
