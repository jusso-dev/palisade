//! Best-effort local mirror. Only this thread calls the optional sink.

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::thread;

use tokio::sync::mpsc as queue;

use super::file_sink::LocalEventSink;
use super::segment::MAX_PAYLOAD;
use super::subsystem::TICK;

// At most 64 MiB queued plus one record being written, even for maximal events.
const SLOTS: usize = 64;

enum Message {
    Write(Arc<dyn LocalEventSink>, Box<[u8]>),
    Flush,
}

pub(super) struct Mirror {
    tx: Option<queue::Sender<Message>>,
    done: mpsc::Receiver<()>,
    abandon: Arc<AtomicBool>,
}

impl Mirror {
    pub(super) fn start() -> io::Result<Self> {
        let (tx, rx) = queue::channel(SLOTS);
        let (finished, done) = mpsc::channel();
        let abandon = Arc::new(AtomicBool::new(false));
        let stop = Arc::clone(&abandon);
        thread::Builder::new()
            .name("event-mirror".into())
            .spawn(move || {
                run(rx, &stop);
                let _ = finished.send(());
            })?;
        Ok(Self {
            tx: Some(tx),
            done,
            abandon,
        })
    }

    pub(super) fn offer(&self, sink: &Arc<dyn LocalEventSink>, bytes: &[u8]) -> bool {
        if bytes.len() <= MAX_PAYLOAD
            && let Some(slot) = self.tx.as_ref().and_then(|tx| tx.try_reserve().ok())
        {
            slot.send(Message::Write(Arc::clone(sink), bytes.into()));
            return true;
        }
        false
    }

    pub(super) fn flush(&self) {
        if let Some(tx) = &self.tx {
            // A full FIFO gets another flush request next tick. A sink change
            // and channel close also flush the preceding writes on the worker.
            let _ = tx.try_send(Message::Flush);
        }
    }
}

fn flush(dirty: &mut Option<Arc<dyn LocalEventSink>>) {
    if let Some(sink) = dirty.take()
        && let Err(error) = sink.flush()
    {
        tracing::warn!(%error, "local event mirror flush failed");
        *dirty = Some(sink); // retry at the next tick while still on this sink
    }
}

fn run(mut rx: queue::Receiver<Message>, abandon: &AtomicBool) {
    let mut dirty = None;
    while let Some(msg) = rx.blocking_recv() {
        if abandon.load(Ordering::Acquire) {
            return;
        }
        match msg {
            Message::Write(sink, bytes) => {
                if dirty.as_ref().is_some_and(|old| !Arc::ptr_eq(old, &sink)) {
                    flush(&mut dirty);
                    if abandon.load(Ordering::Acquire) {
                        return;
                    }
                }
                if let Err(error) = sink.write_event(&bytes) {
                    tracing::warn!(%error, "local event mirror write failed");
                }
                dirty = Some(sink);
            }
            Message::Flush => flush(&mut dirty),
        }
    }
    if !abandon.load(Ordering::Acquire) {
        flush(&mut dirty);
    }
}

impl Drop for Mirror {
    fn drop(&mut self) {
        drop(self.tx.take());
        if self.done.recv_timeout(TICK) == Err(mpsc::RecvTimeoutError::Timeout) {
            // Synchronous OS writes cannot be interrupted. Retire the worker
            // when it returns, without waiting on it during service stop.
            self.abandon.store(true, Ordering::Release);
            tracing::warn!("local event mirror did not drain before shutdown deadline");
        }
    }
}
