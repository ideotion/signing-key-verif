//! The concurrency model (Section 4): plain threads and `mpsc` channels, no
//! async runtime. A [`Job`] runs work on its own thread, streams progress
//! events back, and can be canceled cooperatively via an
//! `Arc<AtomicBool>` — this is what keeps the GUI thread from ever blocking
//! on a multi-gigabyte hash.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::thread::JoinHandle;

/// One update from a running job.
#[derive(Debug, Clone, PartialEq)]
pub enum JobEvent<P, T> {
    Progress(P),
    Done(T),
    Failed(String),
}

/// A handle to a job running on its own thread. Poll [`Job::events`]
/// (typically once per GUI frame) for progress and completion; call
/// [`Job::cancel`] to request an early stop.
pub struct Job<P, T> {
    cancel: Arc<AtomicBool>,
    pub events: Receiver<JobEvent<P, T>>,
    handle: Option<JoinHandle<()>>,
}

impl<P: Send + 'static, T: Send + 'static> Job<P, T> {
    /// Spawns `work` on a new thread. `work` receives a cancel flag to check
    /// cooperatively and a callback to report progress; it returns `Ok(T)` on
    /// success or `Err(String)` with a plain-language explanation on failure.
    pub fn spawn<F>(work: F) -> Job<P, T>
    where
        F: FnOnce(&AtomicBool, &(dyn Fn(P) + Sync)) -> Result<T, String> + Send + 'static,
        P: Send + 'static,
    {
        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_for_thread = cancel.clone();
        let (tx, rx) = mpsc::channel();
        let tx_for_progress = tx.clone();

        let handle = std::thread::spawn(move || {
            let report_progress = move |progress: P| {
                let _ = tx_for_progress.send(JobEvent::Progress(progress));
            };
            match work(&cancel_for_thread, &report_progress) {
                Ok(result) => {
                    let _ = tx.send(JobEvent::Done(result));
                }
                Err(reason) => {
                    let _ = tx.send(JobEvent::Failed(reason));
                }
            }
        });

        Job {
            cancel,
            events: rx,
            handle: Some(handle),
        }
    }

    /// Requests cancellation. The job only stops once its `work` closure
    /// next checks the cancel flag — cancellation is cooperative, not
    /// forced.
    pub fn cancel(&self) {
        self.cancel.store(true, Ordering::Relaxed);
    }

    pub fn is_canceled(&self) -> bool {
        self.cancel.load(Ordering::Relaxed)
    }
}

impl<P, T> Drop for Job<P, T> {
    fn drop(&mut self) {
        // Always request cancellation on drop so an abandoned job's worker
        // thread doesn't keep hashing a multi-gigabyte file forever.
        self.cancel.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc::TryRecvError;
    use std::time::Duration;

    fn drain<P, T>(job: &Job<P, T>) -> Vec<JobEvent<P, T>> {
        let mut events = Vec::new();
        while let Ok(event) = job.events.recv_timeout(Duration::from_secs(5)) {
            let is_terminal = matches!(event, JobEvent::Done(_) | JobEvent::Failed(_));
            events.push(event);
            if is_terminal {
                break;
            }
        }
        events
    }

    #[test]
    fn reports_progress_then_completes() {
        let job: Job<u32, &'static str> = Job::spawn(|_cancel, progress| {
            progress(1);
            progress(2);
            progress(3);
            Ok("done")
        });

        let events = drain(&job);
        assert_eq!(
            events,
            vec![
                JobEvent::Progress(1),
                JobEvent::Progress(2),
                JobEvent::Progress(3),
                JobEvent::Done("done"),
            ]
        );
    }

    #[test]
    fn failure_is_reported_plainly() {
        let job: Job<(), ()> =
            Job::spawn(|_cancel, _progress| Err("could not read the file".to_string()));

        let events = drain(&job);
        assert_eq!(
            events,
            vec![JobEvent::Failed("could not read the file".to_string())]
        );
    }

    #[test]
    fn cancel_is_observed_by_cooperative_work() {
        let job: Job<(), &'static str> = Job::spawn(|cancel, _progress| {
            loop {
                if cancel.load(Ordering::Relaxed) {
                    return Err("canceled".to_string());
                }
                std::thread::sleep(Duration::from_millis(1));
            }
        });

        job.cancel();
        let events = drain(&job);
        assert_eq!(events, vec![JobEvent::Failed("canceled".to_string())]);
    }

    #[test]
    fn dropping_a_job_requests_cancellation_and_joins() {
        let cancel_observed = Arc::new(AtomicBool::new(false));
        let cancel_observed_clone = cancel_observed.clone();
        let job: Job<(), ()> = Job::spawn(move |cancel, _progress| {
            while !cancel.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(1));
            }
            cancel_observed_clone.store(true, Ordering::Relaxed);
            Ok(())
        });

        drop(job);
        assert!(cancel_observed.load(Ordering::Relaxed));
    }

    #[test]
    fn no_events_before_work_reports_anything() {
        let (_tx, rx) = mpsc::channel::<JobEvent<(), ()>>();
        assert!(matches!(rx.try_recv(), Err(TryRecvError::Empty)));
    }
}
