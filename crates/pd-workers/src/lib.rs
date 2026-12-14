//! Cross-platform worker pools.
//!
//! The Python peers hand each connection to a `ThreadPoolExecutor`; these
//! pools do the same with nothing but `std` threads and channels, so they
//! behave identically on Windows, Linux and macOS (no tokio, no Unix-only
//! APIs). [`WorkerPool::spawn`] is the portable replacement for submitting
//! connection jobs.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

/// A boxed job: any `'static + Send` closure returning nothing.
type Job = Box<dyn FnOnce() + Send + 'static>;

/// A fixed pool of worker threads with a shared queue and graceful drain.
pub struct WorkerPool {
    workers: usize,
    sender: Option<Sender<Job>>,
    handles: Vec<JoinHandle<()>>,
    queued: Arc<AtomicUsize>,
    completed: Arc<AtomicUsize>,
    active: Arc<AtomicUsize>,
}

impl WorkerPool {
    /// Start `workers` threads waiting for jobs.
    pub fn new(workers: usize) -> Self {
        let workers = workers.max(1);
        let (sender, receiver) = mpsc::channel::<Job>();
        let receiver = Arc::new(Mutex::new(receiver));
        let queued = Arc::new(AtomicUsize::new(0));
        let completed = Arc::new(AtomicUsize::new(0));
        let active = Arc::new(AtomicUsize::new(0));
        let handles = (0..workers)
            .map(|index| {
                let receiver = Arc::clone(&receiver);
                let queued = Arc::clone(&queued);
                let completed = Arc::clone(&completed);
                let active = Arc::clone(&active);
                thread::Builder::new()
                    .name(format!("pd-worker-{index}"))
                    .spawn(move || {
                        // A poisoned mutex means a job panicked; keep the
                        // pool alive so the remaining jobs still drain.
                        while let Ok(job) = receiver.lock().unwrap_or_else(|poison| poison.into_inner()).recv() {
                            queued.fetch_sub(1, Ordering::SeqCst);
                            active.fetch_add(1, Ordering::SeqCst);
                            job();
                            active.fetch_sub(1, Ordering::SeqCst);
                            completed.fetch_add(1, Ordering::SeqCst);
                        }
                    })
                    .expect("worker thread")
            })
            .collect();
        Self { workers, sender: Some(sender), handles, queued, completed, active }
    }

    /// The configured worker count.
    pub fn workers(&self) -> usize {
        self.workers
    }

    /// Submit a job. Returns `false` when the pool has been shut down.
    pub fn spawn<F>(&self, job: F) -> bool
    where
        F: FnOnce() + Send + 'static,
    {
        match &self.sender {
            Some(sender) => {
                self.queued.fetch_add(1, Ordering::SeqCst);
                match sender.send(Box::new(job)) {
                    Ok(()) => true,
                    Err(_) => {
                        self.queued.fetch_sub(1, Ordering::SeqCst);
                        false
                    }
                }
            }
            None => false,
        }
    }

    /// Jobs submitted but not finished, including the one running.
    pub fn queued(&self) -> usize {
        self.queued.load(Ordering::SeqCst)
    }

    /// Jobs finished since the pool started.
    pub fn completed(&self) -> usize {
        self.completed.load(Ordering::SeqCst)
    }

    /// Jobs running right now.
    pub fn active(&self) -> usize {
        self.active.load(Ordering::SeqCst)
    }

    /// Close the queue and wait for every worker to finish its current job.
    pub fn shutdown(&mut self) {
        self.sender.take();
        for handle in self.handles.drain(..) {
            let _ = handle.join();
        }
    }
}

impl Drop for WorkerPool {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Bounded concurrency guard, the Rust twin of `threading.BoundedSemaphore`.
#[derive(Debug)]
pub struct BoundedSemaphore(AtomicUsize);

impl BoundedSemaphore {
    pub fn new(limit: usize) -> Self {
        Self(AtomicUsize::new(limit.max(1)))
    }

    /// Take a slot when one is free, without blocking.
    pub fn try_acquire(&self) -> Option<SemaphoreGuard<'_>> {
        let mut current = self.0.load(Ordering::SeqCst);
        loop {
            if current == 0 {
                return None;
            }
            match self.0.compare_exchange(current, current - 1, Ordering::SeqCst, Ordering::SeqCst) {
                Ok(_) => return Some(SemaphoreGuard(self)),
                Err(observed) => current = observed,
            }
        }
    }
}

/// Held slot for a [`BoundedSemaphore`]; releasing happens on drop.
pub struct SemaphoreGuard<'a>(&'a BoundedSemaphore);

impl Drop for SemaphoreGuard<'_> {
    fn drop(&mut self) {
        self.0 .0.fetch_add(1, Ordering::SeqCst);
    }
}

/// A job result channel pair, portable across all supported platforms.
pub fn job_channel<T>() -> (Sender<T>, Receiver<T>) {
    mpsc::channel()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn workers_run_jobs_and_drain_on_shutdown() {
        let mut pool = WorkerPool::new(4);
        assert_eq!(pool.workers(), 4);
        let done = Arc::new(AtomicUsize::new(0));
        for _ in 0..50 {
            let done = Arc::clone(&done);
            assert!(pool.spawn(move || {
                done.fetch_add(1, Ordering::SeqCst);
            }));
        }
        // Wait for the workers to chew through the queue.
        for _ in 0..200 {
            if done.load(Ordering::SeqCst) == 50 {
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        pool.shutdown();
        assert_eq!(done.load(Ordering::SeqCst), 50);
        assert_eq!(pool.completed(), 50);
        assert_eq!(pool.queued(), 0);
        // A shut-down pool refuses further jobs rather than panicking.
        let mut closed = WorkerPool::new(1);
        closed.shutdown();
        assert!(!closed.spawn(|| {}));
    }

    #[test]
    fn semaphore_bounds_concurrency() {
        let slots = Arc::new(BoundedSemaphore::new(2));
        let active = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let mut handles = Vec::new();
        for _ in 0..8 {
            let slots = Arc::clone(&slots);
            let active = Arc::clone(&active);
            let peak = Arc::clone(&peak);
            handles.push(thread::spawn(move || {
                // A non-blocking acquire may legitimately fail when every slot
                // is taken; that is what bounds the concurrency.
                let Some(_guard) = slots.try_acquire() else { return };
                let now = active.fetch_add(1, Ordering::SeqCst) + 1;
                peak.fetch_max(now, Ordering::SeqCst);
                thread::sleep(Duration::from_millis(10));
                active.fetch_sub(1, Ordering::SeqCst);
            }));
        }
        for handle in handles {
            handle.join().expect("worker");
        }
        assert!(peak.load(Ordering::SeqCst) <= 2, "the semaphore must bound concurrency");
        assert!(peak.load(Ordering::SeqCst) >= 1, "at least one thread ran");
        // Every guard dropped: the semaphore is full again.
        assert!(slots.try_acquire().is_some());
    }
}