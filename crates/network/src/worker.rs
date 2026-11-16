//! Bounded, owned blocking work. No borrowed vault or live ratchet is shared
//! with a detached job. A cancelled caller must reopen from committed storage.
use crate::{Error, Result};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use tokio::{sync::Semaphore, task::JoinHandle};

// Local process limits, not network-wide quotas. Admission includes running
// jobs; excess work is refused before taking ownership or allocating a job.
static ADMISSION: Semaphore = Semaphore::const_new(16);
static EXECUTION: Semaphore = Semaphore::const_new(2);

struct Job<T> {
    handle: JoinHandle<Result<T>>,
    cancelled: Arc<AtomicBool>,
    completed: bool,
}
impl<T> Drop for Job<T> {
    fn drop(&mut self) {
        if !self.completed {
            self.cancelled.store(true, Ordering::Release);
            // This only prevents a not-yet-started Tokio job. Running blocking
            // work cannot be interrupted; its result/owned secrets are dropped.
            self.handle.abort();
        }
    }
}

async fn admitted<T: Send + 'static>(
    admission: tokio::sync::SemaphorePermit<'static>,
    operation: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    let execution = EXECUTION.acquire().await.map_err(|_| Error::Worker)?;
    let cancelled = Arc::new(AtomicBool::new(false));
    let check = cancelled.clone();
    let handle = tokio::task::spawn_blocking(move || {
        let (_admission, _execution) = (admission, execution);
        if check.load(Ordering::Acquire) {
            return Err(Error::Worker);
        }
        operation()
    });
    let mut job = Job {
        handle,
        cancelled,
        completed: false,
    };
    let result = (&mut job.handle).await.map_err(|_| Error::Worker);
    job.completed = true;
    result?
}

pub(crate) async fn run<T: Send + 'static>(
    operation: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    let admission = ADMISSION.try_acquire().map_err(|_| Error::WorkerBusy)?;
    admitted(admission, operation).await
}

pub(crate) struct Owned<T>(Option<T>);
impl<T: Send + 'static> Owned<T> {
    pub(crate) fn new(value: T) -> Self {
        Self(Some(value))
    }
    pub(crate) fn get_mut(&mut self) -> Option<&mut T> {
        self.0.as_mut()
    }
    pub(crate) fn into_inner(mut self) -> Result<T> {
        self.0.take().ok_or(Error::Worker)
    }
    pub(crate) async fn call<R: Send + 'static>(
        &mut self,
        operation: impl FnOnce(&mut T) -> Result<R> + Send + 'static,
    ) -> Result<R> {
        let admission = ADMISSION.try_acquire().map_err(|_| Error::WorkerBusy)?;
        let mut value = self.0.take().ok_or(Error::Worker)?;
        let (value, result) = admitted(admission, move || {
            let result = operation(&mut value);
            Ok((value, result))
        })
        .await?;
        self.0 = Some(value);
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{sync::mpsc, time::Duration};
    use tokio::sync::oneshot;

    struct Probe(Option<oneshot::Sender<()>>);
    impl Drop for Probe {
        fn drop(&mut self) {
            if let Some(sender) = self.0.take() {
                let _ = sender.send(());
            }
        }
    }

    // Test-only gates deliberately hold a blocking operation. Their timeouts
    // prevent a broken test from retaining a worker indefinitely.
    #[tokio::test(flavor = "current_thread")]
    async fn cancellation_relinquishes_ownership_without_stalling_async_timers() {
        let _serial = crate::tests::SERIAL.lock().await;
        let (dropped, was_dropped) = oneshot::channel();
        let mut owner = Owned::new(Probe(Some(dropped)));
        let (started, has_started) = oneshot::channel();
        let (release, wait) = mpsc::channel();
        let committed = Arc::new(AtomicBool::new(false));
        let mark = committed.clone();
        let mut future = Box::pin(owner.call(move |_| {
            let _ = started.send(());
            wait.recv_timeout(Duration::from_secs(3)).unwrap();
            mark.store(true, Ordering::Release);
            Ok(())
        }));
        tokio::select! {
            result = &mut future => panic!("blocking gate completed early: {result:?}"),
            result = has_started => result.unwrap(),
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!committed.load(Ordering::Acquire));
        drop(future);
        assert!(matches!(owner.into_inner(), Err(Error::Worker)));
        assert_eq!(EXECUTION.available_permits(), 1);
        release.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(3), was_dropped)
            .await
            .unwrap()
            .unwrap();
        assert!(committed.load(Ordering::Acquire));
    }

    #[tokio::test]
    async fn admission_is_bounded_and_cancelled_waiting_work_never_runs() {
        let _serial = crate::tests::SERIAL.lock().await;
        let full = ADMISSION.acquire_many(16).await.unwrap();
        let mut owner = Owned::new(7u8);
        assert!(matches!(
            owner.call(|_| Ok(())).await,
            Err(Error::WorkerBusy)
        ));
        assert_eq!(owner.into_inner().unwrap(), 7);
        drop(full);

        let occupied = EXECUTION.acquire_many(2).await.unwrap();
        let ran = Arc::new(AtomicBool::new(false));
        let mark = ran.clone();
        let mut waiting = Box::pin(run(move || {
            mark.store(true, Ordering::Release);
            Ok(())
        }));
        tokio::select! {
            _ = &mut waiting => panic!("execution limit was bypassed"),
            _ = tokio::time::sleep(Duration::from_millis(20)) => {},
        }
        assert_eq!(ADMISSION.available_permits(), 15);
        drop(waiting);
        assert_eq!(ADMISSION.available_permits(), 16);
        drop(occupied);
        run(|| Ok(())).await.unwrap();
        assert!(!ran.load(Ordering::Acquire));
    }

    #[tokio::test]
    async fn worker_panic_drops_owned_state_and_does_not_expose_panic_content() {
        let _serial = crate::tests::SERIAL.lock().await;
        let (dropped, was_dropped) = oneshot::channel();
        let mut owner = Owned::new(Probe(Some(dropped)));
        let error = owner
            .call::<()>(|_| panic!("synthetic panic, no user content"))
            .await
            .unwrap_err();
        assert!(matches!(error, Error::Worker));
        assert!(!error.to_string().contains("synthetic"));
        was_dropped.await.unwrap();
        assert!(matches!(owner.into_inner(), Err(Error::Worker)));
    }
}
