// Each worker owns its I/O driver. A connection stays with the same
// reactor for its lifetime, including the two directions of UDP forwarding.
use std::{io, thread};
use tokio::{
    runtime::{Builder, Handle},
    sync::oneshot,
};

pub struct Worker {
    pub handle: Handle,
    stop: Option<oneshot::Sender<()>>,
    join: Option<thread::JoinHandle<()>>,
}

impl Worker {
    /// `chunk` is the instance's relay buffer size (`Budget`).
    pub fn start(chunk: usize) -> io::Result<Self> {
        let rt = Builder::new_current_thread()
            .enable_all()
            .on_thread_start(move || crate::relay::set_chunk(chunk))
            .build()?;
        let handle = rt.handle().clone();
        let (stop, rx) = oneshot::channel();
        let join = thread::Builder::new()
            .name("approute-io".into())
            .spawn(move || {
                crate::relay::set_chunk(chunk);
                let _ = rt.block_on(rx);
                // Retire async tasks on the owning thread without waiting
                // indefinitely for an OS resolver or host blocking call.
                rt.shutdown_timeout(std::time::Duration::from_millis(100));
            })?;
        Ok(Self {
            handle,
            stop: Some(stop),
            join: Some(join),
        })
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        self.stop.take();
        if let Some(t) = self.join.take() {
            let _ = t.join();
        }
    }
}

#[test]
fn shutdown_does_not_wait_for_stalled_blocking_work() {
    let worker = Worker::start(64 * 1024).unwrap();
    let (started, ready) = std::sync::mpsc::channel();
    let (finish, waiting) = std::sync::mpsc::channel();
    worker.handle.spawn_blocking(move || {
        started.send(()).unwrap();
        let _ = waiting.recv_timeout(std::time::Duration::from_secs(4));
    });
    ready.recv().unwrap();
    let (dropped, done) = std::sync::mpsc::channel();
    let join = thread::spawn(move || {
        drop(worker);
        let _ = dropped.send(());
    });
    let result = done.recv_timeout(std::time::Duration::from_secs(2));
    let _ = finish.send(());
    join.join().unwrap();
    result.unwrap();
}
