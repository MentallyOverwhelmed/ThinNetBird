//! The threads of the client.
//!
//! The standard library wraps the closure of a thread in a trampoline that
//! captures the backtrace of the panic, and that machinery is 20 KB of the
//! binary. The client does not need it: with the panic that aborts right
//! away, a thread that dies takes the whole client with it, and the
//! backtrace would not be seen by anybody.
//!
//! The threads are detached: the client does not wait for them.
//!
//! Every thread is named.  `ps` and `/proc/PID/task/*/comm` are the only
//! window into the process on a router, and without a name a thread that
//! burns a third of the core looks exactly like the five that wait: the
//! accounting has to be told apart by the id, which changes on every run.

use std::ffi::c_void;

/// The size of the stack of a thread.
///
/// The standard library gives two megabytes to each one; the threads of
/// the client do not recurse, so half of that is enough.
const STACK: usize = 512 * 1024;

/// What a thread runs: its name and its work.
struct Task {
    name: &'static str,
    work: Box<dyn FnOnce() + Send>,
}

/// Starts a thread with the work.
pub fn spawn<F>(f: F)
where
    F: FnOnce() + Send + 'static,
{
    spawn_named("tnb", f)
}

/// Starts a thread with the work, under a name.
///
/// The name is what `/proc/PID/task/<id>/comm` shows, so a thread that
/// misbehaves can be named in a measurement instead of identified by a
/// thread id that is different on every start.  The kernel keeps 15 bytes.
pub fn spawn_named<F>(name: &'static str, f: F)
where
    F: FnOnce() + Send + 'static,
{
    let task = Box::new(Task {
        name,
        work: Box::new(f),
    });
    // The task goes to the heap, and the pointer to it is what the thread
    // receives.
    let raw = Box::into_raw(task) as *mut c_void;
    unsafe {
        let mut attr: libc::pthread_attr_t = std::mem::zeroed();
        libc::pthread_attr_init(&mut attr);
        libc::pthread_attr_setstacksize(&mut attr, STACK);
        // The thread is detached: nobody waits for it.
        libc::pthread_attr_setdetachstate(&mut attr, libc::PTHREAD_CREATE_DETACHED);
        let mut id: libc::pthread_t = std::mem::zeroed();
        let rc = libc::pthread_create(&mut id, &mut attr, trampoline, raw);
        libc::pthread_attr_destroy(&mut attr);
        if rc != 0 {
            // The thread could not be started: the work is done here, so
            // the client does not lose it.
            let task = Box::from_raw(raw as *mut Task);
            (task.work)();
        }
    }
}

/// The places for the threads of a work that others can ask for, so that they
/// can not use up the threads and the memory of the device.
pub struct Places {
    count: usize,
    taken: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

impl Places {
    pub fn new(count: usize) -> Places {
        Places {
            count,
            taken: Default::default(),
        }
    }

    /// Starts a thread with the work, or drops the work when no place is free.
    pub fn spawn<F>(&self, name: &'static str, f: F) -> bool
    where
        F: FnOnce() + Send + 'static,
    {
        use std::sync::atomic::Ordering::SeqCst;
        if self.taken.fetch_add(1, SeqCst) >= self.count {
            self.taken.fetch_sub(1, SeqCst);
            return false;
        }
        let taken = self.taken.clone();
        spawn_named(name, move || {
            f();
            taken.fetch_sub(1, SeqCst);
        });
        true
    }
}

/// A thread the client can wait for, the way the official waits for its
/// goroutines with a WaitGroup and a deadline (`shutdownWg`).
///
/// The thread is still detached: the token only reports when its work
/// returned, so a teardown can wait for it without keeping the thread alive.
pub struct Joined {
    done: std::sync::mpsc::Receiver<()>,
}

impl Joined {
    /// Waits up to `timeout` for the thread to end.
    ///
    /// Returns `false` when the deadline passed with the thread still running,
    /// which the caller reports the way the official warns on a shutdown that
    /// exceeded its bound.
    pub fn wait_timeout(&self, timeout: std::time::Duration) -> bool {
        self.done.recv_timeout(timeout).is_ok()
    }
}

/// Starts a named thread that the caller can wait for.
pub fn spawn_named_tracked<F>(name: &'static str, f: F) -> Joined
where
    F: FnOnce() + Send + 'static,
{
    let (done, wait) = std::sync::mpsc::channel();
    spawn_named(name, move || {
        f();
        // Closes the channel when the work returns, which frees the waiter.
        let _ = done.send(());
    });
    Joined { done: wait }
}

/// A cancellation flag shared with the reader threads.
///
/// The counterpart of the `context` the official cancels before it tears the
/// engine down (`e.cancel()` of `Stop`, before `stopLocked`): a reader that is
/// sleeping in its backoff wakes at once instead of holding the teardown for
/// the whole delay. The official gets the same effect by closing the
/// connection, which a reader blocked in `Read` sees as an error; here the
/// readers that sleep do not block in the kernel, so a flag wakes them.
pub struct Stop {
    flag: std::sync::Mutex<bool>,
    cv: std::sync::Condvar,
}

impl Stop {
    /// A flag that starts untripped.
    pub fn new() -> std::sync::Arc<Stop> {
        std::sync::Arc::new(Stop {
            flag: std::sync::Mutex::new(false),
            cv: std::sync::Condvar::new(),
        })
    }

    /// Trips the flag and wakes every waiter.
    pub fn trip(&self) {
        if let Ok(mut guard) = self.flag.lock() {
            *guard = true;
            self.cv.notify_all();
        }
    }

    /// Whether the flag was tripped.
    pub fn tripped(&self) -> bool {
        self.flag.lock().map(|g| *g).unwrap_or(true)
    }

    /// Sleeps for `d`, or less when the flag is tripped.
    pub fn sleep(&self, d: std::time::Duration) {
        let mut guard = match self.flag.lock() {
            Ok(g) => g,
            Err(_) => return,
        };
        if *guard {
            return;
        }
        let deadline = std::time::Instant::now() + d;
        loop {
            let now = std::time::Instant::now();
            if now >= deadline {
                return;
            }
            match self.cv.wait_timeout(guard, deadline - now) {
                Ok((g, _)) => {
                    guard = g;
                    if *guard {
                        return;
                    }
                }
                // The lock is poisoned: the client is going down.
                Err(_) => return,
            }
        }
    }
}

/// Wakes a loop that waits for sockets, when another thread has work for it.
///
/// The work is queued first and the loop looks at its queues after every wait,
/// so nothing is missed. A loop that was woken already costs no system call.
pub struct Waker {
    fd: std::os::fd::OwnedFd,
    woken: std::sync::atomic::AtomicBool,
}

impl Waker {
    pub fn new() -> std::io::Result<Waker> {
        use std::os::fd::FromRawFd;
        let fd = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(Waker {
            fd: unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) },
            woken: std::sync::atomic::AtomicBool::new(false),
        })
    }

    /// Ends the wait of the loop, or the next one when it does not wait.
    pub fn wake(&self) {
        use std::os::fd::AsRawFd;
        if !self.woken.swap(true, std::sync::atomic::Ordering::SeqCst) {
            let one = 1u64.to_ne_bytes();
            unsafe { libc::write(self.fd.as_raw_fd(), one.as_ptr() as *const c_void, one.len()) };
        }
    }

    /// Waits until somebody wakes the loop, one of the sockets can be read or
    /// the time is over. Returns whether one of the sockets can be read.
    pub fn wait(&self, sockets: &[std::os::fd::RawFd], timeout: std::time::Duration) -> bool {
        use std::os::fd::AsRawFd;
        let mut polls: Vec<libc::pollfd> = sockets
            .iter()
            .copied()
            .chain([self.fd.as_raw_fd()])
            .map(|fd| libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            })
            .collect();
        // Rounded up: a wait that ends too early would only start again.
        let ms = timeout.as_micros().div_ceil(1000) as libc::c_int;
        if unsafe { libc::poll(polls.as_mut_ptr(), polls.len() as libc::nfds_t, ms) } <= 0 {
            return false;
        }
        if polls[sockets.len()].revents != 0 {
            let mut count = [0u8; 8];
            unsafe {
                libc::read(self.fd.as_raw_fd(), count.as_mut_ptr() as *mut c_void, count.len())
            };
            self.woken.store(false, std::sync::atomic::Ordering::SeqCst);
        }
        polls[..sockets.len()].iter().any(|p| p.revents != 0)
    }
}

/// Trips a flag when it is dropped, unless it was disarmed.
///
/// A start that fails half way returns from the middle of its work: the
/// readers it already started have to end with it.
pub struct TripOnDrop(Option<std::sync::Arc<Stop>>);

impl TripOnDrop {
    pub fn new(stop: std::sync::Arc<Stop>) -> TripOnDrop {
        TripOnDrop(Some(stop))
    }

    /// Leaves the flag alone from here on.
    pub fn disarm(mut self) {
        self.0 = None;
    }
}

impl Drop for TripOnDrop {
    fn drop(&mut self) {
        if let Some(stop) = &self.0 {
            stop.trip();
        }
    }
}

/// The function that the thread runs.
extern "C" fn trampoline(raw: *mut c_void) -> *mut c_void {
    let task = unsafe { Box::from_raw(raw as *mut Task) };
    if let Ok(name) = std::ffi::CString::new(task.name) {
        // The libc call is the portable way, but this kernel only takes the
        // name of the calling thread from its own file, so both are used: the
        // second one is what makes the name visible in `/proc` here.
        unsafe { libc::pthread_setname_np(libc::pthread_self(), name.as_ptr()) };
        set_name_directly(&name);
    }
    (task.work)();
    std::ptr::null_mut()
}

/// Writes the name of the calling thread to `/proc/self/task/<tid>/comm`.
///
/// The kernel only accepts this for a thread of the calling process, which is
/// exactly what this is, so it works even where the libc call does not.
fn set_name_directly(name: &std::ffi::CString) {
    unsafe {
        let tid = libc::syscall(libc::SYS_gettid) as i32;
        let path = std::ffi::CString::new(format!("/proc/self/task/{}/comm", tid))
            .unwrap_or_else(|_| std::ffi::CString::new("/proc/self/comm").unwrap());
        let fd = libc::open(path.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC);
        if fd < 0 {
            return;
        }
        let bytes = name.as_bytes();
        let n = libc::write(fd, bytes.as_ptr() as *const libc::c_void, bytes.len());
        if n < 0 && crate::debug::on("THREAD") {
            eprintln!("thread: the name was not written: {}", std::io::Error::last_os_error());
        }
        libc::close(fd);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A wake ends a wait, also one that starts later, and only once.
    #[test]
    fn a_wake_ends_the_wait() {
        use std::os::fd::AsRawFd;
        use std::time::{Duration, Instant};
        let long = Duration::from_secs(10);
        let waker = std::sync::Arc::new(Waker::new().unwrap());
        let start = Instant::now();
        waker.wake();
        waker.wake();
        assert!(!waker.wait(&[], long));
        let other = waker.clone();
        let thread = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            other.wake();
        });
        assert!(!waker.wait(&[], long));
        thread.join().unwrap();
        assert!(start.elapsed() >= Duration::from_millis(50));

        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        assert!(!waker.wait(&[socket.as_raw_fd()], Duration::from_millis(20)));
        socket.send_to(b"x", socket.local_addr().unwrap()).unwrap();
        assert!(waker.wait(&[socket.as_raw_fd()], long));
        assert!(start.elapsed() < long);
    }

    /// A start that fails trips the flag, one that works leaves it alone.
    #[test]
    fn a_failed_start_trips_the_flag() {
        let stop = Stop::new();
        TripOnDrop::new(stop.clone()).disarm();
        assert!(!stop.tripped());
        drop(TripOnDrop::new(stop.clone()));
        assert!(stop.tripped());
    }

    #[test]
    fn a_work_without_a_free_place_is_dropped() {
        let places = Places::new(2);
        let (end, wait) = std::sync::mpsc::channel::<()>();
        let wait = std::sync::Arc::new(std::sync::Mutex::new(wait));
        for _ in 0..2 {
            let wait = wait.clone();
            assert!(places.spawn("test", move || {
                let _ = wait.lock().unwrap().recv();
            }));
        }
        assert!(!places.spawn("test", || ()));

        drop(end);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !places.spawn("test", || ()) {
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }
}
