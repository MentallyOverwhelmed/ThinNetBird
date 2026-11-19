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
        if n < 0 && std::env::var("TNB_DEBUG_THREAD").is_ok() {
            eprintln!("thread: the name was not written: {}", std::io::Error::last_os_error());
        }
        libc::close(fd);
    }
}
