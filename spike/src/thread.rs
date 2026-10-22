//! The threads of the client.
//!
//! The standard library wraps the closure of a thread in a trampoline that
//! captures the backtrace of the panic, and that machinery is 20 KB of the
//! binary. The client does not need it: with the panic that aborts right
//! away, a thread that dies takes the whole client with it, and the
//! backtrace would not be seen by anybody.
//!
//! The threads are detached: the client does not wait for them.

use std::ffi::c_void;

/// The size of the stack of a thread.
///
/// The standard library gives two megabytes to each one; the threads of
/// the client do not recurse, so half of that is enough.
const STACK: usize = 512 * 1024;

/// Starts a thread with the work.
pub fn spawn<F>(f: F)
where
    F: FnOnce() + Send + 'static,
{
    // The closure goes to the heap, and the pointer to it is what the
    // thread receives.
    let boxed: Box<Box<dyn FnOnce() + Send>> = Box::new(Box::new(f));
    let raw = Box::into_raw(boxed) as *mut c_void;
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
            let f = Box::from_raw(raw as *mut Box<dyn FnOnce() + Send>);
            f();
        }
    }
}

/// The function that the thread runs.
extern "C" fn trampoline(raw: *mut c_void) -> *mut c_void {
    let f = unsafe { Box::from_raw(raw as *mut Box<dyn FnOnce() + Send>) };
    f();
    std::ptr::null_mut()
}
