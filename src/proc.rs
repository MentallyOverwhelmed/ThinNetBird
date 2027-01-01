//! The processes of the system.
//!
//! The client runs a few programs of the system: the `ip` for the routes
//! and the firewall, the `sshd` for the server of SSH, the `systemctl`
//! for the service and the `tar` for the state. The module of the
//! standard library to do that is 5 KB of the binary, and here only four
//! things are needed: run a program, wait for it, read what it writes and
//! leave it running in the background.

use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::io::FromRawFd;
use std::time::{Duration, Instant};

/// How long a program may run. The main loop waits for it, and a program can
/// wait for ever: `iptables -w` does while another one holds the lock.
const LIMIT: Duration = Duration::from_secs(10);

/// Where the standard output of a program goes.
#[derive(Clone, Copy, PartialEq)]
pub enum Stdio {
    /// It goes to the same place as the one of the client.
    Inherit,
    /// It is thrown away.
    Null,
    /// It is read by the client.
    Piped,
}

/// How a program finished.
#[derive(Clone, Copy)]
pub struct Status {
    /// The code of the exit, or -1 if it died with a signal.
    pub code: i32,
}

impl Status {
    /// Whether the program finished well.
    pub fn success(&self) -> bool {
        self.code == 0
    }
}

impl std::fmt::Display for Status {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.code < 0 {
            write!(f, "a signal")
        } else {
            write!(f, "the code {}", self.code)
        }
    }
}

/// A program that is running, with the pipe of its standard input.
pub struct Child {
    /// The pipe of the standard input of the program.
    pub stdin: Option<std::fs::File>,
    program: CString,
    pid: libc::pid_t,
    out_fd: Option<i32>,
    err_fd: Option<i32>,
}

impl Child {
    /// Waits for the program and reads what it wrote.
    pub fn wait_with_output(mut self) -> std::io::Result<Output> {
        // The pipe of the input is closed, so the program sees the end of
        // it and does not wait for more.
        self.stdin = None;
        Ok(finish(
            &self.program,
            self.pid,
            self.out_fd,
            self.err_fd,
            LIMIT,
        ))
    }
}

/// The result of a program that finished.
pub struct Output {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub status: Status,
}

/// A program that is going to be run.
pub struct Command {
    program: CString,
    args: Vec<CString>,
    stdin: Stdio,
    stdout: Stdio,
    stderr: Stdio,
}

impl Command {
    /// Starts the description of a program.
    pub fn new<S: AsRef<std::ffi::OsStr>>(program: S) -> Command {
        let program = CString::new(program.as_ref().as_bytes().to_vec())
            .unwrap_or_else(|_| CString::new("").unwrap());
        Command {
            program,
            args: Vec::new(),
            stdin: Stdio::Inherit,
            stdout: Stdio::Inherit,
            stderr: Stdio::Inherit,
        }
    }

    /// Adds an argument to the program.
    pub fn arg<S: AsRef<std::ffi::OsStr>>(&mut self, arg: S) -> &mut Command {
        if let Ok(a) = CString::new(arg.as_ref().as_bytes().to_vec()) {
            self.args.push(a);
        }
        self
    }

    /// Adds several arguments to the program.
    pub fn args<I, S>(&mut self, args: I) -> &mut Command
    where
        I: IntoIterator<Item = S>,
        S: AsRef<std::ffi::OsStr>,
    {
        for a in args {
            self.arg(a);
        }
        self
    }

    /// Says where the standard input comes from.
    pub fn stdin(&mut self, how: Stdio) -> &mut Command {
        self.stdin = how;
        self
    }

    /// Says where the standard output goes.
    pub fn stdout(&mut self, how: Stdio) -> &mut Command {
        self.stdout = how;
        self
    }

    /// Says where the standard error goes.
    pub fn stderr(&mut self, how: Stdio) -> &mut Command {
        self.stderr = how;
        self
    }

    /// Runs the program and waits for it.
    pub fn status(&mut self) -> std::io::Result<Status> {
        let (pid, out_fd, err_fd) = self.spawn_raw()?;
        Ok(finish(&self.program, pid, out_fd, err_fd, LIMIT).status)
    }

    /// Runs the program and waits for it, reading what it writes.
    pub fn output(&mut self) -> std::io::Result<Output> {
        let (pid, out_fd, err_fd) = self.spawn_raw()?;
        Ok(finish(&self.program, pid, out_fd, err_fd, LIMIT))
    }

    /// Runs the program and leaves it running, with the pipe of its
    /// standard input open.
    pub fn spawn(&mut self) -> std::io::Result<Child> {
        let mut in_pipe: [i32; 2] = [-1, -1];
        if self.stdin == Stdio::Piped {
            pipe(&mut in_pipe)?;
        }
        let (pid, out_fd, err_fd) = match self.spawn_raw_with(in_pipe) {
            Ok(v) => v,
            Err(e) => {
                // Nothing ran: the ends of the standard input pipe are the
                // client's and nobody else closes them.
                unsafe {
                    if in_pipe[0] >= 0 {
                        libc::close(in_pipe[0]);
                    }
                    if in_pipe[1] >= 0 {
                        libc::close(in_pipe[1]);
                    }
                }
                return Err(e);
            }
        };
        // The child has the copies of the ends of the pipes.
        let stdin = if self.stdin == Stdio::Piped {
            unsafe {
                libc::close(in_pipe[0]);
            }
            Some(unsafe { std::fs::File::from_raw_fd(in_pipe[1]) })
        } else {
            None
        };
        Ok(Child {
            stdin,
            program: self.program.clone(),
            pid,
            out_fd,
            err_fd,
        })
    }

    /// Starts the program and returns its identifier and the ends of the
    /// pipes of its output, if they are asked for.
    fn spawn_raw(&mut self) -> std::io::Result<(libc::pid_t, Option<i32>, Option<i32>)> {
        self.spawn_raw_with([-1, -1])
    }

    /// Starts the program with the pipe of its standard input.
    fn spawn_raw_with(
        &mut self,
        in_pipe: [i32; 2],
    ) -> std::io::Result<(libc::pid_t, Option<i32>, Option<i32>)> {
        let mut out_pipe: [i32; 2] = [-1, -1];
        let mut err_pipe: [i32; 2] = [-1, -1];
        if self.stdout == Stdio::Piped {
            pipe(&mut out_pipe)?;
        }
        if self.stderr == Stdio::Piped {
            pipe(&mut err_pipe)?;
        }

        let mut argv: Vec<*mut libc::c_char> = Vec::new();
        argv.push(self.program.as_ptr() as *mut libc::c_char);
        for a in &self.args {
            argv.push(a.as_ptr() as *mut libc::c_char);
        }
        argv.push(std::ptr::null_mut());

        let null = b"/dev/null\0";
        unsafe {
            // The actions for the redirections of the child.
            let mut actions: libc::posix_spawn_file_actions_t = std::mem::zeroed();
            libc::posix_spawn_file_actions_init(&mut actions);
            if self.stdin == Stdio::Null {
                libc::posix_spawn_file_actions_addopen(
                    &mut actions,
                    0,
                    null.as_ptr() as *const libc::c_char,
                    libc::O_RDONLY,
                    0,
                );
            } else if self.stdin == Stdio::Piped {
                libc::posix_spawn_file_actions_adddup2(&mut actions, in_pipe[0], 0);
                libc::posix_spawn_file_actions_addclose(&mut actions, in_pipe[0]);
                libc::posix_spawn_file_actions_addclose(&mut actions, in_pipe[1]);
            }
            if self.stdout == Stdio::Null {
                libc::posix_spawn_file_actions_addopen(
                    &mut actions,
                    1,
                    null.as_ptr() as *const libc::c_char,
                    libc::O_WRONLY,
                    0,
                );
            } else if self.stdout == Stdio::Piped {
                libc::posix_spawn_file_actions_adddup2(&mut actions, out_pipe[1], 1);
                libc::posix_spawn_file_actions_addclose(&mut actions, out_pipe[0]);
                libc::posix_spawn_file_actions_addclose(&mut actions, out_pipe[1]);
            }
            if self.stderr == Stdio::Null {
                libc::posix_spawn_file_actions_addopen(
                    &mut actions,
                    2,
                    null.as_ptr() as *const libc::c_char,
                    libc::O_WRONLY,
                    0,
                );
            } else if self.stderr == Stdio::Piped {
                libc::posix_spawn_file_actions_adddup2(&mut actions, err_pipe[1], 2);
                libc::posix_spawn_file_actions_addclose(&mut actions, err_pipe[0]);
                libc::posix_spawn_file_actions_addclose(&mut actions, err_pipe[1]);
            }

            let mut pid: libc::pid_t = 0;
            let rc = libc::posix_spawnp(
                &mut pid,
                self.program.as_ptr(),
                &actions,
                std::ptr::null(),
                argv.as_ptr(),
                // The environment of the child is the one of the parent.
                std::ptr::null(),
            );
            libc::posix_spawn_file_actions_destroy(&mut actions);
            if rc != 0 {
                // The program did not start at all (a missing binary: this
                // firmware has no `nft`, for instance).  The pipes made for it
                // have to be closed here, or every attempt leaks two
                // descriptors per piped stream for the life of the process --
                // measured on the router: 30 pipe descriptors after a few
                // hours, all of them from failed `nft --version` probes.
                if self.stdout == Stdio::Piped {
                    libc::close(out_pipe[0]);
                    libc::close(out_pipe[1]);
                }
                if self.stderr == Stdio::Piped {
                    libc::close(err_pipe[0]);
                    libc::close(err_pipe[1]);
                }
                return Err(std::io::Error::from_raw_os_error(rc));
            }
            // The child has the copies of the ends of the pipes.
            if self.stdout == Stdio::Piped {
                libc::close(out_pipe[1]);
                out_pipe[1] = -1;
            }
            if self.stderr == Stdio::Piped {
                libc::close(err_pipe[1]);
                err_pipe[1] = -1;
            }
            Ok((
                pid,
                if self.stdout == Stdio::Piped {
                    Some(out_pipe[0])
                } else {
                    None
                },
                if self.stderr == Stdio::Piped {
                    Some(err_pipe[0])
                } else {
                    None
                },
            ))
        }
    }
}

/// Makes a pipe.
///
/// `O_CLOEXEC` on both ends: a child of the client must not inherit the ends of
/// a pipe that belongs to the client, or `finish` never sees the end of the
/// stream (the child keeps the write end open) and the descriptor stays alive
/// as long as that child runs.
fn pipe(fds: &mut [i32; 2]) -> std::io::Result<()> {
    let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Reads what a program writes until it ends, and kills it after `limit`.
///
/// Both pipes are read together: a program that fills one of them waits until
/// somebody reads it.
fn finish(
    program: &CString,
    pid: libc::pid_t,
    out_fd: Option<i32>,
    err_fd: Option<i32>,
    limit: Duration,
) -> Output {
    let deadline = Instant::now() + limit;
    let mut fds = [out_fd, err_fd];
    let mut data = [Vec::new(), Vec::new()];
    let mut buf = [0u8; 4096];
    while fds.iter().any(|fd| fd.is_some()) {
        if Instant::now() >= deadline {
            unsafe { libc::kill(pid, libc::SIGKILL) };
            break;
        }
        let mut polls = fds.map(|fd| libc::pollfd {
            fd: fd.unwrap_or(-1),
            events: libc::POLLIN,
            revents: 0,
        });
        let left = deadline
            .saturating_duration_since(Instant::now())
            .as_millis();
        let rc = unsafe { libc::poll(polls.as_mut_ptr(), 2, left as libc::c_int) };
        if rc < 0 && interrupted() {
            continue;
        }
        if rc <= 0 {
            if rc == 0 {
                unsafe { libc::kill(pid, libc::SIGKILL) };
            }
            break;
        }
        for i in 0..fds.len() {
            let Some(fd) = fds[i] else { continue };
            if polls[i].revents == 0 {
                continue;
            }
            let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
            if n > 0 {
                data[i].extend_from_slice(&buf[..n as usize]);
            } else if n == 0 || !interrupted() {
                unsafe { libc::close(fd) };
                fds[i] = None;
            }
        }
    }
    for fd in fds.into_iter().flatten() {
        unsafe { libc::close(fd) };
    }
    let status = wait(program, pid, deadline);
    let [stdout, stderr] = data;
    Output {
        stdout,
        stderr,
        status,
    }
}

/// Whether the last system call was interrupted by a signal.
fn interrupted() -> bool {
    std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted
}

/// Waits for a process and returns how it finished. One that is still running
/// at the deadline is killed.
fn wait(program: &CString, pid: libc::pid_t, deadline: Instant) -> Status {
    let mut status: libc::c_int = 0;
    let mut pause = Duration::from_millis(1);
    let mut flags = libc::WNOHANG;
    loop {
        let rc = unsafe { libc::waitpid(pid, &mut status, flags) };
        if rc == pid {
            break;
        }
        if rc < 0 {
            if interrupted() {
                continue;
            }
            return Status { code: -1 };
        }
        if Instant::now() >= deadline {
            eprintln!(
                "{} did not end in time and was killed",
                program.to_string_lossy()
            );
            unsafe { libc::kill(pid, libc::SIGKILL) };
            flags = 0;
            continue;
        }
        std::thread::sleep(pause);
        pause = (pause * 2).min(Duration::from_millis(20));
    }
    // The code of the exit, or -1 if it died with a signal.
    let code = if libc::WIFEXITED(status) {
        libc::WEXITSTATUS(status)
    } else {
        -1
    };
    Status { code }
}

/// Runs the program without waiting for it.
///
/// The program is left running in the background: the child of the client
/// is the one that matters (the `sshd`), and it does not become a zombie
/// because the client does not wait for it.
pub fn spawn(program: &str, args: &[&str]) -> std::io::Result<()> {
    let mut cmd = Command::new(program);
    cmd.args(args);
    cmd.stdout(Stdio::Inherit);
    cmd.stderr(Stdio::Inherit);
    let (pid, _, _) = cmd.spawn_raw()?;
    unsafe {
        libc::signal(libc::SIGCHLD, libc::SIG_IGN);
    }
    let _ = pid;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shell(script: &str, limit: Duration) -> Output {
        let mut cmd = Command::new("sh");
        cmd.args(["-c", script])
            .stdout(Stdio::Piped)
            .stderr(Stdio::Piped);
        let (pid, out, err) = cmd.spawn_raw().unwrap();
        finish(&cmd.program, pid, out, err, limit)
    }

    #[test]
    fn the_output_and_the_code_are_read() {
        let out = shell("echo a; echo b >&2; exit 3", LIMIT);
        assert_eq!(out.stdout, b"a\n");
        assert_eq!(out.stderr, b"b\n");
        assert_eq!(out.status.code, 3);
    }

    /// A program that fills the pipe of its errors first does not get stuck.
    #[test]
    fn both_pipes_are_read_together() {
        let out = shell("head -c 200000 /dev/zero >&2; echo a", LIMIT);
        assert_eq!(out.stderr.len(), 200000);
        assert_eq!(out.stdout, b"a\n");
        assert!(out.status.success());
    }

    #[test]
    fn a_program_that_does_not_end_is_killed() {
        let start = Instant::now();
        let out = shell("exec sleep 30", Duration::from_millis(100));
        assert_eq!(out.status.code, -1);
        assert!(start.elapsed() < Duration::from_secs(10));
    }

    #[test]
    fn a_program_that_never_stops_writing_is_killed() {
        let start = Instant::now();
        let out = shell("exec yes x", Duration::from_millis(100));
        assert_eq!(out.status.code, -1);
        assert!(start.elapsed() < Duration::from_secs(5));
    }
}
