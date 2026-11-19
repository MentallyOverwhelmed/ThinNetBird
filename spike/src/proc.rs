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
        let out = read_all(self.out_fd);
        let err = read_all(self.err_fd);
        let status = wait(self.pid);
        Ok(Output {
            stdout: out,
            stderr: err,
            status,
        })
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
        let _ = read_all(out_fd);
        let _ = read_all(err_fd);
        Ok(wait(pid))
    }

    /// Runs the program and waits for it, reading what it writes.
    pub fn output(&mut self) -> std::io::Result<Output> {
        let (pid, out_fd, err_fd) = self.spawn_raw()?;
        let out = read_all(out_fd);
        let err = read_all(err_fd);
        let status = wait(pid);
        Ok(Output {
            stdout: out,
            stderr: err,
            status,
        })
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
            Some(unsafe {
                std::fs::File::from_raw_fd(in_pipe[1])
            })
        } else {
            None
        };
        Ok(Child {
            stdin,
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
                unsafe {
                    if self.stdout == Stdio::Piped {
                        libc::close(out_pipe[0]);
                        libc::close(out_pipe[1]);
                    }
                    if self.stderr == Stdio::Piped {
                        libc::close(err_pipe[0]);
                        libc::close(err_pipe[1]);
                    }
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
/// a pipe that belongs to the client, or `read_all` never sees the end of the
/// stream (the child keeps the write end open) and the descriptor stays alive
/// as long as that child runs.
fn pipe(fds: &mut [i32; 2]) -> std::io::Result<()> {
    let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Reads all of a pipe and closes it.
fn read_all(fd: Option<i32>) -> Vec<u8> {
    let fd = match fd {
        Some(fd) => fd,
        None => return Vec::new(),
    };
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
        if n <= 0 {
            break;
        }
        out.extend_from_slice(&buf[..n as usize]);
    }
    unsafe {
        libc::close(fd);
    }
    out
}

/// Waits for a process and returns how it finished.
fn wait(pid: libc::pid_t) -> Status {
    let mut status: libc::c_int = 0;
    loop {
        let rc = unsafe { libc::waitpid(pid, &mut status, 0) };
        if rc == pid {
            break;
        }
        if rc < 0 {
            return Status { code: -1 };
        }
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
