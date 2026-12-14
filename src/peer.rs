//! Who is on the other end of an agent connection, so the presence prompt can
//! name the process asking for a signature instead of only the key.
//!
//! Advisory, not an access check. A same-uid process can name its binary
//! anything, and a pid can be reused between the lookup and the prompt. What
//! it buys is a prompt that reads differently when the request did not come
//! from the `ssh` or `git` the user just started — the Authorizer remains the
//! gate.

use std::path::PathBuf;

/// One process, as far as the kernel will say.
struct Process {
    pid: libc::pid_t,
    path: Option<PathBuf>,
    /// Where an `ssh` says it is connecting, as typed on its command line.
    destination: Option<String>,
}

impl Process {
    fn lookup(pid: libc::pid_t) -> Self {
        let path = executable_path(pid);
        let destination = destination(path.as_deref(), arguments(pid));
        Self {
            pid,
            path,
            destination,
        }
    }
}

impl std::fmt::Display for Process {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.path {
            Some(path) => write!(f, "{} (pid {})", path.display(), self.pid)?,
            None => write!(f, "pid {}", self.pid)?,
        }
        match &self.destination {
            Some(destination) => write!(f, " connecting to {destination}"),
            None => Ok(()),
        }
    }
}

/// Describe the process `pid` and the one that started it, e.g.
/// `/usr/bin/ssh (pid 812), started by /opt/homebrew/bin/git (pid 790)`.
/// The parent is what tells a user-started `ssh` from one a script spawned.
/// launchd (pid 1) is left out: it parents every orphan and says nothing.
pub fn describe(pid: libc::pid_t) -> String {
    describe_with(Process::lookup(pid), parent_pid(pid).map(Process::lookup))
}

fn describe_with(requester: Process, parent: Option<Process>) -> String {
    match parent.filter(|p| p.pid > 1) {
        Some(parent) => format!("{requester}, started by {parent}"),
        None => requester.to_string(),
    }
}

fn executable_path(pid: libc::pid_t) -> Option<PathBuf> {
    use std::os::unix::ffi::OsStringExt;

    let mut buf = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    // SAFETY: `buf` is writable for exactly the length passed; the kernel
    // writes at most that many bytes and returns how many it wrote.
    let len = unsafe { libc::proc_pidpath(pid, buf.as_mut_ptr().cast(), buf.len() as u32) };
    if len <= 0 {
        return None;
    }
    buf.truncate(len as usize);
    Some(PathBuf::from(std::ffi::OsString::from_vec(buf)))
}

/// Where the process at `path`, run with `args`, is connecting — known only
/// for `ssh`, which is what scp, sftp, git and rsync all spawn.
fn destination(path: Option<&std::path::Path>, args: Option<Vec<String>>) -> Option<String> {
    let is_ssh = path.and_then(|p| p.file_name()) == Some("ssh".as_ref());
    ssh_destination(&args.filter(|_| is_ssh)?)
}

/// The command line of `pid`, as the kernel recorded it at exec.
fn arguments(pid: libc::pid_t) -> Option<Vec<String>> {
    let mut mib = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid];
    let mut len = 0;
    let null = std::ptr::null_mut();
    // SAFETY: a null buffer asks only for the size, written to `len`.
    if unsafe { libc::sysctl(mib.as_mut_ptr(), 3, null, &mut len, null, 0) } != 0 {
        return None;
    }
    let mut buf = vec![0u8; len];
    // SAFETY: `buf` is writable for `len` bytes; the kernel writes at most
    // that many and stores the count back in `len`.
    let rc = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            3,
            buf.as_mut_ptr().cast(),
            &mut len,
            null,
            0,
        )
    };
    // Fails only if the process exited or re-exec'd since the size query.
    (rc == 0).then(|| parse_procargs(buf.get(..len)?)).flatten()
}

/// KERN_PROCARGS2 layout: argc, the executable path, NUL padding, then the
/// NUL-terminated arguments (the environment follows and is not read).
fn parse_procargs(buf: &[u8]) -> Option<Vec<String>> {
    let (argc, rest) = buf.split_first_chunk::<4>()?;
    let argc = usize::try_from(i32::from_ne_bytes(*argc)).ok()?;
    let rest = &rest[rest.iter().position(|&b| b == 0)?..];
    let rest = &rest[rest.iter().position(|&b| b != 0)?..];
    Some(
        rest.split(|&b| b == 0)
            .take(argc)
            .map(|arg| String::from_utf8_lossy(arg).into_owned())
            .collect(),
    )
}

/// The first non-option argument of an `ssh` command line. Only that: the
/// remote command after it can hold secrets, and this text is logged.
fn ssh_destination(args: &[String]) -> Option<String> {
    // ssh's options that take a value (ssh.c getopt string).
    const WITH_VALUE: &str = "BbcDEeFIiJLlmOoPpQRSWw";
    let mut args = args.iter().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--" {
            return args.next().map(|d| printable(d));
        }
        let Some(flags) = arg.strip_prefix('-').filter(|f| !f.is_empty()) else {
            return Some(printable(arg));
        };
        // `-p 22` takes the next argument; `-p22` and `-vp22` carry it inline.
        if flags.find(|c| WITH_VALUE.contains(c)) == Some(flags.len() - 1) {
            args.next();
        }
    }
    None
}

/// The process chose this text and it lands in a prompt: no control
/// characters to fake extra lines with, and no unbounded length.
fn printable(text: &str) -> String {
    text.chars()
        .take(128)
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

fn parent_pid(pid: libc::pid_t) -> Option<libc::pid_t> {
    let mut info = std::mem::MaybeUninit::<libc::proc_bsdinfo>::zeroed();
    let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
    // SAFETY: `info` is writable for `size` bytes, and a zeroed proc_bsdinfo
    // (plain integers and byte arrays) is a valid value.
    let written = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTBSDINFO,
            0,
            info.as_mut_ptr().cast(),
            size,
        )
    };
    // Anything short of the full struct is a failure, not a partial answer.
    // SAFETY: zero-initialized above, so it is valid even if the call wrote nothing.
    (written == size).then(|| unsafe { info.assume_init() }.pbi_ppid as libc::pid_t)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn process(pid: libc::pid_t, path: Option<&str>) -> Process {
        Process {
            pid,
            path: path.map(PathBuf::from),
            destination: None,
        }
    }

    fn args(line: &str) -> Vec<String> {
        line.split(' ').map(str::to_string).collect()
    }

    #[test]
    fn names_where_an_ssh_is_connecting() {
        let mut ssh = process(812, Some("/usr/bin/ssh"));
        ssh.destination = Some("git@github.com".into());
        assert_eq!(
            describe_with(ssh, Some(process(790, Some("/usr/bin/git")))),
            "/usr/bin/ssh (pid 812) connecting to git@github.com, started by /usr/bin/git (pid 790)"
        );
    }

    #[test]
    fn only_an_executable_named_ssh_is_read_for_a_destination() {
        let dest = |path: Option<&str>| destination(path.map(str::as_ref), Some(args("x host")));
        assert_eq!(dest(Some("/usr/bin/ssh")), Some("host".to_string()));
        assert_eq!(dest(Some("/usr/bin/ssh-keygen")), None);
        assert_eq!(dest(Some("/opt/homebrew/bin/git")), None);
        assert_eq!(dest(None), None);
        assert_eq!(destination(Some("/usr/bin/ssh".as_ref()), None), None);
    }

    #[test]
    fn finds_the_destination_among_ssh_options() {
        let dest = |line| ssh_destination(&args(line));
        let host = Some("git@github.com".to_string());
        assert_eq!(dest("ssh git@github.com"), host);
        // The remote command is never part of it.
        assert_eq!(dest("ssh git@github.com mysql -psecret"), host);
        assert_eq!(dest("ssh -v -p 22 -o SendEnv=X git@github.com cmd"), host);
        assert_eq!(dest("ssh -p22 -vp 22 -4A git@github.com"), host);
        assert_eq!(dest("ssh -oProxyJump=jump -- git@github.com"), host);
        assert_eq!(dest("ssh -V"), None);
        assert_eq!(dest("ssh -p"), None);
        assert_eq!(dest("ssh"), None);
    }

    #[test]
    fn a_destination_cannot_forge_prompt_lines_or_run_on() {
        assert_eq!(
            ssh_destination(&["ssh".into(), "host\nApproved by\u{7}root".into()]),
            Some("host?Approved by?root".into())
        );
        let long = ssh_destination(&["ssh".into(), "h".repeat(500)]).unwrap();
        assert_eq!(long, "h".repeat(128));
    }

    #[test]
    fn reads_arguments_out_of_the_kernel_layout() {
        let mut buf = 2i32.to_ne_bytes().to_vec();
        buf.extend(b"/usr/bin/ssh\0\0\0ssh\0host\0HOME=/x\0");
        assert_eq!(parse_procargs(&buf), Some(args("ssh host")));
        assert_eq!(parse_procargs(&buf[..3]), None);
        assert_eq!(parse_procargs(&(-1i32).to_ne_bytes()), None);
        // No arguments after the path.
        assert_eq!(parse_procargs(&buf[..16]), None);
    }

    #[test]
    fn names_the_requester_and_its_parent() {
        assert_eq!(
            describe_with(
                process(812, Some("/usr/bin/ssh")),
                Some(process(790, Some("/opt/homebrew/bin/git")))
            ),
            "/usr/bin/ssh (pid 812), started by /opt/homebrew/bin/git (pid 790)"
        );
    }

    #[test]
    fn falls_back_to_the_pid_when_the_path_is_unknown() {
        assert_eq!(
            describe_with(process(812, None), Some(process(790, None))),
            "pid 812, started by pid 790"
        );
    }

    #[test]
    fn leaves_out_launchd_and_a_missing_parent() {
        let ssh = || process(812, Some("/usr/bin/ssh"));
        let expected = "/usr/bin/ssh (pid 812)";
        assert_eq!(
            describe_with(ssh(), Some(process(1, Some("/sbin/launchd")))),
            expected
        );
        assert_eq!(describe_with(ssh(), Some(process(0, None))), expected);
        assert_eq!(describe_with(ssh(), None), expected);
    }

    /// The real kernel lookups, against the one process certain to exist.
    #[test]
    fn looks_up_this_process_and_its_parent() {
        let pid = std::process::id() as libc::pid_t;
        assert_eq!(
            executable_path(pid).as_deref(),
            Some(
                std::env::current_exe()
                    .unwrap()
                    .canonicalize()
                    .unwrap()
                    .as_path()
            )
        );
        assert_eq!(
            parent_pid(pid),
            Some(std::os::unix::process::parent_id() as libc::pid_t)
        );
        assert_eq!(arguments(pid), Some(std::env::args().collect()));

        let described = describe(pid);
        assert!(
            described.starts_with(&format!(
                "{} (pid {pid})",
                executable_path(pid).unwrap().display()
            )),
            "{described}"
        );
    }

    #[test]
    fn a_pid_that_does_not_exist_resolves_to_nothing() {
        assert_eq!(executable_path(-1), None);
        assert_eq!(parent_pid(-1), None);
        assert_eq!(arguments(-1), None);
        assert_eq!(describe(-1), "pid -1");
    }
}
