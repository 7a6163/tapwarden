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
}

impl Process {
    fn lookup(pid: libc::pid_t) -> Self {
        Self {
            pid,
            path: executable_path(pid),
        }
    }
}

impl std::fmt::Display for Process {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.path {
            Some(path) => {
                let path = printable(&path.to_string_lossy());
                write!(f, "{path} (pid {})", self.pid)
            }
            None => write!(f, "pid {}", self.pid),
        }
    }
}

/// The connected process, as text for the human and as a key for `Grace`.
#[derive(Debug, PartialEq)]
pub struct Requester {
    /// For the prompt and the log, e.g.
    /// `/usr/bin/ssh (pid 812), started by /opt/homebrew/bin/git (pid 790)`.
    /// The parent is what tells a user-started `ssh` from one a script
    /// spawned. launchd (pid 1) is left out: it parents every orphan and says
    /// nothing. An `ssh` also gets the destination from its command line.
    pub description: String,
    /// What a grace approval extends to (`scope`), or `None` when there is
    /// not enough to tell this request from an unrelated one.
    pub scope: Option<String>,
    /// `description` without the command-line destination, for when the
    /// destination is known from a verified session binding instead.
    pub who: String,
    /// `scope` without the destination (`program`), to be completed with the
    /// verified one. `None` under the same rule as `scope`.
    pub program: Option<String>,
}

/// Look up the process `pid` and the one that started it.
pub fn identify(pid: libc::pid_t) -> Requester {
    let requester = Process::lookup(pid);
    let parent = parent_pid(pid).map(Process::lookup);
    let destination = destination(requester.path.as_deref(), || arguments(pid));
    let program = program(&requester, parent.as_ref());
    let is_ssh = is_ssh(requester.path.as_deref());
    let who = describe_with(requester, parent);
    Requester {
        scope: scope(program.as_deref(), is_ssh, destination.as_deref()),
        description: with_destination(who.clone(), destination),
        who,
        program,
    }
}

/// The same program, started by the same program — without pids, so the next
/// `git fetch` is the same as the last one. Both are something a same-uid
/// process can imitate: this keeps an approval from covering unrelated
/// requests by accident, not by attack.
///
/// `None` when a part is missing where it should exist: an unknown
/// executable or an unknown parent. What the prompt could not name, an
/// approval does not extend to.
fn program(requester: &Process, parent: Option<&Process>) -> Option<String> {
    let path = requester.path.as_deref()?.to_string_lossy();
    let parent = match parent.filter(|p| p.pid > 1) {
        Some(parent) => parent.path.as_deref()?.to_string_lossy(),
        None => "".into(),
    };
    // NUL cannot occur in a path or an argument, so the parts cannot run together.
    Some(format!("{path}\0{parent}"))
}

/// `program` going to the same place. An `ssh` whose destination is not
/// shown has no scope, under the same rule as `program`.
fn scope(program: Option<&str>, is_ssh: bool, destination: Option<&str>) -> Option<String> {
    if is_ssh && destination.is_none() {
        return None;
    }
    Some(format!("{}\0{}", program?, destination.unwrap_or("")))
}

fn is_ssh(path: Option<&std::path::Path>) -> bool {
    path.and_then(|p| p.file_name()) == Some("ssh".as_ref())
}

/// Worded as what the command line says, not where the signature goes: with
/// agent forwarding the same `ssh` relays requests the remote host makes.
/// Last, so a long one cannot push the parent out of a truncated notification.
fn with_destination(who: String, destination: Option<String>) -> String {
    match destination {
        Some(destination) => format!("{who}; ssh destination argument \"{destination}\""),
        None => who,
    }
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

/// The destination argument of the process at `path` — only for `ssh`, which
/// is what scp, sftp, git and rsync all spawn. `args` is not called for
/// anything else: a command line is not ours to read without a use for it.
///
/// The process chose this text and it lands in a prompt and the log, so one
/// that is not short, visible ASCII is not shown at all: cutting or escaping
/// it could hide the part after the last `@`, which is the host.
fn destination(
    path: Option<&std::path::Path>,
    args: impl FnOnce() -> Option<Vec<String>>,
) -> Option<String> {
    ssh_destination(&is_ssh(path).then(args).flatten()?)
        .filter(|d| d.len() <= 128 && d.bytes().all(|b| b.is_ascii_graphic()))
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

/// KERN_PROCARGS2 layout: argc, the executable path NUL-padded to 8 bytes,
/// then the NUL-terminated arguments (the environment follows and is not
/// read). The padding is computed, not skipped: an empty argv[0] looks like
/// one more NUL, and skipping it would shift an environment string in.
fn parse_procargs(buf: &[u8]) -> Option<Vec<String>> {
    let (argc, rest) = buf.split_first_chunk::<4>()?;
    let argc = usize::try_from(i32::from_ne_bytes(*argc)).ok()?;
    let path_len = rest.iter().position(|&b| b == 0)?;
    let rest = rest.get((path_len + 1).next_multiple_of(8)..)?;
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
            return args.next().cloned();
        }
        let Some(flags) = arg.strip_prefix('-').filter(|f| !f.is_empty()) else {
            return Some(arg.clone());
        };
        // `-p 22` takes the next argument; `-p22` and `-vp22` carry it inline.
        if flags.find(|c| WITH_VALUE.contains(c)) == Some(flags.len() - 1) {
            args.next();
        }
    }
    None
}

/// A path is chosen by whoever placed the binary and lands in a prompt and
/// the log: nothing that can start a line, reorder text or hide (control
/// characters, U+2028, bidi overrides, zero-width), while spaces and
/// non-ASCII letters in real folder names stay.
fn printable(text: &str) -> String {
    text.replace(
        |c: char| !(c.is_alphanumeric() || c.is_ascii_graphic() || c == ' '),
        "?",
    )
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
        }
    }

    fn args(line: &str) -> Vec<String> {
        line.split(' ').map(str::to_string).collect()
    }

    #[test]
    fn a_program_is_the_executable_and_its_parent_without_pids() {
        let ssh = |pid| process(pid, Some("/usr/bin/ssh"));
        let git = |pid| process(pid, Some("/usr/bin/git"));
        let fetch = program(&ssh(812), Some(&git(790)));
        assert_eq!(fetch.as_deref(), Some("/usr/bin/ssh\0/usr/bin/git"));
        // The next run of the same command is the same program.
        assert_eq!(program(&ssh(901), Some(&git(900))), fetch);

        let other_parent = program(&ssh(812), Some(&process(790, Some("/tmp/x"))));
        let other_program = program(&process(812, Some("/tmp/ssh")), Some(&git(790)));
        for other in [other_parent, other_program] {
            assert!(other.is_some() && other != fetch, "{other:?}");
        }
    }

    #[test]
    fn launchd_and_a_missing_parent_are_the_same_program() {
        let keygen = process(812, Some("/usr/bin/ssh-keygen"));
        let orphan = Some("/usr/bin/ssh-keygen\0".to_string());
        assert_eq!(program(&keygen, None), orphan);
        let launchd = process(1, Some("/sbin/launchd"));
        assert_eq!(program(&keygen, Some(&launchd)), orphan);
        assert_eq!(program(&keygen, Some(&process(0, None))), orphan);
    }

    #[test]
    fn there_is_no_program_for_what_the_prompt_could_not_name() {
        let zsh = process(790, Some("/bin/zsh"));
        assert_eq!(program(&process(812, None), Some(&zsh)), None);
        let ssh = process(812, Some("/usr/bin/ssh"));
        assert_eq!(program(&ssh, Some(&process(790, None))), None);
    }

    #[test]
    fn a_scope_is_the_program_and_its_destination() {
        let ssh = Some("/usr/bin/ssh\0/bin/zsh");
        assert_eq!(
            scope(ssh, true, Some("host")).as_deref(),
            Some("/usr/bin/ssh\0/bin/zsh\0host")
        );
        assert_ne!(
            scope(ssh, true, Some("prod")),
            scope(ssh, true, Some("host"))
        );
        // An ssh whose destination is not shown, and an unknown program.
        assert_eq!(scope(ssh, true, None), None);
        assert_eq!(scope(None, false, None), None);
        assert_eq!(scope(None, true, Some("host")), None);
        assert_eq!(
            scope(Some("/usr/bin/ssh-keygen\0"), false, None).as_deref(),
            Some("/usr/bin/ssh-keygen\0\0")
        );
    }

    #[test]
    fn the_destination_is_quoted_as_an_argument_after_the_parent() {
        let who = || "/usr/bin/ssh (pid 812), started by /usr/bin/git (pid 790)".to_string();
        assert_eq!(
            with_destination(who(), Some("git@github.com".into())),
            "/usr/bin/ssh (pid 812), started by /usr/bin/git (pid 790); \
             ssh destination argument \"git@github.com\""
        );
        assert_eq!(with_destination(who(), None), who());
    }

    #[test]
    fn only_an_executable_named_ssh_has_its_arguments_read() {
        let ssh = |line: &str| destination(Some("/usr/bin/ssh".as_ref()), || Some(args(line)));
        assert_eq!(ssh("ssh -p 22 host cmd"), Some("host".to_string()));
        assert_eq!(destination(Some("/usr/bin/ssh".as_ref()), || None), None);
        for other in [Some("/usr/bin/ssh-keygen"), Some("/usr/bin/git"), None] {
            // Arguments that would give a destination, were they read.
            let read = || Some(args("ssh host"));
            assert_eq!(destination(other.map(str::as_ref), read), None);
        }
    }

    /// Shown whole or not at all: no escaping or cutting that could leave a
    /// believable prefix of something else.
    #[test]
    fn a_destination_that_is_not_short_visible_ascii_is_not_shown() {
        let ssh = |dest: String| {
            destination(Some("/usr/bin/ssh".as_ref()), || {
                Some(vec!["ssh".into(), dest])
            })
        };
        assert_eq!(ssh("h".repeat(128)), Some("h".repeat(128)));
        assert_eq!(ssh("h".repeat(129)), None);
        for forged in ["a\nb", "a b", "a\u{2028}b", "a\u{202e}b", "a\u{200b}b", "é"] {
            assert_eq!(ssh(forged.to_string()), None, "{forged:?}");
        }
    }

    #[test]
    fn a_path_cannot_forge_prompt_or_log_lines() {
        let forged = process(7, Some("/tmp/x\ndenied\u{2028}\u{202e}\u{200b}/ssh"));
        assert_eq!(forged.to_string(), "/tmp/x?denied???/ssh (pid 7)");
        let real = process(7, Some("/Users/z/Application Support/工具/ssh"));
        assert_eq!(
            real.to_string(),
            "/Users/z/Application Support/工具/ssh (pid 7)"
        );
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
    fn reads_arguments_out_of_the_kernel_layout() {
        let mut buf = 2i32.to_ne_bytes().to_vec();
        buf.extend(b"/usr/bin/ssh\0\0\0\0ssh\0host\0HOME=/x\0");
        assert_eq!(parse_procargs(&buf), Some(args("ssh host")));
        // An empty argv[0] stays an argument instead of pulling HOME in.
        let mut empty = 2i32.to_ne_bytes().to_vec();
        empty.extend(b"/usr/bin/ssh\0\0\0\0\0host\0HOME=/x\0");
        assert_eq!(parse_procargs(&empty), Some(args(" host")));
        // Cut off inside the padding.
        assert_eq!(parse_procargs(&buf[..18]), None);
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

        let exe = executable_path(pid).unwrap();
        let parent = executable_path(parent_pid(pid).unwrap()).unwrap();
        let found = identify(pid);
        assert!(
            found
                .description
                .starts_with(&format!("{} (pid {pid})", exe.display())),
            "{found:?}"
        );
        let program = format!("{}\0{}", exe.display(), parent.display());
        assert_eq!(found.scope, Some(format!("{program}\0")));
        assert_eq!(found.program, Some(program));
        assert_eq!(found.who, found.description);
    }

    #[test]
    fn a_pid_that_does_not_exist_resolves_to_nothing() {
        assert_eq!(executable_path(-1), None);
        assert_eq!(parent_pid(-1), None);
        assert_eq!(arguments(-1), None);
        assert_eq!(
            identify(-1),
            Requester {
                description: "pid -1".into(),
                scope: None,
                who: "pid -1".into(),
                program: None,
            }
        );
    }
}
