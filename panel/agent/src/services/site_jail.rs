//! Namespace jail for per-site SSH sessions and browser terminals.
//!
//! Two entry points share one jail layout:
//! - SSH (`dockpanel-agent --ssh-jail`): runs as the site's unprivileged
//!   Linux account (`sftp{uid}:sftpg{gid}`) via OpenSSH `ForceCommand` and
//!   execs `/usr/bin/bwrap`.
//! - Browser terminal (`prepare_terminal_jail` / `enter_terminal_jail`):
//!   runs inside the forked child of `routes::terminal::open_pty_shell`
//!   before dropping privileges, using `unshare(CLONE_NEWNS | CLONE_NEWPID |
//!   CLONE_NEWIPC)` and `pivot_root` so it works inside `dockpanel-agent`'s
//!   existing systemd sandbox (`RestrictNamespaces=~user`, `ProtectHostname=yes`).
//!
//! Host read-only path discovery is kept strictly separate from any filesystem
//! writes (and `enter_terminal_jail` uses raw `libc` calls only) so the agent
//! stays async-signal-safe after `fork()` and `tests/agent-sandbox-paths-pin-e2e.sh`
//! never mistakes read-only bind sources for writable agent paths.

use std::ffi::CString;
use std::path::{Component, Path, PathBuf};

pub const SSH_JAIL_FLAG: &str = "--ssh-jail";
pub const BWRAP_BIN: &str = "/usr/bin/bwrap";
const WEBROOT: &str = "/var/www";
const JAIL_HOME_PREFIX: &str = "/var/dockpanel-sftp/";
const DEFAULT_TERM: &str = "xterm-256color";
const DEFAULT_PATH: &str = "/usr/local/bin:/usr/bin:/bin";
const DEFAULT_SHELL: &str = "/bin/bash";
const FALLBACK_SHELL: &str = "/bin/sh";

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const ETC_ALLOWLIST: &[&str] = &[
    "resolv.conf",
    "hosts",
    "hostname",
    "nsswitch.conf",
    "localtime",
    "timezone",
    "locale.conf",
    "default/locale",
    "ld.so.cache",
    "ld.so.conf",
    "ld.so.conf.d",
    "alternatives",
    "ssl",
    "pki",
    "ca-certificates",
    "ca-certificates.conf",
    "terminfo",
    "gitconfig",
    "mime.types",
    "protocols",
    "services",
    "rpc",
    "php.ini",
    "php.d",
];

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const ROOT_ENTRIES: &[&str] = &["bin", "sbin", "lib", "lib64", "lib32"];

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const SFTP_SERVER_CANDIDATES: &[&str] = &[
    "/usr/lib/openssh/sftp-server",
    "/usr/libexec/openssh/sftp-server",
    "/usr/lib/ssh/sftp-server",
    "/usr/libexec/sftp-server",
];

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const MYSQL_SOCKET: &str = "/run/mysqld/mysqld.sock";

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const TERMINAL_STAGING_ROOT: &str = "/tmp/.dp-site-jail";

/// Rejects field separators and control bytes that would corrupt passwd/group lines.
fn validate_passwd_field(value: &str, label: &str) -> Result<(), String> {
    if value.is_empty()
        || value
            .bytes()
            .any(|b| matches!(b, b':' | b'\n' | b'\r' | b'\0'))
    {
        return Err(format!("invalid {label} for synthetic passwd/group"));
    }
    Ok(())
}

/// Synthetic `/etc/passwd` hiding every other system and tenant account.
pub fn synthetic_passwd(
    username: &str,
    uid: u32,
    gid: u32,
    site_dir: &str,
) -> Result<String, String> {
    validate_passwd_field(username, "username")?;
    validate_passwd_field(site_dir, "site directory")?;
    if !site_dir.starts_with('/') {
        return Err("site directory must be absolute".into());
    }
    Ok(format!(
        "root:x:0:0:root:/root:/usr/sbin/nologin\n\
         nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n\
         {username}:x:{uid}:{gid}:{username}:{site_dir}:/bin/bash\n"
    ))
}

/// Synthetic `/etc/group` exposing only root, nogroup, and the site's group.
pub fn synthetic_group(groupname: &str, gid: u32) -> Result<String, String> {
    validate_passwd_field(groupname, "groupname")?;
    Ok(format!(
        "root:x:0:\n\
         nogroup:x:65534:\n\
         {groupname}:x:{gid}:\n"
    ))
}

/// Resolve `(username, groupname, domain)` from `/etc/passwd` for the calling
/// unprivileged site uid/gid. Fails closed for root, system users, or any
/// account whose home is not `/var/dockpanel-sftp/{valid-domain}`.
pub fn resolve_ssh_jail_caller(
    passwd_content: &str,
    uid: u32,
    gid: u32,
) -> Result<(String, String, String), String> {
    if uid == 0 || gid == 0 || uid < 1000 || gid < 1000 {
        return Err("SSH jail refuses root and system accounts".into());
    }
    let expected_user = format!("sftp{uid}");
    let expected_group = format!("sftpg{gid}");

    for line in passwd_content.lines() {
        let mut fields = line.split(':');
        let Some(name) = fields.next() else { continue };
        let _pw = fields.next();
        let Some(pw_uid) = fields.next().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        let Some(pw_gid) = fields.next().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        let _gecos = fields.next();
        let Some(home) = fields.next() else { continue };
        if name == expected_user && pw_uid == uid && pw_gid == gid {
            let domain = home
                .strip_prefix(JAIL_HOME_PREFIX)
                .ok_or_else(|| format!("home directory for {name} is not a site jail"))?;
            if domain.contains('/')
                || domain.contains('\0')
                || domain.contains("..")
                || !crate::routes::is_valid_domain(domain)
            {
                return Err(format!("invalid site domain in home for {name}"));
            }
            return Ok((expected_user, expected_group, domain.to_string()));
        }
    }
    Err(format!(
        "no DockPanel site account matches {expected_user} ({uid}:{gid})"
    ))
}

/// Verify `site_dir` is a real non-symlink directory owned by `(uid, _)` or by
/// `(0, gid)` (flat root-owned `.git` deploy sites).
pub fn verify_site_dir_ownership(site_dir: &Path, uid: u32, gid: u32) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::symlink_metadata(site_dir)
        .map_err(|e| format!("cannot stat {}: {e}", site_dir.display()))?;
    if !meta.file_type().is_dir() {
        return Err(format!("{} is not a real directory", site_dir.display()));
    }
    let owner_ok = meta.uid() == uid || (meta.uid() == 0 && meta.gid() == gid);
    if !owner_ok {
        return Err(format!(
            "{} ownership ({}:{}) does not match site account ({uid}:{gid})",
            site_dir.display(),
            meta.uid(),
            meta.gid()
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SshTargetCommand {
    Interactive { shell: String },
    Sftp { server: String, site_dir: String },
    Exec { shell: String, command: String },
}

impl SshTargetCommand {
    pub fn argv(&self) -> Vec<String> {
        match self {
            Self::Interactive { shell } => vec![shell.clone(), "-l".to_string()],
            Self::Sftp { server, site_dir } => {
                vec![server.clone(), "-d".to_string(), site_dir.clone()]
            }
            Self::Exec { shell, command } => {
                vec![shell.clone(), "-c".to_string(), command.clone()]
            }
        }
    }
}

/// Route `SSH_ORIGINAL_COMMAND` inside the jail to an interactive login shell,
/// `sftp-server -d /var/www/{domain}`, or `bash -c <command>`.
pub fn classify_ssh_command(
    orig: Option<&str>,
    site_dir: &str,
    shell: &str,
    sftp_server: Option<&str>,
) -> Result<SshTargetCommand, String> {
    let Some(raw) = orig else {
        return Ok(SshTargetCommand::Interactive {
            shell: shell.to_string(),
        });
    };
    if raw.contains('\0') {
        return Err("SSH_ORIGINAL_COMMAND contains NUL byte".into());
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(SshTargetCommand::Interactive {
            shell: shell.to_string(),
        });
    }
    let first = trimmed.split_whitespace().next().unwrap_or("");
    let is_sftp = matches!(
        first,
        "internal-sftp" | "/usr/lib/openssh/sftp-server" | "/usr/libexec/openssh/sftp-server"
    ) || first.ends_with("/sftp-server");
    if is_sftp {
        let server =
            sftp_server.ok_or_else(|| "sftp-server binary not found on host".to_string())?;
        return Ok(SshTargetCommand::Sftp {
            server: server.to_string(),
            site_dir: site_dir.to_string(),
        });
    }
    Ok(SshTargetCommand::Exec {
        shell: shell.to_string(),
        command: raw.to_string(),
    })
}

/// Keep only safe `TERM` characters so env injection cannot reach the jail.
pub fn sanitize_term(raw: Option<&str>) -> String {
    match raw.map(str::trim) {
        Some(t)
            if !t.is_empty()
                && t.len() <= 64
                && t.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')) =>
        {
            t.to_string()
        }
        _ => DEFAULT_TERM.to_string(),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostBindMount {
    pub src: String,
    pub dst: String,
    pub is_dir: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootSymlink {
    pub dst: String,
    pub target: String,
}

#[derive(Debug, Clone, Default)]
pub struct HostMountPlan {
    pub root_symlinks: Vec<RootSymlink>,
    pub root_binds: Vec<HostBindMount>,
    pub etc_binds: Vec<HostBindMount>,
    pub mysql_socket: Option<String>,
}

fn is_forbidden_etc_target(path: &Path) -> bool {
    let s = path.to_string_lossy();
    s.starts_with("/etc/dockpanel")
        || s.starts_with("/etc/ssh")
        || s.starts_with("/etc/nginx")
        || s.starts_with("/etc/systemd")
        || s.starts_with("/var/www")
        || s.starts_with("/root")
        || s.starts_with("/opt")
}

fn push_etc_entry(out: &mut Vec<HostBindMount>, etc_root: &Path, rel: &str, canonicalize: bool) {
    let src_path = etc_root.join(rel);
    let Ok(meta) = std::fs::symlink_metadata(&src_path) else {
        return;
    };
    let resolved = if canonicalize && meta.file_type().is_symlink() {
        let Ok(canon) = std::fs::canonicalize(&src_path) else {
            return;
        };
        if is_forbidden_etc_target(&canon) {
            return;
        }
        canon
    } else if meta.file_type().is_symlink() {
        let Ok(canon) = std::fs::canonicalize(&src_path) else {
            return;
        };
        if is_forbidden_etc_target(&canon) {
            return;
        }
        canon
    } else {
        src_path
    };
    let Ok(resolved_meta) = std::fs::metadata(&resolved) else {
        return;
    };
    if !resolved_meta.is_dir() && !resolved_meta.is_file() {
        return;
    }
    out.push(HostBindMount {
        src: resolved.to_string_lossy().into_owned(),
        dst: format!("/etc/{rel}"),
        is_dir: resolved_meta.is_dir(),
    });
}

fn discover_php_cli_etc(php_root: &Path, out: &mut Vec<HostBindMount>) {
    let Ok(entries) = std::fs::read_dir(php_root) else {
        return;
    };
    let mut versions: Vec<String> = entries
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().into_string().ok()?;
            let valid = !name.is_empty()
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'));
            (valid && e.file_type().is_ok_and(|t| t.is_dir())).then_some(name)
        })
        .collect();
    versions.sort();
    for ver in versions {
        for sub in ["cli", "mods-available"] {
            let p = php_root.join(&ver).join(sub);
            if std::fs::metadata(&p).is_ok_and(|m| m.is_dir()) {
                out.push(HostBindMount {
                    src: p.to_string_lossy().into_owned(),
                    dst: format!("/etc/php/{ver}/{sub}"),
                    is_dir: true,
                });
            }
        }
    }
}

fn discover_host_mounts() -> HostMountPlan {
    use std::os::unix::fs::FileTypeExt;
    let mut plan = HostMountPlan::default();

    for name in ROOT_ENTRIES {
        let path = Path::new("/").join(name);
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            if let Ok(target) = std::fs::read_link(&path) {
                plan.root_symlinks.push(RootSymlink {
                    dst: format!("/{name}"),
                    target: target.to_string_lossy().into_owned(),
                });
            }
        } else if meta.file_type().is_dir() {
            plan.root_binds.push(HostBindMount {
                src: format!("/{name}"),
                dst: format!("/{name}"),
                is_dir: true,
            });
        }
    }

    let etc_root = Path::new("/etc");
    for rel in ETC_ALLOWLIST {
        let canonicalize = matches!(*rel, "resolv.conf" | "localtime");
        push_etc_entry(&mut plan.etc_binds, etc_root, rel, canonicalize);
    }
    discover_php_cli_etc(Path::new("/etc/php"), &mut plan.etc_binds);

    if std::fs::symlink_metadata(MYSQL_SOCKET).is_ok_and(|m| m.file_type().is_socket()) {
        plan.mysql_socket = Some(MYSQL_SOCKET.to_string());
    }

    plan
}

/// Pure builder for `/usr/bin/bwrap` arguments so unit tests can assert every
/// mount, namespace flag, synthetic identity fd, and `--` separator.
#[allow(clippy::too_many_arguments)]
pub fn build_bwrap_args(
    domain: &str,
    username: &str,
    site_dir: &str,
    passwd_fd: i32,
    group_fd: i32,
    mounts: &HostMountPlan,
    term: &str,
    shell: &str,
    new_session: bool,
    target: &SshTargetCommand,
) -> Vec<String> {
    let mut args = vec![
        "--die-with-parent".to_string(),
        "--unshare-pid".to_string(),
        "--unshare-ipc".to_string(),
        "--unshare-uts".to_string(),
        "--hostname".to_string(),
        domain.to_string(),
    ];
    if new_session {
        args.push("--new-session".to_string());
    }

    args.extend(["--ro-bind", "/usr", "/usr"].map(String::from));
    for link in &mounts.root_symlinks {
        args.extend(["--symlink".into(), link.target.clone(), link.dst.clone()]);
    }
    for bind in &mounts.root_binds {
        args.extend(["--ro-bind".into(), bind.src.clone(), bind.dst.clone()]);
    }

    args.extend(
        [
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--tmpfs",
            "/tmp",
            "--tmpfs",
            "/run",
            "--dir",
            "/var",
            "--symlink",
            "/run",
            "/var/run",
            "--tmpfs",
            "/var/tmp",
            "--tmpfs",
            "/etc",
            "--ro-bind-data",
        ]
        .map(String::from),
    );
    args.push(passwd_fd.to_string());
    args.push("/etc/passwd".to_string());
    args.extend([
        "--ro-bind-data".to_string(),
        group_fd.to_string(),
        "/etc/group".to_string(),
    ]);

    for bind in &mounts.etc_binds {
        args.extend(["--ro-bind".into(), bind.src.clone(), bind.dst.clone()]);
    }
    if let Some(ref sock) = mounts.mysql_socket {
        args.extend(["--dir".into(), "/run/mysqld".into()]);
        args.extend(["--bind".into(), sock.clone(), sock.clone()]);
    }

    args.extend([
        "--dir".into(),
        WEBROOT.into(),
        "--bind".into(),
        site_dir.into(),
        site_dir.into(),
        "--chdir".into(),
        site_dir.into(),
        "--clearenv".into(),
        "--setenv".into(),
        "HOME".into(),
        site_dir.into(),
        "--setenv".into(),
        "USER".into(),
        username.into(),
        "--setenv".into(),
        "LOGNAME".into(),
        username.into(),
        "--setenv".into(),
        "SHELL".into(),
        shell.into(),
        "--setenv".into(),
        "PATH".into(),
        DEFAULT_PATH.into(),
        "--setenv".into(),
        "LANG".into(),
        "C.UTF-8".into(),
        "--setenv".into(),
        "TMPDIR".into(),
        "/tmp".into(),
        "--setenv".into(),
        "PWD".into(),
        site_dir.into(),
        "--setenv".into(),
        "TERM".into(),
        term.into(),
        "--".into(),
    ]);
    args.extend(target.argv());
    args
}

#[cfg(target_os = "linux")]
fn preferred_shell() -> &'static str {
    if Path::new(DEFAULT_SHELL).exists() {
        DEFAULT_SHELL
    } else {
        FALLBACK_SHELL
    }
}

#[cfg(target_os = "linux")]
fn find_sftp_server() -> Option<&'static str> {
    SFTP_SERVER_CANDIDATES
        .iter()
        .copied()
        .find(|p| Path::new(p).exists())
}

#[cfg(target_os = "linux")]
fn make_data_pipe(bytes: &[u8]) -> Result<i32, String> {
    let mut fds = [0i32; 2];
    if unsafe { libc::pipe2(fds.as_mut_ptr(), 0) } != 0 {
        return Err(format!("pipe2 failed: {}", std::io::Error::last_os_error()));
    }
    let (read_fd, write_fd) = (fds[0], fds[1]);
    let mut written = 0usize;
    while written < bytes.len() {
        let rc = unsafe {
            libc::write(
                write_fd,
                bytes[written..].as_ptr() as *const _,
                bytes.len() - written,
            )
        };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            unsafe {
                libc::close(read_fd);
                libc::close(write_fd);
            }
            return Err(format!("pipe write failed: {err}"));
        }
        written += rc as usize;
    }
    unsafe {
        libc::close(write_fd);
    }
    Ok(read_fd)
}

/// Entry point for `dockpanel-agent --ssh-jail` (OpenSSH `ForceCommand`).
/// Refuses root/system accounts and fails closed if any jail step fails.
#[cfg(target_os = "linux")]
pub fn run_ssh_jail(args: &[String]) -> i32 {
    use std::os::unix::process::CommandExt;

    if !args.is_empty() {
        eprintln!("dockpanel-agent {SSH_JAIL_FLAG}: unexpected arguments");
        return 2;
    }
    let uid = unsafe { libc::getuid() };
    let euid = unsafe { libc::geteuid() };
    let gid = unsafe { libc::getgid() };
    let egid = unsafe { libc::getegid() };
    if uid == 0 || euid == 0 || gid == 0 || egid == 0 || uid < 1000 || uid != euid || gid != egid {
        eprintln!("dockpanel-agent {SSH_JAIL_FLAG}: refusing to run as root or mismatched uid/gid");
        return 126;
    }
    if !Path::new(BWRAP_BIN).exists() {
        eprintln!("dockpanel-agent {SSH_JAIL_FLAG}: {BWRAP_BIN} is not installed");
        return 127;
    }

    let passwd_content = match std::fs::read_to_string("/etc/passwd") {
        Ok(p) => p,
        Err(e) => {
            eprintln!("dockpanel-agent {SSH_JAIL_FLAG}: cannot read passwd: {e}");
            return 127;
        }
    };
    let (username, groupname, domain) = match resolve_ssh_jail_caller(&passwd_content, uid, gid) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("dockpanel-agent {SSH_JAIL_FLAG}: {e}");
            return 126;
        }
    };
    let site_dir = format!("{WEBROOT}/{domain}");
    if let Err(e) = verify_site_dir_ownership(Path::new(&site_dir), uid, gid) {
        eprintln!("dockpanel-agent {SSH_JAIL_FLAG}: {e}");
        return 126;
    }

    let shell = preferred_shell();
    let orig = std::env::var("SSH_ORIGINAL_COMMAND").ok();
    let target = match classify_ssh_command(orig.as_deref(), &site_dir, shell, find_sftp_server()) {
        Ok(cmd) => cmd,
        Err(e) => {
            eprintln!("dockpanel-agent {SSH_JAIL_FLAG}: {e}");
            return 126;
        }
    };

    let synth_pw = match synthetic_passwd(&username, uid, gid, &site_dir) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("dockpanel-agent {SSH_JAIL_FLAG}: {e}");
            return 127;
        }
    };
    let synth_gr = match synthetic_group(&groupname, gid) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("dockpanel-agent {SSH_JAIL_FLAG}: {e}");
            return 127;
        }
    };
    let passwd_fd = match make_data_pipe(synth_pw.as_bytes()) {
        Ok(fd) => fd,
        Err(e) => {
            eprintln!("dockpanel-agent {SSH_JAIL_FLAG}: {e}");
            return 127;
        }
    };
    let group_fd = match make_data_pipe(synth_gr.as_bytes()) {
        Ok(fd) => fd,
        Err(e) => {
            unsafe { libc::close(passwd_fd) };
            eprintln!("dockpanel-agent {SSH_JAIL_FLAG}: {e}");
            return 127;
        }
    };

    let term = sanitize_term(std::env::var("TERM").ok().as_deref());
    let mounts = discover_host_mounts();
    let new_session = unsafe { libc::isatty(0) } != 1;
    let bwrap_args = build_bwrap_args(
        &domain,
        &username,
        &site_dir,
        passwd_fd,
        group_fd,
        &mounts,
        &term,
        shell,
        new_session,
        &target,
    );

    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        unsafe {
            libc::close(passwd_fd);
            libc::close(group_fd);
        }
        eprintln!("dockpanel-agent {SSH_JAIL_FLAG}: failed to set PR_SET_NO_NEW_PRIVS");
        return 127;
    }

    let err = std::process::Command::new(BWRAP_BIN)
        .args(&bwrap_args)
        .exec();
    unsafe {
        libc::close(passwd_fd);
        libc::close(group_fd);
    }
    eprintln!("dockpanel-agent {SSH_JAIL_FLAG}: failed to exec {BWRAP_BIN}: {err}");
    127
}

#[cfg(not(target_os = "linux"))]
pub fn run_ssh_jail(_args: &[String]) -> i32 {
    eprintln!("dockpanel-agent {SSH_JAIL_FLAG}: Linux namespaces are required");
    127
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub struct TerminalBind {
    src: CString,
    dst: CString,
    is_dir: bool,
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub struct TerminalSymlink {
    target: CString,
    linkpath: CString,
}

/// Precomputed, allocation-free plan consumed inside the forked terminal child.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub struct TerminalJailPlan {
    newroot: CString,
    oldroot: CString,
    site_dir: CString,
    proc_dir: CString,
    dev_dir: CString,
    dev_shm: CString,
    tmp_dir: CString,
    run_dir: CString,
    etc_dir: CString,
    var_tmp_dir: CString,
    passwd_path: CString,
    group_path: CString,
    passwd_bytes: Vec<u8>,
    group_bytes: Vec<u8>,
    dirs: Vec<CString>,
    symlinks: Vec<TerminalSymlink>,
    ro_binds: Vec<TerminalBind>,
    dev_binds: Vec<TerminalBind>,
    rw_binds: Vec<TerminalBind>,
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn cstr(s: &str, label: &str) -> Result<CString, String> {
    CString::new(s).map_err(|_| format!("invalid NUL byte in {label}"))
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn push_parent_dirs(base: &Path, abs_dst: &str, include_leaf: bool, out: &mut Vec<PathBuf>) {
    let rel = abs_dst.trim_start_matches('/');
    let comps: Vec<_> = Path::new(rel)
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s),
            _ => None,
        })
        .collect();
    let count = if include_leaf {
        comps.len()
    } else {
        comps.len().saturating_sub(1)
    };
    let mut cur = base.to_path_buf();
    for part in comps.into_iter().take(count) {
        cur.push(part);
        if !out.contains(&cur) {
            out.push(cur.clone());
        }
    }
}

/// Prepare all mount paths and synthetic passwd/group bytes before `fork()`.
pub fn prepare_terminal_jail(
    domain: &str,
    username: &str,
    groupname: &str,
    uid: u32,
    gid: u32,
) -> Result<TerminalJailPlan, String> {
    if !crate::routes::is_valid_domain(domain) {
        return Err("cannot open a site shell: invalid domain".into());
    }
    let site_dir = format!("{WEBROOT}/{domain}");
    verify_site_dir_ownership(Path::new(&site_dir), uid, gid)?;
    let passwd_bytes = synthetic_passwd(username, uid, gid, &site_dir)?.into_bytes();
    let group_bytes = synthetic_group(groupname, gid)?.into_bytes();
    let mounts = discover_host_mounts();
    let base = Path::new(TERMINAL_STAGING_ROOT);

    let mut dir_paths: Vec<PathBuf> = Vec::new();
    for d in [
        "/usr",
        "/proc",
        "/dev",
        "/dev/shm",
        "/tmp",
        "/run",
        "/etc",
        "/var",
        "/var/tmp",
        "/.oldroot",
        &site_dir,
    ] {
        push_parent_dirs(base, d, true, &mut dir_paths);
    }

    let mut ro_binds = vec![TerminalBind {
        src: cstr("/usr", "usr")?,
        dst: cstr(&format!("{TERMINAL_STAGING_ROOT}/usr"), "jail usr")?,
        is_dir: true,
    }];
    for b in &mounts.root_binds {
        push_parent_dirs(base, &b.dst, true, &mut dir_paths);
        ro_binds.push(TerminalBind {
            src: cstr(&b.src, "root bind src")?,
            dst: cstr(
                &format!("{TERMINAL_STAGING_ROOT}{}", b.dst),
                "root bind dst",
            )?,
            is_dir: true,
        });
    }
    for b in &mounts.etc_binds {
        push_parent_dirs(base, &b.dst, b.is_dir, &mut dir_paths);
        ro_binds.push(TerminalBind {
            src: cstr(&b.src, "etc bind src")?,
            dst: cstr(&format!("{TERMINAL_STAGING_ROOT}{}", b.dst), "etc bind dst")?,
            is_dir: b.is_dir,
        });
    }

    let mut symlinks = Vec::new();
    for l in &mounts.root_symlinks {
        symlinks.push(TerminalSymlink {
            target: cstr(&l.target, "root symlink target")?,
            linkpath: cstr(
                &format!("{TERMINAL_STAGING_ROOT}{}", l.dst),
                "root symlink dst",
            )?,
        });
    }
    symlinks.push(TerminalSymlink {
        target: cstr("/run", "var/run target")?,
        linkpath: cstr(&format!("{TERMINAL_STAGING_ROOT}/var/run"), "var/run link")?,
    });

    let mut dev_binds = Vec::new();
    for dev in ["null", "zero", "full", "random", "urandom", "tty"] {
        let src = format!("/dev/{dev}");
        if Path::new(&src).exists() {
            dev_binds.push(TerminalBind {
                src: cstr(&src, "dev src")?,
                dst: cstr(&format!("{TERMINAL_STAGING_ROOT}{src}"), "dev dst")?,
                is_dir: false,
            });
        }
    }

    let mut rw_binds = Vec::new();
    if let Some(ref sock) = mounts.mysql_socket {
        push_parent_dirs(base, sock, false, &mut dir_paths);
        rw_binds.push(TerminalBind {
            src: cstr(sock, "mysql socket src")?,
            dst: cstr(
                &format!("{TERMINAL_STAGING_ROOT}{sock}"),
                "mysql socket dst",
            )?,
            is_dir: false,
        });
    }
    rw_binds.push(TerminalBind {
        src: cstr(&site_dir, "site dir src")?,
        dst: cstr(
            &format!("{TERMINAL_STAGING_ROOT}{site_dir}"),
            "site dir dst",
        )?,
        is_dir: true,
    });

    let dirs = dir_paths
        .into_iter()
        .map(|p| cstr(&p.to_string_lossy(), "jail dir"))
        .collect::<Result<Vec<_>, _>>()?;

    Ok(TerminalJailPlan {
        newroot: cstr(TERMINAL_STAGING_ROOT, "newroot")?,
        oldroot: cstr(&format!("{TERMINAL_STAGING_ROOT}/.oldroot"), "oldroot")?,
        site_dir: cstr(&site_dir, "site_dir")?,
        proc_dir: cstr(&format!("{TERMINAL_STAGING_ROOT}/proc"), "proc")?,
        dev_dir: cstr(&format!("{TERMINAL_STAGING_ROOT}/dev"), "dev")?,
        dev_shm: cstr(&format!("{TERMINAL_STAGING_ROOT}/dev/shm"), "dev/shm")?,
        tmp_dir: cstr(&format!("{TERMINAL_STAGING_ROOT}/tmp"), "tmp")?,
        run_dir: cstr(&format!("{TERMINAL_STAGING_ROOT}/run"), "run")?,
        etc_dir: cstr(&format!("{TERMINAL_STAGING_ROOT}/etc"), "etc")?,
        var_tmp_dir: cstr(&format!("{TERMINAL_STAGING_ROOT}/var/tmp"), "var/tmp")?,
        passwd_path: cstr(&format!("{TERMINAL_STAGING_ROOT}/etc/passwd"), "passwd")?,
        group_path: cstr(&format!("{TERMINAL_STAGING_ROOT}/etc/group"), "group")?,
        passwd_bytes,
        group_bytes,
        dirs,
        symlinks,
        ro_binds,
        dev_binds,
        rw_binds,
    })
}

#[cfg(target_os = "linux")]
unsafe fn write_file_raw(path: &CString, bytes: &[u8], mode: libc::mode_t) -> bool {
    let fd = unsafe {
        libc::open(
            path.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC | libc::O_CLOEXEC,
            mode as libc::c_uint,
        )
    };
    if fd < 0 {
        return false;
    }
    let mut written = 0usize;
    while written < bytes.len() {
        let rc = unsafe {
            libc::write(
                fd,
                bytes[written..].as_ptr() as *const _,
                bytes.len() - written,
            )
        };
        if rc < 0 {
            if unsafe { *libc::__errno_location() } == libc::EINTR {
                continue;
            }
            unsafe { libc::close(fd) };
            return false;
        }
        written += rc as usize;
    }
    unsafe { libc::fchmod(fd, mode) };
    unsafe { libc::close(fd) == 0 }
}

#[cfg(target_os = "linux")]
unsafe fn touch_mountpoint(path: &CString) -> bool {
    let fd = unsafe {
        libc::open(
            path.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_CLOEXEC,
            0o644 as libc::c_uint,
        )
    };
    if fd < 0 {
        return false;
    }
    unsafe { libc::close(fd) == 0 }
}

#[cfg(target_os = "linux")]
unsafe fn mount_tmpfs(
    target: &std::ffi::CStr,
    flags: libc::c_ulong,
    opts: &std::ffi::CStr,
) -> bool {
    let fstype = c"tmpfs";
    unsafe {
        libc::mount(
            fstype.as_ptr(),
            target.as_ptr(),
            fstype.as_ptr(),
            flags,
            opts.as_ptr() as *const _,
        ) == 0
    }
}

#[cfg(target_os = "linux")]
unsafe fn bind_mount(
    src: &CString,
    dst: &CString,
    flags: libc::c_ulong,
    remount_flags: libc::c_ulong,
) -> bool {
    if unsafe {
        libc::mount(
            src.as_ptr(),
            dst.as_ptr(),
            std::ptr::null(),
            flags,
            std::ptr::null(),
        )
    } != 0
    {
        return false;
    }
    unsafe {
        libc::mount(
            std::ptr::null(),
            dst.as_ptr(),
            std::ptr::null(),
            remount_flags,
            std::ptr::null(),
        ) == 0
    }
}

/// Enter the isolated mount/PID/IPC namespace jail in the forked child BEFORE
/// dropping privileges. On success, returns inside the jail's PID-1 child so
/// the caller immediately drops to `(uid, gid)` and execs the shell.
///
/// The outer child stays alive only to reap PID 1 and forward its exit code;
/// `PR_SET_PDEATHSIG(SIGKILL)` ensures killing the outer child (e.g. panic
/// button) tears down the entire PID namespace.
#[cfg(target_os = "linux")]
pub unsafe fn enter_terminal_jail(plan: &TerminalJailPlan) -> Result<(), &'static [u8]> {
    const ERR_UNSHARE: &[u8] = b"dockpanel: refusing to open shell (namespace unshare failed)\r\n";
    const ERR_MOUNT: &[u8] = b"dockpanel: refusing to open shell (jail mount setup failed)\r\n";
    const ERR_PIVOT: &[u8] = b"dockpanel: refusing to open shell (jail pivot_root failed)\r\n";
    const ERR_FORK: &[u8] = b"dockpanel: refusing to open shell (jail init fork failed)\r\n";

    // No CLONE_NEWUTS: dockpanel-agent.service sets ProtectHostname=yes.
    if unsafe { libc::unshare(libc::CLONE_NEWNS | libc::CLONE_NEWPID | libc::CLONE_NEWIPC) } != 0 {
        return Err(ERR_UNSHARE);
    }
    let root = c"/";
    if unsafe {
        libc::mount(
            std::ptr::null(),
            root.as_ptr(),
            std::ptr::null(),
            libc::MS_REC | libc::MS_PRIVATE,
            std::ptr::null(),
        )
    } != 0
    {
        return Err(ERR_MOUNT);
    }

    let rc = unsafe { libc::mkdir(plan.newroot.as_ptr(), 0o755) };
    if rc != 0 && unsafe { *libc::__errno_location() } != libc::EEXIST {
        return Err(ERR_MOUNT);
    }
    let root_opts = c"size=64m,mode=0755";
    if !unsafe { mount_tmpfs(&plan.newroot, libc::MS_NOSUID | libc::MS_NODEV, root_opts) } {
        return Err(ERR_MOUNT);
    }

    for dir in &plan.dirs {
        let mk = unsafe { libc::mkdir(dir.as_ptr(), 0o755) };
        if mk != 0 && unsafe { *libc::__errno_location() } != libc::EEXIST {
            return Err(ERR_MOUNT);
        }
    }
    for link in &plan.symlinks {
        if unsafe { libc::symlink(link.target.as_ptr(), link.linkpath.as_ptr()) } != 0
            && unsafe { *libc::__errno_location() } != libc::EEXIST
        {
            return Err(ERR_MOUNT);
        }
    }

    // Fresh writable temp mounts & minimal /dev.
    let tmp_opts = c"size=256m,mode=1777";
    let var_tmp_opts = c"size=128m,mode=1777";
    let shm_opts = c"size=64m,mode=1777";
    let run_opts = c"size=16m,mode=0755";
    let etc_opts = c"size=16m,mode=0755";
    let dev_opts = c"size=4m,mode=0755";
    if !unsafe { mount_tmpfs(&plan.dev_dir, libc::MS_NOSUID | libc::MS_NOEXEC, dev_opts) }
        || unsafe { libc::mkdir(plan.dev_shm.as_ptr(), 0o1777) } != 0
        || !unsafe {
            mount_tmpfs(
                &plan.dev_shm,
                libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
                shm_opts,
            )
        }
        || !unsafe { mount_tmpfs(&plan.tmp_dir, libc::MS_NOSUID | libc::MS_NODEV, tmp_opts) }
        || !unsafe {
            mount_tmpfs(
                &plan.var_tmp_dir,
                libc::MS_NOSUID | libc::MS_NODEV,
                var_tmp_opts,
            )
        }
        || !unsafe {
            mount_tmpfs(
                &plan.run_dir,
                libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
                run_opts,
            )
        }
        || !unsafe {
            mount_tmpfs(
                &plan.etc_dir,
                libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
                etc_opts,
            )
        }
    {
        return Err(ERR_MOUNT);
    }
    for dev in &plan.dev_binds {
        if !unsafe { touch_mountpoint(&dev.dst) }
            || !unsafe {
                bind_mount(
                    &dev.src,
                    &dev.dst,
                    libc::MS_BIND,
                    libc::MS_BIND | libc::MS_REMOUNT | libc::MS_NOSUID | libc::MS_NOEXEC,
                )
            }
        {
            return Err(ERR_MOUNT);
        }
    }

    // Re-create /etc subdirectories and /run/mysqld inside their fresh tmpfs mounts.
    for dir in &plan.dirs {
        let mk = unsafe { libc::mkdir(dir.as_ptr(), 0o755) };
        if mk != 0 && unsafe { *libc::__errno_location() } != libc::EEXIST {
            return Err(ERR_MOUNT);
        }
    }

    // Synthetic passwd/group before locking /etc read-only.
    if !unsafe { write_file_raw(&plan.passwd_path, &plan.passwd_bytes, 0o444) }
        || !unsafe { write_file_raw(&plan.group_path, &plan.group_bytes, 0o444) }
    {
        return Err(ERR_MOUNT);
    }

    for bind in &plan.ro_binds {
        if !bind.is_dir && !unsafe { touch_mountpoint(&bind.dst) } {
            return Err(ERR_MOUNT);
        }
        let bind_flags = if bind.is_dir {
            libc::MS_BIND | libc::MS_REC
        } else {
            libc::MS_BIND
        };
        let remount_flags =
            libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV;
        if !unsafe { bind_mount(&bind.src, &bind.dst, bind_flags, remount_flags) } {
            return Err(ERR_MOUNT);
        }
    }

    // Lock the synthetic /etc tmpfs read-only.
    if unsafe {
        libc::mount(
            std::ptr::null(),
            plan.etc_dir.as_ptr(),
            std::ptr::null(),
            libc::MS_BIND
                | libc::MS_REMOUNT
                | libc::MS_RDONLY
                | libc::MS_NOSUID
                | libc::MS_NODEV
                | libc::MS_NOEXEC,
            std::ptr::null(),
        )
    } != 0
    {
        return Err(ERR_MOUNT);
    }

    // Writable binds: optional MySQL socket and the site's own /var/www/{domain}.
    for bind in &plan.rw_binds {
        if !bind.is_dir && !unsafe { touch_mountpoint(&bind.dst) } {
            return Err(ERR_MOUNT);
        }
        let bind_flags = if bind.is_dir {
            libc::MS_BIND | libc::MS_REC
        } else {
            libc::MS_BIND
        };
        let remount_flags = libc::MS_BIND | libc::MS_REMOUNT | libc::MS_NOSUID | libc::MS_NODEV;
        if !unsafe { bind_mount(&bind.src, &bind.dst, bind_flags, remount_flags) } {
            return Err(ERR_MOUNT);
        }
    }

    let outer_pid = unsafe { libc::getpid() };
    let inner = unsafe { libc::fork() };
    if inner < 0 {
        return Err(ERR_FORK);
    }
    if inner > 0 {
        let mut status: libc::c_int = 0;
        loop {
            let w = unsafe { libc::waitpid(inner, &mut status, 0) };
            if w < 0 && unsafe { *libc::__errno_location() } == libc::EINTR {
                continue;
            }
            break;
        }
        let code = if libc::WIFEXITED(status) {
            libc::WEXITSTATUS(status)
        } else if libc::WIFSIGNALED(status) {
            128 + libc::WTERMSIG(status)
        } else {
            1
        };
        unsafe { libc::_exit(code) };
    }

    // Inner process is PID 1 of the new PID namespace.
    unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) };
    if unsafe { libc::getppid() } != outer_pid {
        unsafe { libc::_exit(1) };
    }

    let proc_fstype = c"proc";
    if unsafe {
        libc::mount(
            proc_fstype.as_ptr(),
            plan.proc_dir.as_ptr(),
            proc_fstype.as_ptr(),
            libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
            std::ptr::null(),
        )
    } != 0
    {
        return Err(ERR_MOUNT);
    }

    if unsafe {
        libc::syscall(
            libc::SYS_pivot_root,
            plan.newroot.as_ptr(),
            plan.oldroot.as_ptr(),
        )
    } != 0
    {
        return Err(ERR_PIVOT);
    }
    if unsafe { libc::chdir(root.as_ptr()) } != 0 {
        return Err(ERR_PIVOT);
    }
    let oldroot_post = c"/.oldroot";
    if unsafe { libc::umount2(oldroot_post.as_ptr(), libc::MNT_DETACH) } != 0 {
        return Err(ERR_PIVOT);
    }
    let _ = unsafe { libc::rmdir(oldroot_post.as_ptr()) };
    if unsafe { libc::chdir(plan.site_dir.as_ptr()) } != 0 {
        return Err(ERR_PIVOT);
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub unsafe fn enter_terminal_jail(_plan: &TerminalJailPlan) -> Result<(), &'static [u8]> {
    Err(b"dockpanel: refusing to open shell (Linux namespaces required)\r\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_only_matching_site_account_from_passwd() {
        let passwd = "\
root:x:0:0:root:/root:/bin/bash\n\
www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n\
sftp30001:x:30001:30001::/var/dockpanel-sftp/beta.example.test:/bin/sh\n\
sftp30002:x:30002:30002::/var/www/evil.test:/bin/sh\n\
sftp30003:x:30003:30003::/var/dockpanel-sftp/../etc:/bin/sh\n\
sftp30004:x:30004:30004::/var/dockpanel-sftp/a.com/sub:/bin/sh\n";

        assert_eq!(
            resolve_ssh_jail_caller(passwd, 30001, 30001).unwrap(),
            (
                "sftp30001".to_string(),
                "sftpg30001".to_string(),
                "beta.example.test".to_string(),
            )
        );
        assert!(resolve_ssh_jail_caller(passwd, 0, 0).is_err());
        assert!(resolve_ssh_jail_caller(passwd, 33, 33).is_err());
        assert!(resolve_ssh_jail_caller(passwd, 30002, 30002).is_err());
        assert!(resolve_ssh_jail_caller(passwd, 30003, 30003).is_err());
        assert!(resolve_ssh_jail_caller(passwd, 30004, 30004).is_err());
        assert!(resolve_ssh_jail_caller(passwd, 30099, 30099).is_err());
    }

    #[test]
    fn synthetic_passwd_and_group_hide_other_accounts_and_reject_injection() {
        let pw = synthetic_passwd("sftp30001", 30001, 30001, "/var/www/beta.example.test").unwrap();
        assert!(pw.contains("root:x:0:0:root:/root:/usr/sbin/nologin\n"));
        assert!(
            pw.contains("sftp30001:x:30001:30001:sftp30001:/var/www/beta.example.test:/bin/bash\n")
        );
        assert!(!pw.contains("www-data"));
        assert!(!pw.contains("sftp30002"));

        let gr = synthetic_group("sftpg30001", 30001).unwrap();
        assert!(gr.contains("sftpg30001:x:30001:\n"));
        assert!(!gr.contains("www-data"));

        assert!(synthetic_passwd("sftp:bad", 30001, 30001, "/var/www/a.test").is_err());
        assert!(synthetic_passwd("sftp30001", 30001, 30001, "relative").is_err());
        assert!(synthetic_group("bad\ngroup", 30001).is_err());
    }

    #[test]
    fn classifies_interactive_sftp_and_exec_commands() {
        let s = "/var/www/beta.example.test";
        assert_eq!(
            classify_ssh_command(None, s, "/bin/bash", Some("/usr/lib/openssh/sftp-server"))
                .unwrap(),
            SshTargetCommand::Interactive {
                shell: "/bin/bash".into()
            }
        );
        assert_eq!(
            classify_ssh_command(
                Some("   "),
                s,
                "/bin/bash",
                Some("/usr/lib/openssh/sftp-server")
            )
            .unwrap(),
            SshTargetCommand::Interactive {
                shell: "/bin/bash".into()
            }
        );
        assert_eq!(
            classify_ssh_command(
                Some("internal-sftp"),
                s,
                "/bin/bash",
                Some("/usr/lib/openssh/sftp-server")
            )
            .unwrap(),
            SshTargetCommand::Sftp {
                server: "/usr/lib/openssh/sftp-server".into(),
                site_dir: s.into()
            }
        );
        assert_eq!(
            classify_ssh_command(
                Some("/usr/libexec/openssh/sftp-server"),
                s,
                "/bin/bash",
                Some("/usr/lib/openssh/sftp-server")
            )
            .unwrap(),
            SshTargetCommand::Sftp {
                server: "/usr/lib/openssh/sftp-server".into(),
                site_dir: s.into()
            }
        );
        assert!(classify_ssh_command(Some("internal-sftp"), s, "/bin/bash", None).is_err());
        assert_eq!(
            classify_ssh_command(Some("git-upload-pack 'repo'"), s, "/bin/bash", None).unwrap(),
            SshTargetCommand::Exec {
                shell: "/bin/bash".into(),
                command: "git-upload-pack 'repo'".into()
            }
        );
        assert!(classify_ssh_command(Some("ls\0id"), s, "/bin/bash", None).is_err());
    }

    #[test]
    fn bwrap_args_isolate_namespaces_and_separate_command_with_double_dash() {
        let mounts = HostMountPlan {
            root_symlinks: vec![RootSymlink {
                dst: "/bin".into(),
                target: "usr/bin".into(),
            }],
            root_binds: vec![],
            etc_binds: vec![HostBindMount {
                src: "/etc/ssl".into(),
                dst: "/etc/ssl".into(),
                is_dir: true,
            }],
            mysql_socket: Some("/run/mysqld/mysqld.sock".into()),
        };
        let target = SshTargetCommand::Exec {
            shell: "/bin/bash".into(),
            command: "--bind / /escape".into(),
        };
        let args = build_bwrap_args(
            "beta.example.test",
            "sftp30001",
            "/var/www/beta.example.test",
            3,
            4,
            &mounts,
            "xterm-256color",
            "/bin/bash",
            true,
            &target,
        );
        assert!(args.contains(&"--unshare-pid".to_string()));
        assert!(args.contains(&"--unshare-ipc".to_string()));
        assert!(args.contains(&"--unshare-uts".to_string()));
        assert!(args.contains(&"--new-session".to_string()));
        assert!(args.contains(&"--clearenv".to_string()));
        assert!(args.contains(&"/etc/passwd".to_string()));
        assert!(args.contains(&"/etc/group".to_string()));
        assert!(!args.iter().any(|a| a.contains("/etc/dockpanel")
            || a.contains("/etc/ssh")
            || a.contains("/etc/nginx")));
        let sep = args.iter().position(|a| a == "--").expect("must have --");
        assert_eq!(&args[sep + 1..], &["/bin/bash", "-c", "--bind / /escape"]);
    }

    #[test]
    fn ownership_check_rejects_symlinks_and_foreign_owners() {
        use std::os::unix::fs::MetadataExt;
        let dir = std::env::temp_dir().join(format!("dp-site-jail-{}", uuid::Uuid::new_v4()));
        let real = dir.join("real");
        let link = dir.join("link");
        std::fs::create_dir_all(&real).unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let meta = std::fs::symlink_metadata(&real).unwrap();
        assert!(verify_site_dir_ownership(&real, meta.uid(), meta.gid()).is_ok());
        assert!(verify_site_dir_ownership(&real, meta.uid() + 1, meta.gid() + 1).is_err());
        assert!(verify_site_dir_ownership(&link, meta.uid(), meta.gid()).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn php_cli_discovery_excludes_fpm_pools() {
        let dir = std::env::temp_dir().join(format!("dp-php-etc-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(dir.join("8.3/cli")).unwrap();
        std::fs::create_dir_all(dir.join("8.3/mods-available")).unwrap();
        std::fs::create_dir_all(dir.join("8.3/fpm/pool.d")).unwrap();
        let mut out = Vec::new();
        discover_php_cli_etc(&dir, &mut out);
        let dsts: Vec<&str> = out.iter().map(|m| m.dst.as_str()).collect();
        assert_eq!(
            dsts,
            vec!["/etc/php/8.3/cli", "/etc/php/8.3/mods-available"]
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn sanitize_term_falls_back_on_unsafe_values() {
        assert_eq!(sanitize_term(Some("xterm-256color")), "xterm-256color");
        assert_eq!(
            sanitize_term(Some("screen.xterm-256color")),
            "screen.xterm-256color"
        );
        assert_eq!(sanitize_term(Some("xterm;id")), "xterm-256color");
        assert_eq!(sanitize_term(None), "xterm-256color");
    }
}
