"""
Thin SSH wrapper around the local ssh binary (no paramiko/asyncssh dep). Reuses
the operator's ssh-agent, but deliberately uses a *tool-owned* known_hosts file
(see _tool_known_hosts) rather than the operator's ~/.ssh/known_hosts — reprovision
targets rotate their host key on every EACS, and a single stale/bad line in the
operator's file would make ssh-keygen -R refuse the whole file.
"""

from __future__ import annotations

import atexit
import os
import shlex
import socket
import subprocess
import tempfile
import threading
import time
from pathlib import Path

from ..config import get_settings
from ..errors import ReprovisionError
from ..secrets import ssh_admin_key, ssh_admin_password


def _user_host(hostname: str, user: str | None = None) -> str:
    return f"{user or get_settings().ssh_admin_user}@{hostname}"


def _tool_known_hosts() -> str:
    """A known_hosts file owned by this tool, kept out of the operator's ~/.ssh/known_hosts.

    Two reasons the operator's file is the wrong place for reprovision targets:
      1. EACS regenerates a host's SSH keys every cycle, so a stored key legitimately
         goes stale and trips StrictHostKeyChecking on the next connect.
      2. Personal known_hosts are often large/hand-edited; a single malformed line makes
         `ssh-keygen -R` refuse to touch the whole file (seen in the field).
    Using our own file means neither can wedge the flow: we accept-new here and clear a
    host's entry (forget_host_key) when we know its key just rotated.
    """
    path = Path.home() / ".config" / "reprovision" / "known_hosts"
    path.parent.mkdir(parents=True, exist_ok=True)
    return str(path)


_identity_lock = threading.Lock()
_identity_path: str | None = None


def _admin_identity_file() -> str | None:
    """Materialize the vault-fetched admin private key to a 0600 temp file for `ssh -i`.

    Returns None when no admin key is configured — ssh then falls back to the agent / default
    identities (the pre-existing behavior, so operators who already have the key on disk keep
    working).

    Cached per process, but the cache is **validated against the filesystem** on every call and
    re-materialized if the file has gone away. It must be: hangar-tart-health-agent runs this
    module as a LaunchDaemon with `--loop`, i.e. one process alive for weeks, and a temp file
    does not live that long. When this was a plain lru_cache, the first thing to remove the file
    from /tmp broke every subsequent sweep *permanently* until the daemon restarted --
    `_identity_opts()` kept handing ssh `-i <deleted path>` together with `IdentitiesOnly=yes`,
    which forbids falling back to the agent, so auth could only fail:

        ssh failed twice: Warning: Identity file /tmp/reprovision-admin-XXXX.key not accessible:
        No such file or directory. ... Permission denied (publickey,password,keyboard-interactive)

    Observed on macmini-m4-81 on 2026-08-04 against the whole tart VM fleet: the agent had been
    up since 2026-07-30 19:00 and /tmp held no reprovision-admin key at all. The helper was
    written for the short-lived `reprovision` CLI (materialize once, drop at exit); commit
    13895c2 pointed a long-lived daemon at it without revisiting that assumption.

    Thread-safe: the agent collects hosts through a ThreadPoolExecutor, so several threads can
    call this at once and must not each write their own key.
    """
    global _identity_path
    with _identity_lock:
        if _identity_path is not None and os.path.exists(_identity_path):
            return _identity_path
        key = ssh_admin_key()  # itself lru_cached, so re-materializing costs no secret fetch
        if not key:
            return None
        fd, path = tempfile.mkstemp(prefix="reprovision-admin-", suffix=".key")
        os.write(fd, key.encode() if key.endswith("\n") else (key + "\n").encode())
        os.close(fd)
        os.chmod(path, 0o600)  # ssh refuses a group/world-readable private key
        atexit.register(lambda p=path: os.path.exists(p) and os.remove(p))
        _identity_path = path
        return path


def _reset_admin_identity_cache() -> None:
    """Forget the materialized key path (tests; also correct after an admin-key rotation)."""
    global _identity_path
    with _identity_lock:
        _identity_path = None


# Back-compat for callers/tests that used the old lru_cache surface.
_admin_identity_file.cache_clear = _reset_admin_identity_cache  # type: ignore[attr-defined]


def _identity_opts() -> list[str]:
    """`ssh -i <fetched key>` (+ IdentitiesOnly so the agent's keys don't shadow it), or []."""
    path = _admin_identity_file()
    if not path:
        return []
    return ["-o", "IdentitiesOnly=yes", "-i", path]


def user_host(hostname: str) -> str:
    """`<admin user>@<hostname>` — public so other tools in this package don't guess the user.

    hangar-tart-health-agent runs as root under launchd, where an ssh with no user
    becomes `root@` and is refused by every worker.
    """
    return _user_host(hostname)


def admin_ssh_opts() -> list[str]:
    """The ssh options any tool here should use to reach a worker.

    Kept public and in one place so the admin identity, the accept-new policy and the
    tool-owned known_hosts stay consistent across callers — notably so a rotated admin
    key takes effect everywhere at once. Callers that need their own timeout run their
    own subprocess with these options rather than going through run().
    """
    return [
        "-o", "BatchMode=yes",
        "-o", "StrictHostKeyChecking=accept-new",
        "-o", f"UserKnownHostsFile={_tool_known_hosts()}",
        "-o", "ConnectTimeout=15",
        *_identity_opts(),
    ]


def forget_host_key(hostname: str) -> None:
    """Drop hostname from the tool's known_hosts so the next connect accept-new's the current
    key. Idempotent, and scoped to our own file — the operator's ~/.ssh/known_hosts is never
    touched. Call this when a host's key has (legitimately) rotated, i.e. around EACS."""
    subprocess.run(
        ["ssh-keygen", "-f", _tool_known_hosts(), "-R", hostname],
        capture_output=True,
        timeout=15,
        check=False,
    )


def wait_for_sshd(hostname: str, *, timeout: int = 900, port: int = 22, poll: int = 15) -> None:
    """Block until sshd is listening on hostname:port (the relops-ssh prestage pkg brings it
    up a few minutes into DEP convergence). Checks the socket only — auth-independent."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((hostname, port), timeout=5):
                return
        except OSError:
            time.sleep(poll)
    raise TimeoutError(f"sshd on {hostname}:{port} not reachable within {timeout}s")


_PASSWORD_LOGIN_EXPECT = r"""
set timeout 45
log_user 0
set target [lindex $argv 0]
set remote [lindex $argv 1]
spawn ssh -F /dev/null \
  -o PubkeyAuthentication=no \
  -o PreferredAuthentications=keyboard-interactive,password \
  -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/dev/null \
  -o NumberOfPasswordPrompts=1 -o ConnectTimeout=20 \
  $target $remote
expect {
  -re "(P|p)assword:" { send -- "$env(REPROVISION_EXPECT_PW)\r"; exp_continue }
  -re "(denied|failed|Authentication)" { exit 2 }
  timeout { exit 3 }
  eof
}
catch wait result
exit [lindex $result 3]
"""


def password_login(hostname: str, remote_command: str = "true") -> None:
    """
    Perform an *interactive* password SSH login to mint the first SecureToken.

    On this fleet DEP skips Setup Assistant, so no account is a volume owner at
    enrollment and admin has no SecureToken. The first token is only granted by a
    PAM (password) login — key-based ssh does NOT trigger it. This is the automated
    equivalent of the operator's manual `ssh admin@host` + typing the password.

    We drive it with `expect` (present on the operator's macOS) because sshpass is
    unreliable against macOS keyboard-interactive. The authentication itself mints
    the token. `remote_command` defaults to `true`; install_admin_key() passes the
    authorized_keys write, because on a fresh host this login is the only way in.

    The password reaches expect through its environment and the target/command as
    argv, never interpolated into the Tcl script, so no character in either can be
    read as Tcl.
    """
    user = get_settings().ssh_admin_user
    cp = subprocess.run(
        # `-f -` reads the script from stdin; plain `-` would take the next arg as a script file.
        ["expect", "-f", "-", "--", f"{user}@{hostname}", remote_command],
        input=_PASSWORD_LOGIN_EXPECT.encode(),
        capture_output=True,
        timeout=get_settings().ssh_command_timeout_seconds,
        check=False,
        env={**os.environ, "REPROVISION_EXPECT_PW": ssh_admin_password()},
    )
    if cp.returncode == 2:
        raise ReprovisionError(f"password login to {user}@{hostname} denied (wrong admin password?)")
    if cp.returncode == 3:
        raise ReprovisionError(f"password login to {user}@{hostname} timed out — on the VPN?")
    if remote_command != "true" and cp.returncode != 0:
        raise ReprovisionError(
            f"password login to {user}@{hostname} worked but the remote command failed (exit {cp.returncode})"
        )
    # With the default `true`, the auth is what mattered; caller verifies the token.


def admin_public_key() -> str | None:
    """The public half of the admin key this tool logs in with, or None if none is configured.

    Derived from the private key rather than stored separately, so it can't drift from it.
    """
    path = _admin_identity_file()
    if not path:
        return None
    cp = subprocess.run(["ssh-keygen", "-y", "-f", path], capture_output=True, timeout=15, check=False)
    if cp.returncode != 0:
        raise ReprovisionError("couldn't derive the admin public key from the configured private key")
    return cp.stdout.decode().strip()


def key_auth_works(hostname: str) -> bool:
    """True when admin@hostname accepts the tool's key (any failure, including transport, is False)."""
    return run(hostname, "true", check=False).returncode == 0


def install_admin_key(hostname: str) -> None:
    """Put the tool's public key in admin's authorized_keys, logging in with the password.

    Needed on every fresh DEP host: the relops_key_admin pkg installs during enrollment,
    before /Users/admin exists, so it writes nothing, and its receipt stops MDM pushing it
    again. Without the key the rest of the tool (all key-based ssh) can't reach the host.
    Idempotent: the key is appended only if that exact line isn't there yet. Being a
    password login, this also mints admin's first SecureToken.
    """
    pub = admin_public_key()
    if not pub:
        raise ReprovisionError("no admin SSH key configured, so there is no key to install")
    q = shlex.quote(pub)
    cmd = (
        "umask 077 && mkdir -p ~/.ssh && touch ~/.ssh/authorized_keys && "
        f"(grep -qxF {q} ~/.ssh/authorized_keys || echo {q} >> ~/.ssh/authorized_keys) && "
        "chmod 700 ~/.ssh && chmod 600 ~/.ssh/authorized_keys"
    )
    password_login(hostname, cmd)


_passwordless_sudo_cache: dict[str, bool] = {}


def _passwordless_sudo(hostname: str) -> bool:
    """Does admin have NOPASSWD sudo on hostname? Cached per host for the process.

    Only a definite "a password is required" counts as no: anything else (transport failure,
    an unexpected answer) keeps the plain `sudo` path, so the real error surfaces from the
    command itself rather than from this probe.
    """
    if hostname in _passwordless_sudo_cache:
        return _passwordless_sudo_cache[hostname]
    cp = run(hostname, "sudo -n true", check=False)
    rc = getattr(cp, "returncode", 0)
    stderr = getattr(cp, "stderr", b"")
    needs_pw = rc == 1 and isinstance(stderr, bytes) and b"a password is required" in stderr
    if rc in (0, 1):
        _passwordless_sudo_cache[hostname] = not needs_pw
    return not needs_pw


def sudo(hostname: str, command: str, *, check: bool = True, timeout: int | None = None):
    """Run `command` as root on hostname, with or without passwordless sudo.

    The Mozilla Sudoers pkg edits /etc/sudoers in place, so a macOS update restores the stock
    file and drops admin's NOPASSWD rule, while the pkg receipt stops MDM reinstalling it
    (m4-290/291 after 15.2→15.3, 2026-12-16). Without NOPASSWD, `sudo -n` fails and every
    root read in the fresh-host path looked like a missing token or BST. Fall back to
    `sudo -S` with the admin password on stdin, never in argv. With NOPASSWD the command is
    sent exactly as before.
    """
    if _passwordless_sudo(hostname):
        return run(hostname, f"sudo {command}", check=check, timeout=timeout)
    return run(
        hostname,
        f"sudo -S -p '' /bin/sh -c {shlex.quote(command)}",
        stdin=(ssh_admin_password() + "\n").encode(),
        check=check,
        timeout=timeout,
    )


def secure_token_status(hostname: str) -> str:
    """Return the admin SecureToken status word (e.g. 'ENABLED'/'DISABLED'), '' if unreachable."""
    user = get_settings().ssh_admin_user
    cp = sudo(
        hostname,
        f"sysadminctl -secureTokenStatus {user} 2>&1 | sed 's/.*Secure token is //'",
        check=False,
    )
    return cp.stdout.decode(errors="replace").strip()


def display_mode(hostname: str, *, session_user: str = "cltbld") -> tuple[float, int, int] | None:
    """(refresh_hz, width, height) of the main display, or None if it can't be read.

    Must run INSIDE the logged-in GUI session. Over a plain SSH login as admin, CoreGraphics has no
    window server to talk to and answers `refresh=0.0, 0x0` — not an error, just zeros, which would
    sail past a naive check. So we hop into the console user's session with `launchctl asuser`, the
    same technique the Safari automation uses.

    Returns None rather than raising when the session isn't there (no such user yet, nobody logged
    in, PyObjC missing). Callers must treat None as "unknown", never as "fine": on a host that has
    not bootstrapped, `cltbld` doesn't exist at all.

    Reads what mozharness reads, so this agrees with what CI will decide about the host.
    """
    cp = run(
        hostname,
        "uid=$(id -u " + shlex.quote(session_user) + " 2>/dev/null) || exit 9; "
        '[ -n "$uid" ] || exit 9; '
        "sudo launchctl asuser \"$uid\" /usr/local/bin/python3 -c "
        "'import Quartz;"
        "d=Quartz.CGMainDisplayID();m=Quartz.CGDisplayCopyDisplayMode(d);"
        'print("%.2f %d %d" % (Quartz.CGDisplayModeGetRefreshRate(m),'
        "Quartz.CGDisplayModeGetPixelWidth(m),Quartz.CGDisplayModeGetPixelHeight(m)))'",
        check=False,
    )
    for line in reversed(cp.stdout.decode(errors="replace").strip().splitlines()):
        parts = line.split()
        if len(parts) == 3:
            try:
                hz, w, h = float(parts[0]), int(parts[1]), int(parts[2])
            except ValueError:
                continue
            # All-zero means we asked from outside the session; that's "unknown", not 0Hz.
            if (hz, w, h) == (0.0, 0, 0):
                return None
            return hz, w, h
    return None


def platform_serial(hostname: str) -> str:
    """Hardware serial number, or '' if unreachable.

    This is the only reliable join key between a hostname and a SimpleMDM device record. A fresh
    DEP arrival is named `Mac mini` in SimpleMDM (with a `device_name` like `Mac mini (39)`) — the
    hostname appears nowhere in the record, because the hostname comes from DHCP and nothing in
    ronin_puppet ever runs `scutil --set`. So the host has to tell us who it is.

    `ioreg` rather than `system_profiler`: it's near-instant, needs no sudo, and doesn't spin up
    the whole SPHardwareDataType collector.
    """
    cp = run(
        hostname,
        "/usr/sbin/ioreg -l | /usr/bin/awk -F'\"' '/IOPlatformSerialNumber/{print $4}'",
        check=False,
    )
    return cp.stdout.decode(errors="replace").strip()


def run(
    hostname: str,
    command: str,
    *,
    stdin: bytes | None = None,
    check: bool = True,
    timeout: int | None = None,
    user: str | None = None,
) -> subprocess.CompletedProcess:
    """Run `command` over SSH on hostname. Returns CompletedProcess.

    With check=True, a transport failure (exit 255 — can't connect: off-VPN, host down, key
    mismatch) or any nonzero exit raises a clean ReprovisionError. The error never echoes
    `command`, which may embed the admin password. Callers that inspect the result themselves
    (the wipe guard, sentinel poll) pass check=False and read `returncode`.

    `user` overrides the login (default ssh_admin_user): the Intel r8 builders have no admin
    account and take the same key as `relops`.
    """
    timeout = timeout or get_settings().ssh_command_timeout_seconds
    args = [
        "ssh",
        "-o", "BatchMode=yes",
        "-o", "StrictHostKeyChecking=accept-new",
        "-o", f"UserKnownHostsFile={_tool_known_hosts()}",
        "-o", "ConnectTimeout=15",
        *_identity_opts(),
        _user_host(hostname, user),
        command,
    ]
    try:
        cp = subprocess.run(args, input=stdin, capture_output=True, timeout=timeout, check=False)
    except subprocess.TimeoutExpired:
        raise ReprovisionError(f"ssh to {hostname} timed out after {timeout}s — are you on the VPN?") from None
    if check and cp.returncode != 0:
        detail = cp.stderr.decode(errors="replace").strip().splitlines()
        tail = detail[-1] if detail else f"exit {cp.returncode}"
        if cp.returncode == 255:
            raise ReprovisionError(f"can't reach {hostname} over ssh — are you on the VPN? (ssh: {tail})")
        raise ReprovisionError(f"remote command on {hostname} failed (exit {cp.returncode}): {tail}")
    return cp


def write_file_as_root(
    hostname: str, remote_path: str, content: bytes, mode: str = "0600", *, user: str | None = None
) -> None:
    """
    SCP-style file drop with sudo. Pipes the content into `sudo tee` on the host,
    then chmod's it. Used for /var/root/vault.yaml.
    """
    # tee writes the file; chmod restricts perms; chown ensures root:wheel.
    cmd = (
        f"sudo tee {shlex.quote(remote_path)} > /dev/null && "
        f"sudo chmod {mode} {shlex.quote(remote_path)} && "
        f"sudo chown root:wheel {shlex.quote(remote_path)}"
    )
    run(hostname, cmd, stdin=content, check=True, user=user)


def file_exists(hostname: str, path: str, *, user: str | None = None) -> bool:
    cp = run(hostname, f"test -f {shlex.quote(path)} && echo yes || echo no", check=False, user=user)
    return cp.stdout.strip() == b"yes"
