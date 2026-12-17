"""
Tests for the SSH client's host-key handling — reprovision targets rotate their host key
on every EACS, so worker connections use a tool-owned known_hosts (never the operator's
~/.ssh/known_hosts) and clear stale entries around a wipe.
"""

from __future__ import annotations

import os
import stat
from unittest.mock import patch

import pytest

from orchestrator.clients import ssh
from orchestrator.errors import ReprovisionError


def test_run_uses_tool_known_hosts_not_operators():
    with patch("orchestrator.clients.ssh._admin_identity_file", return_value=None), \
         patch("orchestrator.clients.ssh.subprocess.run") as m:
        ssh.run("macmini-m4-80.example.com", "true", check=False)
        argv = m.call_args[0][0]
    joined = " ".join(argv)
    assert "UserKnownHostsFile=" in joined
    assert "reprovision/known_hosts" in joined  # our file
    assert "/.ssh/known_hosts" not in joined     # never the operator's


def test_run_uses_admin_identity_when_configured():
    with patch("orchestrator.clients.ssh._admin_identity_file", return_value="/tmp/fake-admin.key"), \
         patch("orchestrator.clients.ssh.subprocess.run") as m:
        ssh.run("host.example.com", "true", check=False)
        argv = m.call_args[0][0]
    assert "-i" in argv and "/tmp/fake-admin.key" in argv
    assert "IdentitiesOnly=yes" in argv  # our fetched key, not the agent's


def test_run_no_identity_when_not_configured():
    with patch("orchestrator.clients.ssh._admin_identity_file", return_value=None), \
         patch("orchestrator.clients.ssh.subprocess.run") as m:
        ssh.run("host.example.com", "true", check=False)
        argv = m.call_args[0][0]
    assert "-i" not in argv  # fall back to agent / default identities


def test_admin_identity_file_writes_private_key_0600():
    ssh._admin_identity_file.cache_clear()
    with patch("orchestrator.clients.ssh.ssh_admin_key", return_value="PRIVATE-KEY-BODY"):
        path = ssh._admin_identity_file()
    try:
        with open(path) as fh:
            assert fh.read() == "PRIVATE-KEY-BODY\n"  # trailing newline added for ssh
        assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    finally:
        os.remove(path)
        ssh._admin_identity_file.cache_clear()


def test_admin_identity_file_rematerializes_when_file_disappears():
    """Regression: hangar-tart-health-agent runs for weeks under launchd, so the temp key
    outlives nothing -- something eventually removes it from /tmp. The old lru_cache kept
    returning the dead path, and because _identity_opts() also sets IdentitiesOnly=yes, ssh
    could not fall back to the agent: every sweep failed auth until the daemon was restarted.
    Seen on macmini-m4-81 2026-08-04, agent up since 2026-07-30.
    """
    ssh._admin_identity_file.cache_clear()
    with patch("orchestrator.clients.ssh.ssh_admin_key", return_value="PRIVATE-KEY-BODY"):
        first = ssh._admin_identity_file()
        assert first is not None

        # Simulate whatever reaps /tmp, with the process still running.
        os.remove(first)
        assert not os.path.exists(first)

        second = ssh._admin_identity_file()
        try:
            assert second is not None, "must re-materialize, not hand ssh a deleted path"
            assert os.path.exists(second), "re-materialized key must actually be on disk"
            with open(second) as fh:
                assert fh.read() == "PRIVATE-KEY-BODY\n"
            assert stat.S_IMODE(os.stat(second).st_mode) == 0o600

            # And the options handed to ssh must point at the live file.
            assert ssh._identity_opts() == ["-o", "IdentitiesOnly=yes", "-i", second]
        finally:
            if second and os.path.exists(second):
                os.remove(second)
            ssh._admin_identity_file.cache_clear()


def test_admin_identity_file_reuses_path_while_file_is_present():
    """The validated cache must still be a cache -- no new temp file per ssh invocation."""
    ssh._admin_identity_file.cache_clear()
    with patch("orchestrator.clients.ssh.ssh_admin_key", return_value="PRIVATE-KEY-BODY"):
        first = ssh._admin_identity_file()
        second = ssh._admin_identity_file()
    try:
        assert first == second
    finally:
        os.remove(first)
        ssh._admin_identity_file.cache_clear()


def test_run_255_gives_friendly_vpn_error():
    class CP:
        returncode = 255
        stdout = b""
        stderr = b"ssh: connect to host ... port 22: Operation timed out"

    with patch("orchestrator.clients.ssh._admin_identity_file", return_value=None), \
         patch("orchestrator.clients.ssh.subprocess.run", return_value=CP()):
        with pytest.raises(ReprovisionError) as ei:
            ssh.run("macmini-m4-80.example.com", "true")  # check=True by default
    assert "VPN" in str(ei.value)


def test_run_check_false_returns_result_without_raising():
    class CP:
        returncode = 255
        stdout = b""
        stderr = b"nope"

    with patch("orchestrator.clients.ssh._admin_identity_file", return_value=None), \
         patch("orchestrator.clients.ssh.subprocess.run", return_value=CP()):
        cp = ssh.run("host", "true", check=False)  # guards inspect returncode themselves
    assert cp.returncode == 255


def test_forget_host_key_scoped_to_tool_file():
    with patch("orchestrator.clients.ssh.subprocess.run") as m:
        ssh.forget_host_key("macmini-m4-80.example.com")
        argv = m.call_args[0][0]
    assert argv[0] == "ssh-keygen"
    assert "-R" in argv and "macmini-m4-80.example.com" in argv
    # -f <our file>: operate on the tool's known_hosts, not the operator's
    assert "-f" in argv
    assert any("reprovision/known_hosts" in a for a in argv)
    assert not any("/.ssh/known_hosts" in a for a in argv)


# --- password login / admin key install ---


def test_password_login_keeps_password_out_of_the_script_and_argv():
    """The password goes to expect via its environment only — never the Tcl text or argv."""
    from unittest.mock import patch as _patch

    from orchestrator.clients import ssh as _ssh

    seen = {}

    def fake_run(args, input=None, env=None, **_):
        seen.update(args=args, script=input.decode(), env=env)

        class CP:
            returncode = 0

        return CP()

    with (
        _patch("orchestrator.clients.ssh.subprocess.run", side_effect=fake_run),
        _patch("orchestrator.clients.ssh.ssh_admin_password", return_value='p$w[0]{x}"'),
    ):
        _ssh.password_login("macmini-m4-81.test.releng.mdc1.mozilla.com")
    assert 'p$w[0]{x}"' not in seen["script"]
    assert all('p$w[0]{x}"' not in a for a in seen["args"])
    assert seen["env"]["REPROVISION_EXPECT_PW"] == 'p$w[0]{x}"'


def test_password_login_raises_when_remote_command_fails():
    import pytest as _pytest
    from unittest.mock import patch as _patch

    from orchestrator.clients import ssh as _ssh
    from orchestrator.errors import ReprovisionError

    class CP:
        returncode = 1

    with (
        _patch("orchestrator.clients.ssh.subprocess.run", return_value=CP()),
        _patch("orchestrator.clients.ssh.ssh_admin_password", return_value="pw"),
    ):
        with _pytest.raises(ReprovisionError, match="remote command failed"):
            _ssh.password_login("macmini-m4-81.test.releng.mdc1.mozilla.com", "mkdir -p ~/.ssh")


def test_install_admin_key_appends_only_if_missing():
    from unittest.mock import patch as _patch

    from orchestrator.clients import ssh as _ssh

    pub = "ssh-ed25519 AAAAC3Nza relops"
    with (
        _patch("orchestrator.clients.ssh.admin_public_key", return_value=pub),
        _patch("orchestrator.clients.ssh.password_login") as login,
    ):
        _ssh.install_admin_key("macmini-m4-81.test.releng.mdc1.mozilla.com")
    cmd = login.call_args.args[1]
    assert "grep -qxF 'ssh-ed25519 AAAAC3Nza relops' ~/.ssh/authorized_keys ||" in cmd
    assert "chmod 600 ~/.ssh/authorized_keys" in cmd


def test_expect_invocation_passes_target_and_command_as_argv():
    """Run the real expect binary the way password_login does and check what $argv holds.

    The mocked tests can't see this: with `expect -` (no -f) expect reads the first arg as a
    script file and exits 1 before ssh ever runs, which looked like a remote-command failure.
    """
    import shutil
    import subprocess as _sp

    import pytest as _pytest

    if not shutil.which("expect"):
        _pytest.skip("expect not installed")
    probe = 'puts "[lindex $argv 0]|[lindex $argv 1]"\n'
    cp = _sp.run(
        ["expect", "-f", "-", "--", "admin@host", "echo hi; exit 7"],
        input=probe.encode(), capture_output=True, timeout=15, check=False,
    )
    assert cp.returncode == 0, cp.stderr
    assert cp.stdout.decode().strip() == "admin@host|echo hi; exit 7"


# --- sudo with and without NOPASSWD ---


def _sudo_env(probe_rc, probe_stderr=b""):
    import subprocess as _sp
    from unittest.mock import patch as _patch

    from orchestrator.clients import ssh as _ssh

    _ssh._passwordless_sudo_cache.clear()
    calls = []

    def fake_run(host, cmd, **kw):
        calls.append((cmd, kw))
        if cmd == "sudo -n true":
            return _sp.CompletedProcess(["ssh"], probe_rc, b"", probe_stderr)
        return _sp.CompletedProcess(["ssh"], 0, b"ok", b"")

    return calls, _patch("orchestrator.clients.ssh.run", side_effect=fake_run), _patch(
        "orchestrator.clients.ssh.ssh_admin_password", return_value="s3cr3t"
    )


def test_sudo_with_nopasswd_sends_the_command_unchanged():
    from orchestrator.clients import ssh as _ssh

    calls, p_run, p_pw = _sudo_env(0)
    with p_run, p_pw:
        _ssh.sudo("h", "profiles status -type bootstraptoken")
    assert calls[-1][0] == "sudo profiles status -type bootstraptoken"
    assert "stdin" not in calls[-1][1]


def test_sudo_without_nopasswd_sends_password_on_stdin_only():
    from orchestrator.clients import ssh as _ssh

    calls, p_run, p_pw = _sudo_env(1, b"sudo: a password is required\n")
    with p_run, p_pw:
        _ssh.sudo("h", "profiles status -type bootstraptoken")
    cmd, kw = calls[-1]
    assert cmd.startswith("sudo -S -p '' /bin/sh -c ")
    assert "s3cr3t" not in cmd
    assert kw["stdin"] == b"s3cr3t\n"


def test_sudo_probe_transport_failure_is_not_cached():
    from orchestrator.clients import ssh as _ssh

    calls, p_run, p_pw = _sudo_env(255, b"ssh: connect to host h port 22: timed out")
    with p_run, p_pw:
        _ssh.sudo("h", "true")
    assert "h" not in _ssh._passwordless_sudo_cache
    assert calls[-1][0] == "sudo true"  # plain path, so the real transport error surfaces
