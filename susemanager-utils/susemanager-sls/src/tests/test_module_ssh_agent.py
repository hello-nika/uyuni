# SPDX-FileCopyrightText: 2026 SUSE LLC
#
# SPDX-License-Identifier: Apache-2.0

"""
Unit tests for the ssh_agent execution module.
"""

# pylint: disable=redefined-outer-name

import sys

from unittest.mock import MagicMock, patch

import pytest

from . import mockery

mockery.setup_environment()
sys.modules.setdefault("salt.utils.timed_subprocess", MagicMock())

# pylint: disable-next=wrong-import-position
from ..modules import ssh_agent

SSH_AGENT_OUTPUT = b"""SSH_AUTH_SOCK=/tmp/ssh-XXXXa1b2c3/agent.4242; export SSH_AUTH_SOCK;
SSH_AGENT_PID=4243; export SSH_AGENT_PID;
echo Agent pid 4243;
"""


def _to_str(value):
    return value.decode() if isinstance(value, bytes) else value


def _process(returncode=0, stdout=b"", stderr=b""):
    proc = MagicMock()
    proc.process.returncode = returncode
    proc.stdout = stdout
    proc.stderr = stderr
    return proc


@pytest.fixture
def timed_proc():
    """
    Replace the subprocess wrapper and return the mock building the processes.
    """
    factory = MagicMock(return_value=_process())
    with patch.object(
        ssh_agent.salt.utils.timed_subprocess, "TimedProc", factory
    ), patch.object(ssh_agent.salt.utils.stringutils, "to_str", _to_str):
        yield factory


def _called_command(timed_proc):
    return timed_proc.call_args[0][0]


def test_virtual():
    with patch.object(ssh_agent, "_which_bin", MagicMock(return_value="/usr/bin")):
        assert ssh_agent.__virtual__() == "ssh_agent"


def test_virtual_without_ssh_agent():
    with patch.object(ssh_agent, "_which_bin", MagicMock(return_value=None)):
        assert ssh_agent.__virtual__() == (False, "ssh-agent is not available")


def test_start_agent(timed_proc):
    timed_proc.return_value = _process(stdout=SSH_AGENT_OUTPUT)
    setenv = MagicMock()

    with patch.object(ssh_agent, "__salt__", {"environ.setenv": setenv}, create=True):
        variables = ssh_agent.start_agent()

    expected = {
        "SSH_AUTH_SOCK": "/tmp/ssh-XXXXa1b2c3/agent.4242",
        "SSH_AGENT_PID": "4243",
    }
    assert variables == expected
    setenv.assert_called_once_with(expected)
    assert _called_command(timed_proc) == ["/usr/bin/ssh-agent"]
    timed_proc.return_value.run.assert_called_once_with()


def test_start_agent_ignores_unexpected_output(timed_proc):
    timed_proc.return_value = _process(stdout=b"echo Agent pid 4243;\n")
    setenv = MagicMock()

    with patch.object(ssh_agent, "__salt__", {"environ.setenv": setenv}, create=True):
        assert not ssh_agent.start_agent()

    setenv.assert_called_once_with({})


def test_list_keys(timed_proc):
    keys = "256 SHA256:abcdef mgr_ssh_id (ED25519)\n"
    timed_proc.return_value = _process(stdout=keys.encode())

    assert ssh_agent.list_keys() == keys
    assert _called_command(timed_proc) == ["/usr/bin/ssh-add", "-l"]


def test_add_key(timed_proc):
    assert ssh_agent.add_key("/var/lib/salt/.ssh/mgr_ssh_id") is True
    assert _called_command(timed_proc) == [
        "/usr/bin/ssh-add",
        "/var/lib/salt/.ssh/mgr_ssh_id",
    ]


def test_kill(timed_proc):
    assert ssh_agent.kill() is True
    assert _called_command(timed_proc) == ["/usr/bin/ssh-agent", "-k"]


def test_ssh_tool_pipes_output(timed_proc):
    ssh_agent.list_keys()

    kwargs = timed_proc.call_args[1]
    assert kwargs["stdout"] == ssh_agent.subprocess.PIPE
    assert kwargs["stderr"] == ssh_agent.subprocess.PIPE


def test_failed_command_raises_error(timed_proc):
    timed_proc.return_value = _process(
        returncode=2,
        stdout=b"",
        stderr=b"Could not open a connection to your authentication agent.",
    )

    with pytest.raises(ssh_agent.CommandExecutionError) as err:
        ssh_agent.add_key("/root/.ssh/id_rsa")

    message = str(err.value)
    assert "Unexpected error 2" in message
    assert "/usr/bin/ssh-add /root/.ssh/id_rsa" in message
    assert "Could not open a connection" in message


def test_list_keys_without_keys_raises_error(timed_proc):
    timed_proc.return_value = _process(
        returncode=1, stdout=b"The agent has no identities.\n"
    )

    with pytest.raises(ssh_agent.CommandExecutionError, match="no identities"):
        ssh_agent.list_keys()


def test_unexpected_exception_is_wrapped(timed_proc):
    timed_proc.side_effect = OSError("No such file or directory")

    with pytest.raises(ssh_agent.CommandExecutionError) as err:
        ssh_agent.kill()

    assert "Unexpected error while calling /usr/bin/ssh-agent" in str(err.value)
    assert "No such file or directory" in str(err.value)


def test_run_failure_is_wrapped(timed_proc):
    timed_proc.return_value.run.side_effect = RuntimeError("timed out")

    with pytest.raises(ssh_agent.CommandExecutionError, match="timed out"):
        ssh_agent.start_agent()
