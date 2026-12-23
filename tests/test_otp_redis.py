"""Optional integration checks of the actual Redis Lua scripts on a Unix socket."""
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
from email_otp import ISSUE, VERIFY


@pytest.fixture
def command():
    server, cli = shutil.which("redis-server"), shutil.which("redis-cli")
    if not server or not cli:
        pytest.skip("redis-server and redis-cli are needed for the optional Lua integration test")
    with tempfile.TemporaryDirectory(prefix="abi-redis-") as temporary:
        socket = os.path.join(temporary, "redis.sock")
        with subprocess.Popen(
            [server, "--port", "0", "--unixsocket", socket, "--unixsocketperm", "700",
             "--save", "", "--appendonly", "no", "--dir", temporary],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        ) as process:
            try:
                for _ in range(100):
                    if os.path.exists(socket):
                        break
                    if process.poll() is not None:
                        logs = process.stdout.read()
                        if "creating socket: Operation not permitted" in logs:
                            pytest.skip("The test environment does not allow local Unix sockets")
                        pytest.fail(f"Local Redis could not start:\n{logs}")
                    time.sleep(0.02)

                def run(*args):
                    result = subprocess.run(
                        [cli, "-s", socket, "--raw", *map(str, args)],
                        check=True, capture_output=True, text=True, timeout=5,
                    ).stdout.strip()
                    assert not result.startswith("ERR"), result
                    return result

                assert run("PING") == "PONG"
                yield run
            finally:
                process.terminate()
                process.wait(timeout=5)


def test_redis_one_time_guesses_expiry_and_resend(command):
    keys = ("test:{recipient}:a", "test:{recipient}:cooldown", "test:{recipient}:sends")
    old, new, wrong = "a" * 64, "b" * 64, "c" * 64

    def issue(flow, digest):
        return command("EVAL", ISSUE, 3, flow, *keys[1:], digest, 600, 60, 3600, 5)

    def verify(digest):
        return command("EVAL", VERIFY, 1, keys[0], digest, 5, 1800)

    assert issue(keys[0], old) == "1"
    assert 0 < int(command("TTL", keys[0])) <= 600
    assert issue("test:{recipient}:b", new) == "0"
    for _ in range(4):
        assert verify(wrong) == "0"
    assert verify(wrong) == "-1"
    assert verify(old) == "0"
    assert command("DEL", keys[1]) == "1"
    assert issue(keys[0], new) == "1"
    assert verify(old) == "0"
    with ThreadPoolExecutor(max_workers=2) as jobs:
        assert sorted(jobs.map(verify, [new, new])) == ["0", "1"]
    assert issue(keys[0], old) == "-1"
    assert command("DEL", keys[1]) == "1"
    for i in range(3):
        assert issue("test:{recipient}:next", new) == "1"
        assert command("DEL", keys[1]) == "1"
    assert issue("test:{recipient}:next", new) == "0"
    assert 0 < int(command("TTL", keys[2])) <= 3600
    assert command("PEXPIRE", keys[2], "0") == "1"
    assert issue("test:{recipient}:next", new) == "1"
    assert command("PEXPIRE", "test:{recipient}:next", "0") == "1"
    assert command("EVAL", VERIFY, 1, "test:{recipient}:next", new, 5, 1800) == "0"
