import os
import signal
import subprocess
import sys
import threading
import time

import pytest

from veriflow import joern
from veriflow.domain import VeriFlowError

SLEEPER = [sys.executable, "-c", "import time; time.sleep(60)"]


def alive(pid):
    try:
        os.killpg(pid, 0)
    except ProcessLookupError:
        return False
    return True


@pytest.fixture(autouse=True)
def allowed():
    joern.allow_running()
    yield
    joern.allow_running()


def test_stop_running_kills_a_stage_on_another_thread_and_starts_no_new_one(tmp_path):
    failure = []

    def scan():
        try:
            joern.stage(SLEEPER, tmp_path, "analyze", 60)
        except VeriFlowError as exc:
            failure.append(str(exc))

    thread = threading.Thread(target=scan)
    thread.start()
    deadline = time.monotonic() + 10
    while not joern._running and time.monotonic() < deadline:
        time.sleep(0.01)
    (pid,) = joern._running
    joern.stop_running()
    thread.join(10)
    assert failure == ["Joern analyze failed; inspect stage log"]
    assert not alive(pid) and not joern._running
    with pytest.raises(VeriFlowError, match="was stopped"):
        joern.stage(SLEEPER, tmp_path, "prepare", 60)
    joern.allow_running()
    joern.stage([sys.executable, "-c", "pass"], tmp_path, "prepare", 60)


def test_an_interrupt_during_a_stage_kills_its_process_group(tmp_path, monkeypatch):
    started = []
    original = subprocess.Popen

    class Interrupted(original):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            started.append(self.pid)

        def wait(self, timeout=None):
            if timeout is not None:
                raise KeyboardInterrupt
            return super().wait()

    monkeypatch.setattr(subprocess, "Popen", Interrupted)
    with pytest.raises(KeyboardInterrupt):
        joern.stage(SLEEPER, tmp_path, "prepare", 60)
    assert started and not alive(started[0]) and not joern._running
    # The group is gone, so a later kill finds nothing.
    with pytest.raises(ProcessLookupError):
        os.killpg(started[0], signal.SIGKILL)
