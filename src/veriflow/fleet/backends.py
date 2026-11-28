"""Execution backends that start one approved runner per attempt; callers choose no command."""

import os
import signal
import subprocess
import sys
import time
from pathlib import Path

from veriflow.domain import VeriFlowError
from veriflow.fleet.interfaces import ExecutionHandle

RUNNER = ("-I", "-m", "veriflow.fleet.runner")
# Only these variables reach a local runner; credentials in the worker's environment do not.
PASSED_ENV = ("PATH", "LANG", "LC_ALL", "JAVA_HOME", "TZ")


class LocalBackend:
    """A child process group on this host. Development only: it does not isolate source."""

    name = "local-development"
    qualified_for_untrusted_source = False

    def __init__(self, joern_home, python=None, environ=None):
        self.joern_home = str(Path(joern_home).absolute())
        self.python = python or sys.executable
        self.environ = os.environ if environ is None else environ
        self.processes = {}

    def start(self, claim, workspace):
        workspace = Path(workspace)
        (workspace / "tmp").mkdir(mode=0o700, exist_ok=True)
        env = {key: self.environ[key] for key in PASSED_ENV if key in self.environ}
        env.update(HOME=str(workspace), TMPDIR=str(workspace / "tmp"), PYTHONUNBUFFERED="1")
        with (workspace / "runner.out").open("wb") as output:
            process = subprocess.Popen(
                [self.python, *RUNNER, str(workspace)],
                cwd=workspace,
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=output,
                stderr=subprocess.STDOUT,
                start_new_session=True,
            )
        handle = ExecutionHandle(backend=self.name, resource_id=str(process.pid))
        self.processes[handle.resource_id] = process
        return handle

    def poll(self, handle):
        return self.processes[handle.resource_id].poll()

    def stop(self, handle, grace_seconds):
        """TERM to the whole group, then KILL after the grace period; reaps the child."""
        process = self.processes[handle.resource_id]
        for sent in (signal.SIGTERM, signal.SIGKILL):
            try:
                os.killpg(process.pid, sent)
            except ProcessLookupError:
                pass
            try:
                process.wait(timeout=grace_seconds if sent == signal.SIGTERM else 30)
                break
            except subprocess.TimeoutExpired:
                continue
        # Children that left the group are not tracked; the group kill covers the pipeline.
        self.processes.pop(handle.resource_id, None)

    def forget(self, handle):
        self.processes.pop(handle.resource_id, None)


class ContainerBackend:
    """One restricted container per attempt: no network, read-only root, no capabilities.

    The worker runs the container engine; the scanner container gets no engine socket, no
    credentials and only its own workspace mount.
    """

    name = "container"
    qualified_for_untrusted_source = True
    joern_home = "/opt/joern/joern-cli"

    def __init__(self, image, resource, engine="docker", run=subprocess.Popen):
        if not image or any(ch.isspace() for ch in image):
            raise VeriFlowError("Container image must be one pinned reference")
        self.image, self.resource, self.engine, self.run = image, resource, engine, run
        self.processes = {}

    def argv(self, claim, workspace):
        resource = self.resource
        return [
            self.engine,
            "run",
            "--rm",
            "--name",
            container_name(claim),
            "--network",
            "none",
            "--read-only",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
            "--pids-limit",
            "512",
            "--cpus",
            f"{resource.cpu_millicores / 1000:g}",
            "--memory",
            f"{resource.memory_mb}m",
            "--user",
            "1001:0",
            "--tmpfs",
            "/tmp:rw,nosuid,nodev,size=1g",
            "--env",
            "HOME=/work",
            "--env",
            "TMPDIR=/work/tmp",
            "--volume",
            f"{Path(workspace).absolute()}:/work:rw",
            "--workdir",
            "/work",
            "--entrypoint",
            "/opt/veriflow-venv/bin/python",
            self.image,
            *RUNNER,
            "/work",
        ]

    def start(self, claim, workspace):
        (Path(workspace) / "tmp").mkdir(mode=0o770, exist_ok=True)
        with (Path(workspace) / "runner.out").open("wb") as output:
            process = self.run(
                self.argv(claim, workspace),
                stdin=subprocess.DEVNULL,
                stdout=output,
                stderr=subprocess.STDOUT,
            )
        handle = ExecutionHandle(backend=self.name, resource_id=container_name(claim))
        self.processes[handle.resource_id] = process
        return handle

    def poll(self, handle):
        return self.processes[handle.resource_id].poll()

    def stop(self, handle, grace_seconds):
        subprocess.run(
            [self.engine, "stop", "--time", str(int(grace_seconds)), handle.resource_id],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=grace_seconds + 30,
            check=False,
        )
        process = self.processes.pop(handle.resource_id)
        try:
            process.wait(timeout=30)
        except subprocess.TimeoutExpired:
            process.kill()

    def forget(self, handle):
        self.processes.pop(handle.resource_id, None)


def container_name(claim):
    return f"veriflow-{claim.attempt.attempt_id}"


def wait_for(poll, seconds, interval=0.2):
    """Poll until it returns a value or seconds pass; for tests and shutdown paths."""
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        found = poll()
        if found is not None:
            return found
        time.sleep(interval)
    return None
