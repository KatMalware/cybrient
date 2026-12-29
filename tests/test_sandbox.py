"""Docker sandbox lifecycle: image auto-build, container cleanup, timeout
semantics. Uses a fake in-memory docker module — no daemon required.
"""
import asyncio
import sys
from pathlib import Path

import pytest

import core.sandbox as sandbox_mod
from core.sandbox import DockerSandbox, LocalSandbox


class _ImageNotFound(Exception):
    pass


class _FakeImages:
    def __init__(self, client):
        self._client = client

    def get(self, name):
        if self._client.has_image:
            return object()
        raise _ImageNotFound(f"No such image: {name}")

    def build(self, **kwargs):
        self._client.build_calls.append(kwargs)
        self._client.has_image = True
        return (object(), [])


class _FakeContainer:
    def __init__(self, wait_raises=False):
        self.wait_raises = wait_raises
        self.removed = False

    def wait(self, timeout=None):
        if self.wait_raises:
            raise RuntimeError("read timed out")
        return {"StatusCode": 0}

    def logs(self, stdout=True, stderr=True):
        return b"out" if stdout else b"err"

    def remove(self, force=False):
        self.removed = True


class _FakeContainers:
    def __init__(self, client):
        self._client = client

    def run(self, image, **kwargs):
        if self._client.run_raises:
            raise RuntimeError(f"No such image: {image}")
        c = _FakeContainer(wait_raises=self._client.wait_raises)
        self._client.containers_created.append(c)
        self._client.last_run_kwargs = kwargs
        return c


class _FakeClient:
    def __init__(self):
        self.has_image = True
        self.build_calls = []
        self.containers_created = []
        self.last_run_kwargs = None
        self.run_raises = False
        self.wait_raises = False
        self.images = _FakeImages(self)
        self.containers = _FakeContainers(self)


class _FakeErrors:
    ImageNotFound = _ImageNotFound


class _FakeDockerModule:
    errors = _FakeErrors
    client = None

    @staticmethod
    def from_env():
        # Singleton: every DockerSandbox in a test shares one fake client so
        # the fixture can observe calls made by instances created later.
        if _FakeDockerModule.client is None:
            _FakeDockerModule.client = _FakeClient()
        return _FakeDockerModule.client


@pytest.fixture
def fake_client(monkeypatch):
    # raising=False: when the docker package isn't installed the module never
    # binds the name (only DOCKER_AVAILABLE=False exists).
    _FakeDockerModule.client = None
    monkeypatch.setattr(sandbox_mod, "docker", _FakeDockerModule, raising=False)
    monkeypatch.setattr(sandbox_mod, "DOCKER_AVAILABLE", True)
    DockerSandbox(timeout=5)  # materialize the shared fake client
    return _FakeDockerModule.client


def _run(coro):
    return asyncio.run(coro)


# ----------------------------------------------------------------------
# Image auto-build
# ----------------------------------------------------------------------

def test_initialize_builds_image_when_missing(fake_client):
    fake_client.has_image = False
    sb = DockerSandbox(timeout=5)
    _run(sb.initialize())

    assert len(fake_client.build_calls) == 1
    call = fake_client.build_calls[0]
    assert call["tag"] == DockerSandbox.IMAGE_NAME
    # The build context must be the repo's containers/ dir — and the
    # Dockerfile must actually be there, or the build breaks silently.
    assert Path(call["path"]).name == "containers"
    assert (Path(call["path"]) / "Dockerfile").exists()


def test_initialize_skips_build_when_image_present(fake_client):
    sb = DockerSandbox(timeout=5)
    _run(sb.initialize())
    assert fake_client.build_calls == []


# ----------------------------------------------------------------------
# Container lifecycle
# ----------------------------------------------------------------------

def test_execute_removes_container_when_wait_fails(fake_client):
    fake_client.wait_raises = True
    sb = DockerSandbox(timeout=5)
    result = _run(sb.execute("nmap -sV http://target.local"))

    assert result.timed_out is True
    assert result.exit_code == -1
    # No detached container leaked onto the host
    assert fake_client.containers_created[0].removed is True


def test_execute_run_failure_is_not_reported_as_timeout(fake_client):
    fake_client.run_raises = True
    sb = DockerSandbox(timeout=5)
    result = _run(sb.execute("echo hi"))

    assert result.timed_out is False  # image/daemon failure ≠ timeout
    assert result.exit_code == -1
    assert "No such image" in result.stderr
    assert fake_client.containers_created == []


def test_execute_success_path_and_isolation_flags(fake_client):
    sb = DockerSandbox(timeout=5, network_enabled=False)
    result = _run(sb.execute("echo hi"))

    assert result.exit_code == 0
    assert result.stdout == "out"
    assert result.stderr == "err"
    assert result.timed_out is False
    assert fake_client.containers_created[0].removed is True

    kwargs = fake_client.last_run_kwargs
    assert kwargs["network_mode"] == "none"
    assert kwargs["cap_drop"] == ["ALL"]  # isolated run drops all caps


def test_execute_network_enabled_keeps_capabilities(fake_client):
    sb = DockerSandbox(timeout=5, network_enabled=True)
    _run(sb.execute("nmap -sS http://target.local"))

    kwargs = fake_client.last_run_kwargs
    assert kwargs["network_mode"] == "bridge"
    assert "cap_drop" not in kwargs  # nmap SYN scan needs NET_RAW


def test_execute_python_wraps_code_in_base64(fake_client):
    sb = DockerSandbox(timeout=5)
    _run(sb.execute_python("print('hi')"))
    command = fake_client.last_run_kwargs["command"]
    assert "base64" in command
    assert "python3 -c" in command


# ----------------------------------------------------------------------
# Local fallback
# ----------------------------------------------------------------------

def test_local_sandbox_runs_command():
    result = _run(LocalSandbox().execute("echo cybrient-local-test"))
    assert result.exit_code == 0
    assert "cybrient-local-test" in result.stdout
    assert result.timed_out is False


def test_local_sandbox_timeout_kills_process():
    result = _run(LocalSandbox().execute(
        f'"{sys.executable}" -c "import time; time.sleep(30)"', timeout=1
    ))
    assert result.timed_out is True
