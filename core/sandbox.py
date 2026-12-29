import asyncio
from dataclasses import dataclass
from pathlib import Path
import time
import logging
import base64

logger = logging.getLogger(__name__)

try:
    import docker
    DOCKER_AVAILABLE = True
except ImportError:
    DOCKER_AVAILABLE = False

@dataclass
class SandboxResult:
    exit_code: int
    stdout: str
    stderr: str
    timed_out: bool
    duration: float

class DockerSandbox:
    """Manages Docker containers for safe command execution."""
    
    IMAGE_NAME = 'cybrient-sandbox:latest'
    
    def __init__(self, timeout: int = 60, network_enabled: bool = False, memory_limit: str = '256m'):
        self.timeout = timeout
        self.network_enabled = network_enabled
        self.memory_limit = memory_limit
        if DOCKER_AVAILABLE:
            try:
                self._client = docker.from_env()
            except Exception as e:
                logger.warning(f"Failed to initialize Docker client: {e}. Falling back to LocalSandbox.")
                self._client = None
        else:
            logger.warning("docker python package not available. Falling back to LocalSandbox.")
            self._client = None

    async def initialize(self):
        """Ensure the sandbox image exists, building it from containers/ if not."""
        if not self._client:
            return
        loop = asyncio.get_running_loop()
        try:
            await loop.run_in_executor(None, lambda: self._client.images.get(self.IMAGE_NAME))
        except docker.errors.ImageNotFound:
            await self._build_image()

    async def _build_image(self):
        """Build the sandbox image from the repo's containers/ directory."""
        dockerfile_dir = Path(__file__).resolve().parent.parent / "containers"
        if not (dockerfile_dir / "Dockerfile").exists():
            logger.warning(
                f"Image {self.IMAGE_NAME} not found and no Dockerfile at "
                f"{dockerfile_dir}. Please build it manually."
            )
            return
        logger.info(f"Building sandbox image {self.IMAGE_NAME} from {dockerfile_dir} ...")
        loop = asyncio.get_running_loop()
        try:
            await loop.run_in_executor(
                None,
                lambda: self._client.images.build(
                    path=str(dockerfile_dir), tag=self.IMAGE_NAME, rm=True
                ),
            )
            logger.info(f"Sandbox image {self.IMAGE_NAME} built successfully.")
        except Exception as e:
            logger.warning(
                f"Sandbox image build failed: {e}. "
                "Sandboxed execution will fail until the image is built."
            )
    
    async def execute(self, command: str, working_dir: str = '/workspace') -> SandboxResult:
        """Execute a command inside a fresh container.

        The container is always removed — even when the wait raises — so a
        hung or failed run never leaks detached containers onto the host.
        """
        if not self._client:
            return await LocalSandbox().execute(command, working_dir, self.timeout)

        start_time = time.time()
        timed_out = False
        container = None
        loop = asyncio.get_running_loop()
        try:
            # Run in executor to avoid blocking the event loop
            run_kwargs = dict(
                command=command,
                working_dir=working_dir,
                detach=True,
                network_mode="bridge" if self.network_enabled else "none",
                mem_limit=self.memory_limit,
                environment={"EXECUTION_TIMEOUT": str(self.timeout)},
            )
            if not self.network_enabled:
                # Fully isolated runs need no capabilities at all. When the
                # network is enabled we keep defaults so tools like nmap
                # (NET_RAW for SYN scans) still work.
                run_kwargs["cap_drop"] = ["ALL"]
            container = await loop.run_in_executor(
                None,
                lambda: self._client.containers.run(self.IMAGE_NAME, **run_kwargs),
            )

            # Wait for container to finish. A wait failure past the deadline
            # means the command outlived its budget — only that is a timeout.
            try:
                result = await loop.run_in_executor(
                    None, lambda: container.wait(timeout=self.timeout + 5)
                )
                exit_code = result.get('StatusCode', -1)
            except Exception:
                timed_out = True
                exit_code = -1

            # Best-effort log retrieval — a dead daemon must not mask the result
            try:
                stdout = await loop.run_in_executor(None, lambda: container.logs(stdout=True, stderr=False).decode('utf-8', errors='replace'))
                stderr = await loop.run_in_executor(None, lambda: container.logs(stdout=False, stderr=True).decode('utf-8', errors='replace'))
            except Exception:
                stdout, stderr = "", ""

        except Exception as e:
            # Container never started (image missing, daemon down, ...) —
            # that is an execution failure, not a timeout.
            exit_code = -1
            stdout = ""
            stderr = str(e)

        finally:
            if container is not None:
                try:
                    await loop.run_in_executor(None, lambda: container.remove(force=True))
                except Exception as e:
                    logger.warning(f"Failed to remove sandbox container: {e}")

        duration = time.time() - start_time
        return SandboxResult(exit_code, stdout, stderr, timed_out, duration)
    
    async def execute_python(self, code: str) -> SandboxResult:
        """Execute Python code in the sandbox."""
        encoded = base64.b64encode(code.encode('utf-8')).decode('utf-8')
        cmd = f"python3 -c \"import base64; exec(base64.b64decode('{encoded}'))\""
        return await self.execute(cmd)
    
    async def cleanup(self):
        """Remove all sandbox containers."""
        # Can be expanded to track and kill dangling containers
        pass

class LocalSandbox:
    """Fallback sandbox that runs commands locally without isolation."""
    async def execute(self, command: str, working_dir: str = '/workspace', timeout: int = 60) -> SandboxResult:
        start_time = time.time()
        timed_out = False
        exit_code = -1
        stdout = b""
        stderr = b""
        try:
            process = await asyncio.create_subprocess_shell(
                command,
                cwd=working_dir if working_dir != '/workspace' else None,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )
            try:
                stdout, stderr = await asyncio.wait_for(process.communicate(), timeout=timeout)
                exit_code = process.returncode
            except asyncio.TimeoutError:
                process.kill()
                stdout, stderr = await process.communicate()
                timed_out = True
        except Exception as e:
            stderr = str(e).encode()
            
        duration = time.time() - start_time
        return SandboxResult(
            exit_code, 
            stdout.decode('utf-8', errors='replace') if isinstance(stdout, bytes) else stdout, 
            stderr.decode('utf-8', errors='replace') if isinstance(stderr, bytes) else stderr, 
            timed_out, 
            duration
        )
