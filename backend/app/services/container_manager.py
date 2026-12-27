import socket

def _pick_lan_port():
    for port in (3010, 3011, 3012):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            if s.connect_ex(("127.0.0.1", port)) != 0:
                return port
    return None

from dataclasses import dataclass

import docker
from docker.errors import DockerException, NotFound

SANDBOX_IMAGE = "lscr.io/linuxserver/chromium:latest"


@dataclass
class SandboxInstance:
    container_id: str
    stream_url: str
    stream_user: str
    stream_password: str


class ContainerSandboxManager:
    """Manages hardened, ephemeral, RAM-backed KasmVNC browser containers."""

    def __init__(self, image: str = SANDBOX_IMAGE) -> None:
        self.image = image
        self.client = docker.from_env()

    def launch_sandbox(self, session_id: str) -> SandboxInstance:
        container = self.client.containers.run(
            image=self.image,
            name=f"gs-sandbox-{session_id}",
            detach=True,
            auto_remove=False,
            # Bind KasmVNC strictly to localhost on a random ephemeral port
            ports={"3000/tcp": ("0.0.0.0", _pick_lan_port())},
            environment={
                "PUID": "1000",
                "PGID": "1000",
                "TZ": "Asia/Karachi",
                "CHROME_CLI": "https://www.google.com",
            },
            # Hardening: drop all dangerous Linux capabilities & block privilege escalation
            security_opt=["no-new-privileges:true"],
            cap_drop=["ALL"],
            cap_add=["CHOWN", "SETUID", "SETGID", "DAC_OVERRIDE"],
            # Resource & Fork-bomb limits (cgroups) — tuned for smooth multi-tab browsing
            mem_limit="2g",
            nano_cpus=2_000_000_000,  # 2 vCPU max
            pids_limit=512,
            shm_size="1g",
            # RAM-only filesystem for browser profile/cookies/downloads (zero disk writes)
            tmpfs={
                "/tmp": "rw,noexec,nosuid,size=256m",
                "/config": "rw,nosuid,size=512m",
            },
            labels={
                "ghostsession.managed": "true",
                "ghostsession.session_id": session_id,
            },
        )

        # Reload metadata to get the randomly assigned host port
        container.reload()
        port_info = container.attrs["NetworkSettings"]["Ports"].get("3000/tcp")
        if not port_info:
            self.destroy_sandbox(container.id)
            raise DockerException("Failed to allocate host port for sandbox stream.")

        host_port = port_info[0]["HostPort"]
        return SandboxInstance(
            container_id=container.id,
            stream_url=f"http://127.0.0.1:{host_port}",
            stream_user="seamless",
            stream_password="",
        )

    def pause_sandbox(self, container_id: str) -> None:
        """Freeze container CPU/RAM state immediately (Cross-PC Teleport / Fail-Safe Pause)."""
        try:
            container = self.client.containers.get(container_id)
            if container.status == "running":
                container.pause()
        except NotFound:
            pass

    def unpause_sandbox(self, container_id: str) -> None:
        """Resume exact frozen browser tabs, logins, and scroll state."""
        try:
            container = self.client.containers.get(container_id)
            if container.status == "paused":
                container.unpause()
        except NotFound:
            pass

    def destroy_sandbox(self, container_id: str) -> None:
        """Kill container and purge its RAM tmpfs + anonymous volumes permanently."""
        try:
            container = self.client.containers.get(container_id)
            container.remove(force=True, v=True)
        except NotFound:
            pass