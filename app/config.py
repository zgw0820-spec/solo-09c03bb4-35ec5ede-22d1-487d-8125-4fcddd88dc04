"""Per-process configuration sourced from environment variables."""
from __future__ import annotations

import os
import socket


def _auto_ip() -> str:
    """Primary outbound IPv4 of this container/host."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("10.255.255.255", 9))
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()


class Config:
    def __init__(self) -> None:
        self.role: str = os.getenv("DHCP_ROLE", "old")
        self.server_id: str = os.getenv("DHCP_SERVER_ID") or _auto_ip()
        self.bind_host: str = os.getenv("DHCP_BIND_HOST", "0.0.0.0")
        self.dhcp_port: int = int(os.getenv("DHCP_SERVER_PORT", "67"))
        self.api_host: str = os.getenv("API_HOST", "0.0.0.0")
        self.api_port: int = int(os.getenv("API_PORT", "8000"))
        self.subnet_mask: str = os.getenv("DHCP_SUBNET_MASK", "255.255.255.0")
        self.router: str = os.getenv("DHCP_ROUTER", "10.10.20.1")
        self.broadcast: str = os.getenv("DHCP_BROADCAST_ADDR", "255.255.255.255")
        self.dns: str = os.getenv("DHCP_DNS", "10.10.20.1")
        self.lease_seconds: int = int(os.getenv("DHCP_LEASE_SECONDS", "3600"))
        self.offer_ttl: int = int(os.getenv("DHCP_OFFER_TTL", "30"))
        # If true, replies are unicast back to the request's source address
        # (used in the local loopback lab where two servers share one host).
        self.unicast_reply: bool = os.getenv("DHCP_UNICAST_REPLY", "0") == "1"
        self.db_path: str = os.getenv("DHCP_DB_PATH", f"/tmp/dhcp-{self.role}.db")

    def reply_kwargs(self) -> dict:
        return {"broadcast": not self.unicast_reply,
                "broadcast_addr": self.broadcast}
