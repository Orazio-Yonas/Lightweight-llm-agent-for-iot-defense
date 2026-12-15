# shared/contract.py
from typing import Dict, List, Literal, Optional
from pydantic import BaseModel, Field


class TelemetryBundle(BaseModel):
    timestamp: float
    gateway_ip: str = "192.168.1.1"
    arp_table: List[Dict[str, str]] = Field(default_factory=list)
    conntrack_summary: List[Dict[str, str]] = Field(default_factory=list)
    miniupnpd_forwards: List[str] = Field(default_factory=list)
    dnsmasq_alive: bool = True
    recent_logs: List[str] = Field(default_factory=list)
    anomaly_triggers: List[str] = Field(default_factory=list)


class ContainmentDecision(BaseModel):
    attack_class: Literal[
        "ARP_MITM",
        "DNS_DOS",
        "UPNP_ABUSE",
        "PORT_SCAN",
        "BENIGN",
    ]
    action: Literal["NO_ACTION", "DROP_IP", "RATE_LIMIT_IP"]
    target_ip: Optional[str] = None
    protocol: Literal["all", "tcp", "udp", "icmp"] = "all"
    port: Optional[int] = None
    restart_dnsmasq: bool = False
    reason: str = Field(..., max_length=200)


class EnforceResponse(BaseModel):
    applied: bool
    rejected_reason: Optional[str] = None
    rolled_back: bool = False
    enforcement_latency_ms: float = 0.0