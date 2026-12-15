# data_plane/collector.py
from collections import defaultdict
import os
import time
from typing import Dict, List, Optional
import paramiko
from shared.contract import TelemetryBundle

MGMT_IP = os.getenv("IOTGOAT_MGMT_IP", "192.168.56.10")
SSH_USER = os.getenv("IOTGOAT_SSH_USER", "root")
SSH_PASSWORD = os.getenv("IOTGOAT_SSH_PASSWORD", "")  # Optional if SSH keys are configured
LAN_IP = os.getenv("IOTGOAT_LAN_IP", "192.168.1.1")
POLL_INTERVAL = float(os.getenv("POLL_INTERVAL_SEC", "5.0"))


class GatewayCollector:
    def __init__(
        self,
        host: str = MGMT_IP,
        user: str = SSH_USER,
        password: str = SSH_PASSWORD,
    ):
        self.host = host
        self.user = user
        self.password = password or None
        self.latest_bundle: Optional[TelemetryBundle] = None


    def _run_remote(self, cmd: str, timeout: float = 4.0) -> str:
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        try:
            client.connect(
                hostname=self.host,
                username=self.user,
                password=self.password,
                timeout=timeout,
                allow_agent=True,
                look_for_keys=True,
            )
            _, stdout, _ = client.exec_command(cmd, timeout=timeout)
            return stdout.read().decode("utf-8", errors="ignore")
        finally:
            client.close()
            
    def collect_once(self) -> TelemetryBundle:
        cmd = (
            "cat /proc/net/arp; echo '===CONN==='; "
            "cat /proc/net/nf_conntrack 2>/dev/null | head -n 200; echo '===UPNP==='; "
            "iptables -t nat -L MINIUPNPD -n 2>/dev/null || true; echo '===DNSMASQ==='; "
            "pidof dnsmasq >/dev/null && echo 'ALIVE' || echo 'DEAD'; echo '===LOGS==='; "
            "logread 2>/dev/null | tail -n 10 || true"
        )
        raw = self._run_remote(cmd)
        sections: Dict[str, List[str]] = defaultdict(list)
        current = "ARP"

        for line in raw.splitlines():
            s = line.strip()
            if s.startswith("===") and s.endswith("==="):
                current = s.strip("=")
                continue
            if s:
                sections[current].append(s)

        # 1. Parse ARP table & detect duplicate MACs (ARP_MITM)
        arp_table: List[Dict[str, str]] = []
        mac_to_ips: Dict[str, List[str]] = defaultdict(list)
        for row in sections["ARP"][1:]:
            parts = row.split()
            if len(parts) >= 4 and parts[2] != "0x0":
                ip, mac = parts[0], parts[3].lower()
                arp_table.append({"ip": ip, "mac": mac})
                mac_to_ips[mac].append(ip)

        triggers: List[str] = []
        for mac, ips in mac_to_ips.items():
            if len(set(ips)) > 1:
                triggers.append(f"duplicate_mac_detected:{mac}")

        # 2. Check dnsmasq health (DNS_DOS)
        dnsmasq_alive = "ALIVE" in sections["DNSMASQ"]
        if not dnsmasq_alive:
            triggers.append("dnsmasq_down")

        # 3. Check MiniUPnP NAT rules (UPNP_ABUSE)
        upnp_forwards = [
            r
            for r in sections["UPNP"][2:]
            if not r.startswith("Chain ") and not r.startswith("target ")
        ]
        if upnp_forwards:
            triggers.append("unauthorized_upnp_forward")

        # 4. Summarize conntrack flows (DNS_DOS & PORT_SCAN)
        conn_counts: Dict[tuple, int] = defaultdict(int)
        scan_ports: Dict[str, set] = defaultdict(set)
        for row in sections["CONN"]:
            tokens = row.split()
            proto = tokens[2] if len(tokens) > 2 else ""
            src = next((t.split("=", 1)[1] for t in tokens if t.startswith("src=")), None)
            dport = next((t.split("=", 1)[1] for t in tokens if t.startswith("dport=")), None)
            if src and proto:
                conn_counts[(src, proto, dport or "")] += 1
                if dport and dport.isdigit():
                    scan_ports[src].add(int(dport))

        conntrack_summary: List[Dict[str, str]] = []
        for (src, proto, dport), cnt in sorted(conn_counts.items(), key=lambda x: -x[1])[:15]:
            conntrack_summary.append(
                {"src": src, "proto": proto, "dport": dport, "count": str(cnt)}
            )
            if proto == "udp" and dport == "53" and cnt >= 50:
                triggers.append(f"udp_53_spike:{src}")

        for src, ports in scan_ports.items():
            if len(ports) > 10:
                triggers.append(f"port_scan_burst:{src}")

        bundle = TelemetryBundle(
            timestamp=time.time(),
            gateway_ip=LAN_IP,
            arp_table=arp_table,
            conntrack_summary=conntrack_summary,
            miniupnpd_forwards=upnp_forwards[:10],
            dnsmasq_alive=dnsmasq_alive,
            recent_logs=sections["LOGS"][-10:],
            anomaly_triggers=sorted(set(triggers)),
        )
        self.latest_bundle = bundle
        return bundle

    def poll_loop(self, interval: float = POLL_INTERVAL) -> None:
        while True:
            try:
                self.collect_once()
            except Exception as exc:
                print(f"[COLLECTOR ERROR] {exc}")
            time.sleep(interval)


if __name__ == "__main__":
    b = GatewayCollector().collect_once()
    print(b.model_dump_json(indent=2))
