"""Rule-based detection engine (independent of Scapy, works on parsed packet dicts).

Packet dict keys: ts (float), src, dst, proto, dport (int|None), flags (int|None)
Time is taken from packet timestamps, so live capture and PCAP replay behave identically.
"""
from collections import defaultdict, deque
from datetime import datetime

DEFAULT_CFG = {
    "scan_ports": 15,       # distinct dst ports from one source ...
    "scan_window": 10,      # ... within N seconds -> port scan
    "repeat_syn": 30,       # SYNs to same ip:port ...
    "repeat_window": 10,    # ... within N seconds -> repeated connection attempts
    "rate_pkts": 200,       # packets from one source ...
    "rate_window": 5,       # ... within N seconds -> high connection rate
    "icmp_pkts": 50,        # ICMP packets from one source ...
    "icmp_window": 5,       # ... within N seconds -> ICMP flood
    "cooldown": 30,         # seconds before same alert (type+src) repeats
    "sensitive_ports": [23, 3389, 445, 5900],
}

PORT_NAMES = {23: "Telnet", 3389: "RDP", 445: "SMB", 5900: "VNC"}

def _trim(dq, now, win, key=lambda x: x):
    while dq and now - key(dq[0]) > win:
        dq.popleft()

class Detector:
    def __init__(self, cfg=None):
        self.cfg = {**DEFAULT_CFG, **(cfg or {})}
        self.reset()

    def reset(self):
        self.ports = defaultdict(deque)      # src -> (t, dport)
        self.syns = defaultdict(deque)       # (src,dst,dport) -> t
        self.rate = defaultdict(deque)       # src -> t
        self.icmp = defaultdict(deque)       # src -> t
        self.last = {}                       # (type, src) -> t

    def _alert(self, p, severity, atype, reason, out):
        key = (atype, p["src"])
        if p["ts"] - self.last.get(key, -1e18) < self.cfg["cooldown"]:
            return
        self.last[key] = p["ts"]
        out.append({
            "timestamp": datetime.fromtimestamp(p["ts"]).strftime("%Y-%m-%d %H:%M:%S"),
            "src_ip": p["src"], "dst_ip": p["dst"], "protocol": p["proto"],
            "severity": severity, "alert_type": atype, "reason": reason})

    def inspect(self, p):
        c, out, now, src = self.cfg, [], p["ts"], p["src"]
        if not src or src == "-":
            return out

        # High connection / packet rate
        r = self.rate[src]; r.append(now); _trim(r, now, c["rate_window"])
        if len(r) >= c["rate_pkts"]:
            self._alert(p, "Medium", "High Connection Rate",
                        f"{len(r)} packets from {src} in {c['rate_window']}s (threshold {c['rate_pkts']})", out)

        if p["proto"] == "ICMP":
            q = self.icmp[src]; q.append(now); _trim(q, now, c["icmp_window"])
            if len(q) >= c["icmp_pkts"]:
                self._alert(p, "Medium", "ICMP Flood",
                            f"{len(q)} ICMP packets in {c['icmp_window']}s from {src}", out)

        if p["proto"] == "TCP" and p["flags"] is not None:
            f, dport = p["flags"], p["dport"]
            # Malformed flag combinations used by stealth scans
            if f == 0:
                self._alert(p, "High", "NULL Scan", "TCP packet with no flags set (NULL scan)", out)
            elif f & 0x29 == 0x29:
                self._alert(p, "High", "XMAS Scan", "TCP packet with FIN+PSH+URG flags (XMAS scan)", out)

            if f & 0x12 == 0x02:  # SYN without ACK = new connection attempt
                pq = self.ports[src]; pq.append((now, dport)); _trim(pq, now, c["scan_window"], key=lambda x: x[0])
                distinct = len({d for _, d in pq})
                if distinct >= c["scan_ports"]:
                    self._alert(p, "High", "Port Scan",
                                f"{src} probed {distinct} distinct ports in {c['scan_window']}s", out)

                sq = self.syns[(src, p["dst"], dport)]; sq.append(now); _trim(sq, now, c["repeat_window"])
                if len(sq) >= c["repeat_syn"]:
                    self._alert(p, "Medium", "Repeated Connection Attempts",
                                f"{len(sq)} SYNs to {p['dst']}:{dport} in {c['repeat_window']}s (possible brute force/SYN flood)", out)

                if dport in c["sensitive_ports"]:
                    self._alert(p, "Low", "Sensitive Port Access",
                                f"Connection attempt to sensitive port {dport} ({PORT_NAMES.get(dport, 'custom')})", out)
        return out
