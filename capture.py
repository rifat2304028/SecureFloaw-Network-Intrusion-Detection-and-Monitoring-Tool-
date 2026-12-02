"""Packet capture (live / PCAP), traffic statistics and the engine tying detection + storage together."""
import threading, time
from collections import Counter, deque
from datetime import datetime
from scapy.all import sniff, PcapReader, IP, TCP, UDP, ICMP, ARP, DNS, get_if_list
from detector import Detector
import database, config, logger

log = logger.setup()
FLAGS = [(0x01, "FIN"), (0x02, "SYN"), (0x04, "RST"), (0x08, "PSH"), (0x10, "ACK"), (0x20, "URG")]

def flag_str(f):
    return ",".join(n for b, n in FLAGS if f & b) or "NONE"

def list_interfaces():
    try:
        from scapy.arch.windows import get_windows_if_list      # friendly names on Windows
        return [{"id": i["name"], "label": i.get("description") or i["name"]} for i in get_windows_if_list()]
    except Exception:
        return [{"id": i, "label": i} for i in get_if_list()]

def parse(pkt):
    ts, n = float(pkt.time), len(pkt)
    if pkt.haslayer(IP):
        ip = pkt[IP]; proto, dport, flags = "Other", None, None
        if pkt.haslayer(TCP):
            proto, dport, flags = "TCP", int(pkt[TCP].dport), int(pkt[TCP].flags)
        elif pkt.haslayer(UDP):
            proto, dport = ("DNS" if pkt.haslayer(DNS) else "UDP"), int(pkt[UDP].dport)
        elif pkt.haslayer(ICMP):
            proto = "ICMP"
        return {"ts": ts, "src": ip.src, "dst": ip.dst, "proto": proto, "dport": dport, "flags": flags, "len": n}
    if pkt.haslayer(ARP):
        return {"ts": ts, "src": pkt[ARP].psrc, "dst": pkt[ARP].pdst, "proto": "ARP", "dport": None, "flags": None, "len": n}
    return None

class Engine:
    def __init__(self):
        self.detector, self.lock = Detector(config.load()), threading.Lock()
        self.stop_evt, self.thread = threading.Event(), None
        self.mode, self.source, self.error, self.run_id = "idle", "", "", None
        self._reset_stats()

    def _reset_stats(self):
        self.total, self.bytes, self.alert_count, self.proc_time = 0, 0, 0, 0.0
        self.protocols, self.src_ips, self.dst_ips, self.ports = Counter(), Counter(), Counter(), Counter()
        self.timeline, self.packets = Counter(), deque(maxlen=100)

    def set_config(self, cfg):
        with self.lock:
            self.detector.cfg.update(cfg)

    def _handle(self, pkt):
        t0 = time.perf_counter()
        info = parse(pkt)
        with self.lock:
            self.total += 1; self.bytes += len(pkt)
            if info:
                self.protocols[info["proto"]] += 1
                self.src_ips[info["src"]] += 1; self.dst_ips[info["dst"]] += 1
                if info["dport"] is not None: self.ports[info["dport"]] += 1
                self.timeline[int(info["ts"])] += 1
                self.packets.append({"time": datetime.fromtimestamp(info["ts"]).strftime("%H:%M:%S"),
                                     "src": info["src"], "dst": info["dst"], "proto": info["proto"],
                                     "dport": info["dport"], "len": info["len"],
                                     "flags": flag_str(info["flags"]) if info["flags"] is not None else ""})
                for a in self.detector.inspect(info):
                    a["source"], a["run_id"] = self.source, self.run_id
                    database.add_alert(a); self.alert_count += 1
                    log.warning("ALERT [%s] %s src=%s dst=%s | %s", a["severity"], a["alert_type"],
                                a["src_ip"], a["dst_ip"], a["reason"])
            else:
                self.protocols["Other"] += 1
            self.proc_time += time.perf_counter() - t0

    def _start(self, target, label, mode):
        if self.thread and self.thread.is_alive():
            return False, "Already running. Stop it first."
        with self.lock:
            self._reset_stats(); self.detector.reset()
        self.stop_evt.clear(); self.error = ""; self.run_id = None; self.mode, self.source = mode, label
        return True, "Started"

    def start_live(self, iface=None):
        ok, msg = self._start(None, f"live:{iface or 'default'}", "live")
        if not ok: return ok, msg
        def run():
            try:
                while not self.stop_evt.is_set():
                    sniff(iface=iface or None, prn=self._handle, store=False, timeout=1)
            except Exception as e:                     # usually missing admin/root or Npcap
                self.error = f"Capture failed: {e}"; log.exception("Live capture failed")
            self.mode = "idle"; log.info("Live capture stopped (%d packets, %d alerts)", self.total, self.alert_count)
        log.info("Live capture started on %s", iface or "default interface")
        self.thread = threading.Thread(target=run, daemon=True); self.thread.start()
        return True, "Started"

    def analyze_pcap(self, path, name):
        ok, msg = self._start(None, f"pcap:{name}", "pcap")
        if not ok: return ok, msg
        self.run_id = rid = database.add_run(name)
        def run():
            t0, status = time.perf_counter(), "Completed"
            try:
                with PcapReader(path) as r:
                    for pkt in r:
                        if self.stop_evt.is_set(): status = "Stopped"; break
                        self._handle(pkt)
            except Exception as e:
                status = "Failed"; self.error = f"PCAP error: {e}"; log.exception("PCAP analysis failed: %s", name)
            database.finish_run(rid, self.total, self.alert_count, time.perf_counter() - t0, status)
            self.mode = "idle"; log.info("PCAP %s %s: %d packets, %d alerts", name, status.lower(), self.total, self.alert_count)
        log.info("PCAP analysis started: %s (run #%d)", name, rid)
        self.thread = threading.Thread(target=run, daemon=True); self.thread.start()
        return True, "Started"

    def stop(self):
        self.stop_evt.set()

    def snapshot(self):
        with self.lock:
            return {
                "mode": self.mode, "source": self.source, "error": self.error, "run_id": self.run_id,
                "total": self.total, "bytes": self.bytes, "alerts": self.alert_count,
                "protocols": dict(self.protocols.most_common()),
                "top_src": self.src_ips.most_common(10), "top_dst": self.dst_ips.most_common(10),
                "top_ports": [[str(p), n] for p, n in self.ports.most_common(10)],
                "timeline": sorted(self.timeline.items())[-60:],
                "avg_delay_ms": round(self.proc_time / self.total * 1000, 4) if self.total else 0,
                "severity": database.severity_counts()}

    def recent_packets(self):
        with self.lock:
            return list(self.packets)[::-1]
