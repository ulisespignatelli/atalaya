"""Importa una o más capturas PCAP/PCAPNG: activos y flujos observados (solo lectura)."""
import os
from collections import Counter

from ..capture.oui import BUILTIN_OUI, lookup
from ..capture.pcap import iter_packets
from ..capture.protocols import classify, inspect


def import_capture(paths, model, oui=None):
    table = oui if oui is not None else BUILTIN_OUI
    warnings = []
    for path in paths:
        source = f"captura:{os.path.basename(path)}"
        hosts, flows = {}, {}
        packets = ot_packets = 0
        t0 = t1 = None
        for pkt in iter_packets(path):
            packets += 1
            t0 = pkt.ts if t0 is None else min(t0, pkt.ts)
            t1 = pkt.ts if t1 is None else max(t1, pkt.ts)
            cls = classify(pkt)
            if cls is None:
                continue
            ot_packets += 1
            proto, port, client_is_src = cls
            client, server = ((pkt.src_ip, pkt.dst_ip) if client_is_src
                              else (pkt.dst_ip, pkt.src_ip))
            h = hosts.setdefault(pkt.src_ip, {"macs": Counter(), "client": set(), "server": set()})
            if pkt.src_mac:
                h["macs"][pkt.src_mac] += 1
            hosts.setdefault(pkt.dst_ip, {"macs": Counter(), "client": set(), "server": set()})
            key = (client, server, proto, port, "tcp" if pkt.proto == 6 else "udp")
            f = flows.setdefault(key, {"c2s": 0, "s2c": 0, "functions": Counter(), "changes": 0})
            f["c2s" if client_is_src else "s2c"] += 1
            res = inspect(proto, pkt.payload, client_is_src)
            if res:
                f["functions"][res[0]] += 1
                f["changes"] += int(res[1])
        if not flows:
            warnings.append(f"{os.path.basename(path)}: no se encontró tráfico de protocolos "
                            "industriales conocidos")
        for (client, server, proto, _port, _tr), f in flows.items():
            if f["s2c"] > 0:
                hosts[client]["client"].add(proto)
                hosts[server]["server"].add(proto)

        shared = Counter(m for h in hosts.values() for m in h["macs"])
        ids = {}
        for ip, h in sorted(hosts.items()):
            mac = h["macs"].most_common(1)[0][0] if h["macs"] else ""
            roles = (["controller_or_field_device"] if h["server"] and not h["client"] else
                     ["master_or_workstation"] if h["client"] and not h["server"] else
                     ["gateway_or_mixed"] if h["client"] and h["server"] else [""])
            router_mac = bool(mac) and shared[mac] > 3
            ids[ip] = model.upsert_asset(
                ip=ip, source=source, mac=mac,
                vendor="" if router_mac else lookup(mac, table),
                protocols=sorted(h["client"] | h["server"]), role_guess=roles[0])
        for (client, server, proto, port, transport), f in flows.items():
            model.upsert_flow(ids[client], ids[server], port, transport, protocol=proto,
                              observed=True, answered=f["s2c"] > 0, state_changing=f["changes"],
                              functions=dict(f["functions"]), source=source)
        model.meta.setdefault("captures", []).append(
            {"file": os.path.basename(path), "start": t0, "end": t1,
             "packets": packets, "ot_packets": ot_packets})
    return warnings
