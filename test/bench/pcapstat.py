#!/usr/bin/env python3
"""Wire statistics of one bench run from the router's two pcaps.

    pcapstat.py --client 10.99.1.12 run.cli.pcap run.srv.pcap

Prints one JSON object: datagrams each way as sent and as arrived (the
difference is what the path dropped), and what an observer that parses the
flow as QUIC sees from the client: Initial flights, their connection IDs,
long headers that are not QUIC v1, local ports.

Only the standard library: the router container has nothing else.
"""
import argparse
import json
import struct
import sys

PORT = 443


def packets(path):
    """(time, src, sport, dst, dport, payload) of UDP/IPv4 packets."""
    with open(path, "rb") as f:
        hdr = f.read(24)
        if len(hdr) < 24:
            return
        magic = struct.unpack("<I", hdr[:4])[0]
        if magic in (0xA1B2C3D4, 0xA1B23C4D):
            e = "<"
        elif magic in (0xD4C3B2A1, 0x4D3CB2A1):
            e = ">"
        else:
            raise ValueError(f"{path}: not a pcap file")
        nano = magic in (0xA1B23C4D, 0x4D3CB2A1)
        link = struct.unpack(e + "I", hdr[20:24])[0]
        while True:
            rec = f.read(16)
            if len(rec) < 16:
                return
            sec, frac, incl, _ = struct.unpack(e + "IIII", rec)
            data = f.read(incl)
            t = sec + frac / (1e9 if nano else 1e6)
            if link == 1:  # Ethernet
                if len(data) < 14:
                    continue
                etype = struct.unpack("!H", data[12:14])[0]
                off = 14
                if etype == 0x8100:
                    etype = struct.unpack("!H", data[16:18])[0]
                    off = 18
                if etype != 0x0800:
                    continue
                ip = data[off:]
            elif link == 113:  # Linux cooked
                if struct.unpack("!H", data[14:16])[0] != 0x0800:
                    continue
                ip = data[16:]
            elif link in (101, 228):  # raw IPv4
                ip = data
            else:
                continue
            if len(ip) < 20 or ip[0] >> 4 != 4 or ip[9] != 17:
                continue
            ihl = (ip[0] & 0x0F) * 4
            frag = struct.unpack("!H", ip[6:8])[0]
            if frag & 0x1FFF:  # a later fragment: no UDP header
                continue
            src = ".".join(map(str, ip[12:16]))
            dst = ".".join(map(str, ip[16:20]))
            udp = ip[ihl:]
            if len(udp) < 8:
                continue
            sport, dport, ulen = struct.unpack("!HHH", udp[:6])
            # payload is cut by the snaplen; the UDP length is the real size
            yield t, src, sport, dst, dport, udp[8:], ulen - 8


def is_initial(p):
    return len(p) >= 6 and p[0] & 0xF0 == 0xC0 and p[1:5] == b"\x00\x00\x00\x01"


def dcid(p):
    n = p[5]
    return p[6:6 + n].hex()


def side(path, client, SERVER):
    st = {"up": 0, "down": 0, "up_bytes": 0, "down_bytes": 0}
    flights = []  # (time, dcid)
    bad_long = 0
    short_shape = 0
    ports = set()
    max_up = 0
    first_down = None
    initials_after_answer = 0
    for t, src, sport, dst, dport, p, size in packets(path):
        if src == client and dst == SERVER and dport == PORT:
            st["up"] += 1
            st["up_bytes"] += size
            max_up = max(max_up, size)
            ports.add(sport)
            if is_initial(p):
                d = dcid(p)
                if not flights or flights[-1][1] != d or t - flights[-1][0] > 0.3:
                    flights.append((t, d))
                    if first_down is not None:
                        initials_after_answer += 1
                else:
                    flights[-1] = (t, d)
            elif p and p[0] & 0x80:
                bad_long += 1  # a long header that is not a QUIC v1 Initial
            elif p and p[0] & 0xC0 == 0x40:
                short_shape += 1
        elif src == SERVER and sport == PORT and dst == client:
            st["down"] += 1
            st["down_bytes"] += size
            if first_down is None:
                first_down = t
    st["initial_flights"] = len(flights)
    st["initial_dcids"] = len({d for _, d in flights})
    st["initial_flights_after_answer"] = initials_after_answer
    st["long_not_initial"] = bad_long
    st["short_shaped"] = short_shape
    st["client_ports"] = len(ports)
    st["max_datagram"] = max_up
    return st


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--client", required=True)
    ap.add_argument("--server", default="10.99.2.10")
    ap.add_argument("cli_pcap")
    ap.add_argument("srv_pcap")
    a = ap.parse_args()
    c = side(a.cli_pcap, a.client, a.server)  # as the client sent / as it reached the client
    s = side(a.srv_pcap, a.client, a.server)  # as it reached the server / as the server sent
    out = {
        "up_sent": c["up"], "up_arrived": s["up"],
        "down_sent": s["down"], "down_arrived": c["down"],
        "initial_flights": c["initial_flights"], "initial_dcids": c["initial_dcids"],
        "initial_flights_after_answer": c["initial_flights_after_answer"],
        "long_not_initial": c["long_not_initial"], "short_shaped": c["short_shaped"],
        "client_ports": c["client_ports"], "max_datagram": c["max_datagram"],
    }
    json.dump(out, sys.stdout, separators=(",", ":"))


if __name__ == "__main__":
    main()
