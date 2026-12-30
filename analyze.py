"""Match IPv4/UDP DNS requests with replies in a local lab capture."""
from pathlib import Path
from collections import defaultdict, deque
import sys
from ipaddress import IPv4Address
import dpkt

ROOT = Path(__file__).parent


def analyze(path):
    pending = defaultdict(deque)
    rows = []
    with Path(path).open('rb') as stream:
        for frame, (ts, packet) in enumerate(dpkt.pcap.Reader(stream), 1):
            try:
                ip = dpkt.ethernet.Ethernet(packet).data
                if not isinstance(ip, dpkt.ip.IP) or not isinstance(ip.data, dpkt.udp.UDP):
                    continue
                udp = ip.data
                if 53 not in (udp.sport, udp.dport):
                    continue
                dns = dpkt.dns.DNS(udp.data)
            except (dpkt.UnpackError, ValueError, IndexError):
                continue
            if not dns.qd or dns.qd[0].type != 1:
                continue
            domain = dns.qd[0].name.lower().rstrip('.')
            a, b = (ip.src, udp.sport), (ip.dst, udp.dport)
            if dns.qr:
                a, b = b, a
            key = (a, b, dns.id, domain)
            if not dns.qr:
                row = dict(frame=frame, domain=domain, status='NO_REPLY_SEEN', ms=None, answers=[])
                rows.append(row)
                pending[key].append((ts, row))
            elif pending[key]:
                start, row = pending[key].popleft()
                answers = [str(IPv4Address(r.ip)) for r in dns.an if r.type == 1]
                state = {0: 'ANSWER' if answers else 'NO_A_RECORD', 2: 'SERVFAIL',
                         3: 'NXDOMAIN'}.get(dns.rcode, f'RCODE_{dns.rcode}')
                row.update(status=state, ms=round(float(ts - start) * 1000, 2),
                           answers=answers)
    return rows


if __name__ == '__main__':
    paths = [Path(p) for p in sys.argv[1:]] or [ROOT / (p + '.pcap') for p in ('before','after','unanswered')]
    for path in paths:
        print(path.name)
        for row in analyze(path):
            delay = '-' if row['ms'] is None else str(row['ms']) + ' ms'
            print(row['frame'], row['domain'], row['status'], delay, ', '.join(row['answers']))
