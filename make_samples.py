"""Write synthetic packets to disk. No sockets or live capture."""
from pathlib import Path
from ipaddress import IPv4Address
import dpkt

ROOT = Path(__file__).parent
CLIENT, SERVER = (IPv4Address(ip).packed for ip in ['192.0.2.10','192.0.2.53'])
MAC_A, MAC_B = bytes.fromhex('020000000010'), bytes.fromhex('020000000053')


def packet(dns, port, reply=False):
    src, dst, smac, dmac, sport, dport = CLIENT, SERVER, MAC_A, MAC_B, port, 53
    if reply:
        src, dst, smac, dmac, sport, dport = dst, src, dmac, smac, dport, sport
    udp = dpkt.udp.UDP(sport=sport, dport=dport, data=bytes(dns))
    udp.ulen = len(udp)
    ip = dpkt.ip.IP(src=src, dst=dst, p=17, ttl=64, data=udp)
    return bytes(dpkt.ethernet.Ethernet(src=smac, dst=dmac, type=0x0800, data=ip))


def exchange(domain, identifier, start, delay, address=None):
    q = dpkt.dns.DNS.Q(name=domain, type=1)
    port = 51000 + identifier
    request = dpkt.dns.DNS(id=identifier, op=0x0100, qd=[q])
    packets = [(start, packet(request, port))]
    if delay is not None:
        answers = []
        if address:
            answers.append(dpkt.dns.DNS.RR(name=domain, type=1, ttl=120,
                                           ip=IPv4Address(address).packed))
        response = dpkt.dns.DNS(id=identifier, op=0x8180 if answers else 0x8183,
                                qd=[q], an=answers)
        packets.append((start + delay / 1000, packet(response, port, True)))
    return packets


if __name__ == '__main__':
    for i, (case, delay, ip) in enumerate([('before', 24, None),
                                           ('after', 18, '192.0.2.80'),
                                           ('unanswered', None, None)]):
        start = 1767225600 + i * 60
        packets = exchange('portal.example.test', 101, start, delay, ip)
        packets += exchange('control.example.test', 102, start + 1, 12, '192.0.2.81')
        with (ROOT / (case + '.pcap')).open('wb') as stream:
            writer = dpkt.pcap.Writer(stream)
            writer.writepkts(packets)
