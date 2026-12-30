# Wireshark lab | The portal will not open

**Support ticket** · A student can resolve the control hostname, but the campus portal does not open. Use three short synthetic packet captures to decide what the evidence actually establishes.

![DNS timeline](topology.png)

## Five-minute Wireshark exercise

Download the repository as a ZIP and extract it. Open each PCAP in Wireshark. There is no need for a live network, administrator privileges or any university account. These are fictional systems using documentation addresses and .test names.

1. In [before.pcap](before.pcap), use the display filter `dns.qry.name == "portal.example.test"`. Expand Domain Name System in both packets. Compare transaction ID, client port, flags and response code.
2. Filter `dns.flags.rcode == 3`. What does the negative answer establish about reachability of the resolver?
3. In [after.pcap](after.pcap), filter `dns.a == 192.0.2.80`. Inspect the answer, TTL and response time.
4. In [unanswered.pcap](unanswered.pcap), compare the portal request with the control exchange. Decide what you would request from the customer before escalating.

## Repeat with Python

Python 3.10+ and dpkt are sufficient. From the extracted folder:

```sh
python -m pip install -r requirements.txt
python analyze.py
python -m unittest -v
```

Run `python make_samples.py` to regenerate the three files locally. No packets are transmitted. The parser targets the included IPv4 UDP A-query exercises. It matches the client and server address/port pairs, DNS ID and hostname. It does not reconstruct TCP streams, encrypted DNS or complex retransmissions.

## Answer key

| Capture | Portal observation | Interpretation |
|---|---|---|
| before | NXDOMAIN after 24 ms | The resolver replied that the name did not exist in its view. Check spelling, the intended DNS view and the record with the DNS owner. |
| after | 192.0.2.80 after 18 ms, TTL 120 | The observed lookup succeeded. HTTP and TLS have not been tested. |
| unanswered | No matching reply in the capture | Check the capture window and observation point. Packet loss, filtering or an incomplete capture are possible. |

The control name returns 192.0.2.81 in 12 ms in each trace. The snapshots alone do not establish which configuration change fixed the name.

**Example customer update** · The resolver now returns the expected portal address. Please retry the page and share the exact browser error and timestamp if the problem persists.
