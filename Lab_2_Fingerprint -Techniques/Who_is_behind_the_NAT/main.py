"""
Who is behind the NAT?

A small office browses its intranet server through a NAT router. Seen from outside, every PC has the same address: 198.51.100.7, with source ports rewritten by the NAT. The capture was taken on the WAN side of the NAT and covers 30 minutes.

Your capture is in the attachments. Someone logged in to the admin panel: the capture contains a single POST /admin/login. Find every other connection made by the same PC.

Each HTTP request carries a header X-Trace: <n>-<6 hex digits> with n from 1 to 8. Every PC sends its own pieces, so you have to separate the PCs first. Take the pieces sent by the admin's PC, sort them by n and join them into a 48-digit token, then submit it as the flag netsec{<token>}.

Techniques
Pick one of the following. Each one alone is enough to isolate the admin's PC.

TCP timestamps. The TSval option counts clock ticks since boot, at a rate hz that depends on the host. Plot TSval against time: every PC lies on its own line. Find the anchor's line and the connections on it. Reference: T. Kohno, A. Broido, K. C. Claffy, Remote Physical Device Fingerprinting, IEEE Symposium on Security and Privacy, 2005: https://catalog.caida.org/paper/2005_fingerprinting/
SYN signature (p0f-style). Initial TTL, window size, MSS, window scale and the order of the TCP options in the SYN depend on the OS and on the network configuration of the PC. Build the anchor's signature and compare it with every SYN. Beware: single fields are shared by several PCs. Reference: M. Zalewski, p0f v3 (passive OS fingerprinting tool): https://lcamtuf.coredump.cx/p0f3/
Round-trip time. The capture point is at the NAT, so the delay between a server segment and the client's ACK is the round trip between the PC and the NAT. Wireshark shows it as tcp.analysis.ack_rtt. Each PC has its own typical value: compare the median per connection, not single samples.
Useful Wireshark fields: tcp.stream, tcp.options.timestamp.tsval, ip.ttl, tcp.window_size_value, tcp.options.mss_val, tcp.options.wscale.shift, tcp.analysis.ack_rtt, http.request.line. Use tshark -T fields or a script (Python with scapy or dpkt) to process every connection.
"""

from scapy.all import rdpcap, IP, TCP
from scapy.layers.http import HTTPRequest

CAPTURE_FILE = "capture-7.pcap"

packets = rdpcap(CAPTURE_FILE)

# Find the login request.
admin = None

for packet in packets:
    if packet.haslayer(HTTPRequest):
        request = packet[HTTPRequest]
        if request.Method == b"POST" and request.Path == b"/admin/login":
            admin = packet
            break

if admin is None:
    raise SystemExit("POST /admin/login request not found.")

# Store the endpoints of the admin login connection.
admin_ip = admin[IP]
admin_tcp = admin[TCP]

admin_source_ip = admin_ip.src
admin_destination_ip = admin_ip.dst
admin_source_port = admin_tcp.sport
admin_destination_port = admin_tcp.dport

headers = admin[HTTPRequest].Unknown_Headers or {}
admin_x_trace = headers.get(b"X-Trace", b"").decode()

# Collect the initial client SYN packets.
syn_packets = [
    packet for packet in packets
    if packet.haslayer(IP)
    and packet.haslayer(TCP)
    and packet[TCP].flags == "S"
]

# Find the SYN packet for the login connection.
admin_syn = None

for syn in syn_packets:
    syn_ip = syn[IP]
    syn_tcp = syn[TCP]

    if (
        syn_ip.src == admin_source_ip
        and syn_ip.dst == admin_destination_ip
        and syn_tcp.sport == admin_source_port
        and syn_tcp.dport == admin_destination_port
    ):
        admin_syn = syn
        break

if admin_syn is None:
    raise SystemExit("SYN packet for the admin connection not found.")

# Extract the signature from the SYN packet.
reference_ip = admin_syn[IP]
reference_tcp = admin_syn[TCP]

reference_ttl = reference_ip.ttl
reference_window = reference_tcp.window

reference_options = reference_tcp.options
options_by_name = dict(reference_options)

reference_mss = options_by_name.get("MSS")
reference_wscale = options_by_name.get("WScale")
reference_option_order = tuple(name for name, value in reference_options)

print("Admin connection:")
print(f"{admin_source_ip}:{admin_source_port} -> {admin_destination_ip}:{admin_destination_port}")
print("X-Trace:", admin_x_trace)

print("\nReference SYN signature:")
print("TTL:", reference_ttl)
print("Window size:", reference_window)
print("MSS:", reference_mss)
print("Window scale:", reference_wscale)
print("Option order:", reference_option_order)
print("Full options:", reference_options)


# Find SYN packets with the same signature as the admin connection.
matching_connections = set()

for syn in syn_packets:
    syn_ip = syn[IP]
    syn_tcp = syn[TCP]

    options = syn_tcp.options
    options_by_name = dict(options)

    ttl = syn_ip.ttl
    window = syn_tcp.window
    mss = options_by_name.get("MSS")
    wscale = options_by_name.get("WScale")
    option_order = tuple(name for name, value in options)

    if (
        ttl == reference_ttl
        and window == reference_window
        and mss == reference_mss
        and wscale == reference_wscale
        and option_order == reference_option_order
    ):
       matching_connections.add((
        syn_ip.src,
        syn_ip.dst,
        syn_tcp.sport,
        syn_tcp.dport,
    ))

print(f"Selected connections: {len(matching_connections)}")


# Find HTTP requests belonging to these connections.
x_trace_values = []

for packet in packets:
    if not (
        packet.haslayer(IP)
        and packet.haslayer(TCP)
        and packet.haslayer(HTTPRequest)
    ):
        continue

    ip = packet[IP]
    tcp = packet[TCP]

    connection = (ip.src, ip.dst, tcp.sport, tcp.dport)

    if connection in matching_connections:
        headers = packet[HTTPRequest].Unknown_Headers or {}
        x_trace = headers.get(b"X-Trace")

        if x_trace is not None:
            value = x_trace.decode()
            x_trace_values.append(value)

            print(f"Source port {tcp.sport} -> X-Trace: {value}")

# Keep one fragment per position.
pieces = {}

for value in x_trace_values:
    number, fragment = value.split("-", 1)
    pieces[int(number)] = fragment

token = "".join(pieces[n] for n in range(1, 9))
print(f"netsec{{{token}}}")
