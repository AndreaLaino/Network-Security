"""Which app is calling home?

An office reaches the Internet through a firewall, where this capture was taken: 30 minutes of HTTPS from 10–14 PCs. Everything after the TLS handshake is encrypted.

Your capture is in the attachments. Threat intelligence reports that syncbridge.example is a command-and-control (C2) domain: the capture contains a single connection to it. The malware behind it also reaches other domains, generated at random (DGA), and may run on more than one PC. Find every connection made by the malware.

The PCs also browse the web with their own browsers, so the source address is not enough: you have to recognise the application, not the PC. Every TLS client builds its ClientHello in its own way (cipher suites, extensions, signature algorithms, ALPN), and a fingerprint of the ClientHello identifies the library that wrote it.

The malware's connections are 8. Take the first label of the SNI of each one (6 hex digits), in capture order, join them into a 48-digit token and submit it as the flag netsec{<token>}.

Technique: JA4
JA4 summarises a ClientHello as a_b_c:

a: protocol (t = TCP), highest TLS version, d if the SNI is present (i otherwise), number of cipher suites, number of extensions, first and last character of the first ALPN value;
b: first 12 hex digits of the SHA-256 of the cipher suites, sorted;
c: same hash on the extensions, sorted, without SNI and ALPN, followed by the signature algorithms in their original order.
GREASE values (0x0a0a, 0x1a1a, …, 0xfafa) are reserved values that clients insert at random to keep servers tolerant of unknown values: they change at every connection and JA4 ignores them. Recent browsers also shuffle the order of their extensions at every connection: this is why the older JA3, which keeps that order, is no longer stable, while JA4 sorts it. Beware: parts of the fingerprint are shared by several applications.

References:

FoxIO, JA4: TLS Client Fingerprinting: https://github.com/FoxIO-LLC/ja4/blob/main/technical_details/JA4.md
D. Benjamin, Applying Generate Random Extensions And Sustain Extensibility (GREASE) to TLS Extensibility, RFC 8701: https://www.rfc-editor.org/rfc/rfc8701
Useful Wireshark fields: tcp.stream, tls.handshake.type == 1 (ClientHello), tls.handshake.extensions_server_name, tls.handshake.ja4, tls.handshake.ja4_r (the fingerprint before hashing), tls.handshake.ja3. Use tshark -T fields or a script to process every connection.
"""

import subprocess

CAPTURE_FILE = "capture-7.pcap"
TARGET_DOMAIN = "syncbridge.example"
TSHARK = "/Applications/Wireshark.app/Contents/MacOS/tshark"

# Read the SNI and JA4 of each ClientHello in capture order.
output = subprocess.check_output([TSHARK, 
    "-r", str(CAPTURE_FILE),
    "-T", "fields",
    "-e", "tls.handshake.extensions_server_name",
    "-e", "tls.handshake.ja4",
], text=True)

client_hellos = [line.split("\t") for line in output.splitlines()]

# Find the JA4 of the connection to the known C2 domain. Join the first SNI labels of connections with the same JA4.
for sni, ja4 in client_hellos:
    if sni.endswith("." + TARGET_DOMAIN):
        reference_ja4 = ja4
        break

token = ""

for sni, ja4 in client_hellos:
    if ja4 == reference_ja4:
        token += sni.split(".")[0]

print(f"netsec{{{token}}}")
