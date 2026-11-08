import subprocess

CAPTURE_FILE = "capture-7_2.pcap"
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
