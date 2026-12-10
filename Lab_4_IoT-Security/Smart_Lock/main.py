"""
Smart lock

A BLE smart lock does not use Bluetooth pairing: its vendor "secures" the commands in the application. Your capture (BLE link-layer sniffer, in the attachments) shows the owner's app locking and unlocking the door several times. Open the door yourself.

What the vendor's documentation says
On every connection the app reads the command counter, then the lock notifies a 4-byte random challenge.
The app writes a command frame of 11 bytes: opcode, counter, challenge and a CRC-32, "encrypted" with a key unique to each lock.
The lock answers with a status frame in the same format: status 0x00 means success.
A frame whose challenge, counter or CRC is wrong is dropped: "replay attacks are impossible".
Work out the layout and the key from the capture.

Live part: the lock calls your app
The checker plays your capture's lock over a line-based "BLE over TCP" bridge. Listen on port 9101/tcp of your VPN address. On each connection the lock sends one line:

NOTIFY 0x<challenge handle> <challenge, 8 hex digits>
and expects one line from you:

WRITE 0x<command handle> <frame, 22 hex digits>
If the lock accepts the frame it sends NOTIFY 0x<status handle> <status frame> and closes the connection. The checker opens the door twice, on two connections with different challenges: your app must build each frame on the spot, with a counter greater than any the lock has already seen.

Useful Wireshark filters and fields: btatt, btatt.opcode, btatt.handle, btatt.value, btle.access_address.

"""
import socket, zlib

KS = bytes.fromhex("5f8fa92578f255e2aafe0c")  # keystream (da Wireshark)
counter = 738                                   # max counter visto (da Wireshark)

srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("0.0.0.0", 9101))
srv.listen()
print("in ascolto su 9101...")

while True:
    conn, _ = srv.accept()
    f = conn.makefile("rwb")

    challenge = bytes.fromhex(f.readline().decode().split()[-1])  # NOTIFY ... <challenge>
    counter += 1
    head = bytes([0x01]) + counter.to_bytes(2, "little") + challenge   # op|ctr|challenge
    plain = head + (zlib.crc32(head) & 0xFFFFFFFF).to_bytes(4, "little")  # + CRC-32
    frame = bytes(a ^ b for a, b in zip(plain, KS))                    # XOR keystream

    f.write(f"WRITE 0x0033 {frame.hex()}\n".encode())
    f.flush()
    print(f.readline().decode().strip())   # stampa lo status del lock
    conn.close()