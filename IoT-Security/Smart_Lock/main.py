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