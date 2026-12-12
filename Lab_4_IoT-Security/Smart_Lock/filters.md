# Smart Lock

## Filter

```wireshark
btatt
```

I only needed one filter, because the whole lock protocol uses ATT. The lock
(TexasInstrum_1a:bc:19) makes several connections, each with its own access address
(0x638c0917, 0x9b2a1e8d, 0x6a794de3, 0x994daf42, …), and every connection uses the same
handles. I read them from the first connection:

| Frame | ATT op | Handle | Role | Value |
| --- | --- | --- | --- | --- |
| 12 | Read Response (0x0b) | 0x0038 | counter (cleartext) | — |
| 15 | Write Request (0x12) | 0x0031 | enable notifications (CCCD) | 0100 |
| 19 | Notification (0x1b) | 0x0030 | challenge (cleartext) | ec1a31bf |
| 20 | Write Request (0x12) | 0x0033 | command (XOR-"encrypted") | 5e53abc962c3ea95804238 |
| 26 | Notification (0x1b) | 0x0035 | status (XOR-"encrypted") | — |

To see one handle in all the connections I added the opcode and the handle, for example the
challenge with `btatt.opcode == 0x1b && btatt.handle == 0x0030` and the command with
`btatt.opcode == 0x12 && btatt.handle == 0x0033`.

To see a single connection I added its access address, for example
`btle.access_address == 0x638c0917 && btatt`. The value in each row is the `btatt.value`
field, which is the field the scripts extract with tshark.

## Script

After this I did the analysis in Python instead of Wireshark. I put everything in a single
`main.py`: when it starts it reads the capture and recovers the key and the counter, then it
listens for the checker.

The command frame is `opcode(1) | counter(2) | challenge(4) | CRC-32(4)`, 11 bytes in total,
and the "encryption" is just a fixed 11-byte XOR key. Some fields are also sent in cleartext,
so the script recovers the key byte by byte:

| Key bytes | Recovered from |
| --- | --- |
| 0 (`5f`) | status[0] ^ 0x00 (a success status decrypts to 0x00) |
| 1–2 (`8f a9`) | command[1:3] ^ (counter+1), counter read in cleartext on 0x0038 |
| 3–6 (`25 78 f2 55`) | command[3:7] ^ challenge, read in cleartext on 0x0030 |
| 7–10 (`e2 aa fe 0c`) | command[7:11] ^ CRC-32(header), once the header is known |

The full key is `5f 8f a9 25 78 f2 55 e2 aa fe 0c`. The decrypted opcodes were 0x01 (unlock)
and 0x02 (lock), and the highest counter in the capture was 738.

Then the same `main.py` is my fake app: it listens on 9101/tcp, reads the live challenge from
the NOTIFY line, builds `opcode|counter|challenge|CRC-32` with opcode 0x01, XORs it with the
key and sends it back as a WRITE on 0x0033, with the counter always above 738. The lock
accepted both unlock frames and the checker returned the flag.

Flag: netsec{cr32_1s_n0t_4_m4c_8c63a273}
