# Smart Lock

## Filter

```wireshark
btatt
```

One filter was enough: the whole lock protocol is ATT. The lock (TexasInstrum_1a:bc:19)
makes several connections, each with its own access address (0x638c0917, 0x9b2a1e8d,
0x6a794de3, 0x994daf42, …), and every connection repeats the same handles. I read them off
the `btatt` view for the first connection:

| Frame | ATT op | Handle | Role | Value |
| --- | --- | --- | --- | --- |
| 12 | Read Response (0x0b) | 0x0038 | counter (cleartext) | — |
| 15 | Write Request (0x12) | 0x0031 | enable notifications (CCCD) | 0100 |
| 19 | Notification (0x1b) | 0x0030 | challenge (cleartext) | ec1a31bf |
| 20 | Write Request (0x12) | 0x0033 | command (XOR-"encrypted") | 5e53abc962c3ea95804238 |
| 26 | Notification (0x1b) | 0x0035 | status (XOR-"encrypted") | — |

To jump straight to one role across all connections I narrowed it, e.g. the challenge with
`btatt.opcode == 0x1b && btatt.handle == 0x0030`, the command with
`btatt.opcode == 0x12 && btatt.handle == 0x0033`.

To look at a single connection on its own I added its access address, e.g.
`btle.access_address == 0x638c0917 && btatt`. The value in each row is the `btatt.value`
field, which is what the scripts pull out with tshark.

## What happens next (scripts)

From here I did the analysis in Python, not by hand in Wireshark.

The command frame is `opcode(1) | counter(2) | challenge(4) | CRC-32(4)` = 11 bytes, and
the "encryption" is just a fixed 11-byte XOR keystream. Since several fields appear in
cleartext elsewhere, I used `analyze_capture.py` to peel the key off byte by byte:

| Key bytes | Recovered from |
| --- | --- |
| 0 (`5f`) | status[0] ^ 0x00 (a success status decrypts to 0x00) |
| 1–2 (`8f a9`) | command[1:3] ^ (counter+1), counter read in clear on 0x0038 |
| 3–6 (`25 78 f2 55`) | command[3:7] ^ challenge, read in clear on 0x0030 |
| 7–10 (`e2 aa fe 0c`) | command[7:11] ^ CRC-32(header), header now known |

Full keystream: `5f 8f a9 25 78 f2 55 e2 aa fe 0c`. The decrypted opcodes were 0x01 (unlock)
and 0x02 (lock), and the highest counter in the capture was 738.

Then `main.py` is my fake app: it listens on 9101/tcp, reads the live challenge from the
NOTIFY line, builds `opcode|counter|challenge|CRC-32`, XORs it with the keystream and sends
it back as a WRITE on 0x0033, keeping the counter above 738. The lock accepted both unlock
and lock, which gave the flag.

Flag: netsec{cr32_1s_n0t_4_m4c_ee8b767d}
