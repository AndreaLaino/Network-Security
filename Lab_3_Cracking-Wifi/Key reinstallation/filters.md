# Key reinstallation (KRACK)

## Filters

```wireshark
eapol
```
I applied the eapol filter to see the handshakes. The phone (Apple_b3:ea:c5) had already
completed its handshake in frames 50–54, so a second message 3 in frame 294, without a new
message 1 and 2, was the first sign of a KRACK attack:

| Frames | Device | Event |
| --- | --- | --- |
| 50–54 | Apple_b3:ea:c5 | complete 4-way handshake |
| 152–155 | Apple_c1:0e:c3 | complete handshake (another device) |
| 294–295 | Apple_b3:ea:c5 | second message 3 and 4, no new message 1 and 2 |

```wireshark
frame.number == 53 || frame.number == 294
```
I compared the two messages 3 sent to the phone: the Replay Counters are different, but the
ANonce is the same, so the AP was sending the same key again:

| Frame | Replay counter | ANonce |
| --- | --- | --- |
| 53 | 2 | 9ed5…23f7911a |
| 294 | 3 | 9ed5…23f7911a (same) |

(full ANonce `9ed54551c0a28b37ff10b5e35ec4f60b3e8965baa2603eec65c995e723f7911a`)

In these two frames the receiver address is the phone (f0:18:98:b3:ea:c5), so I used it as
the transmitter address to see only the frames encrypted by the phone:

```wireshark
wlan.ta == f0:18:98:b3:ea:c5 && wlan.fc.protected == 1
```
Frame 294 is not in this list because it is an EAPOL frame sent by the AP and it is not
protected. The PN reached 13 in frame 192 and restarted from 1 in frame 314. In CCMP the PN
must never repeat, so a reset means the same keystream is used again. No new message 1 and 2,
the same ANonce and the PN reset together confirm the key reinstallation.

```wireshark
frame.number == 190 || frame.number == 385
```
I chose two frames sent by the phone with the same PN and key index, so they were encrypted
with the same keystream:

| Frame | When | PN | Key Idx | Content |
| --- | --- | --- | --- | --- |
| 190 | before the attack | 12 | 0 | `expense-form.txt` (known plaintext P₁) |
| 385 | after the attack | 12 | 0 | the login (unknown plaintext P₂) |

Frame 190 contains `expense-form.txt`, a file I already had (known plaintext), and frame 385
contains the login I wanted to read. Since both use the same keystream, I could XOR them to
recover the password.

## Recovering the password (script)

CCMP uses AES in counter mode, so the same key and nonce give the same keystream, and for the
two frames `P₂ = C₁ ⊕ C₂ ⊕ P₁`. The application data comes after 48 bytes of encrypted headers
(8 LLC/SNAP + 20 IPv4 + 20 TCP). I used `main.py` to read both frames, remove the CCMP header
and the MIC, skip the 48 bytes and XOR the rest with `expense-form.txt`. This gave me the
`POST /login` body:

```
user=l.ferrari&password=netsec{70eca2ca80d5ef3d005ee0412f0bb273}
```

Flag: netsec{70eca2ca80d5ef3d005ee0412f0bb273}
