# Key reinstallation (KRACK)

## Filters

```wireshark
eapol
```
I filtered the handshakes. The phone (Apple_b3:ea:c5) had already finished at 50–54, so
seeing a lone Msg 3 again at 294 (no new M1/M2) was my first sign of a KRACK:

| Frames | Device | Event |
| --- | --- | --- |
| 50–54 | Apple_b3:ea:c5 | full 4-way handshake |
| 152–155 | Apple_c1:0e:c3 | full handshake (another device) |
| 294–295 | Apple_b3:ea:c5 | a second Msg 3 + Msg 4, no new M1/M2 |

```wireshark
frame.number == 53 || frame.number == 294
```
I compared the two Msg 3 for the phone: different replay counters, same ANonce = same key
replayed:

| Frame | Replay counter | ANonce |
| --- | --- | --- |
| 53 | 2 | 9ed5…23f7911a |
| 294 | 3 | 9ed5…23f7911a (same) |

(full ANonce `9ed54551c0a28b37ff10b5e35ec4f60b3e8965baa2603eec65c995e723f7911a`)

I use the ricivever address found in these 2 frames

```wireshark
wlan.ta == f0:18:98:b3:ea:c5 && wlan.fc.protected == 1
```
This shows only the phone's encrypted frames (294 isn't here: it's EAPOL from the AP, not
Protected). I saw the PN climb to 13 at frame 192, then drop back to 1 at frame 314 — a PN
reset means the keystream repeats, which CCMP must never do. No new M1/M2 + same ANonce +
PN reset = key reinstallation.

```wireshark
frame.number == 190 || frame.number == 385
```
I picked the two frames to XOR — same TA, same PN and key index, so same keystream:

| Frame | When | PN | Key Idx | Content |
| --- | --- | --- | --- | --- |
| 190 | before the attack | 12 | 0 | `expense-form.txt` (known plaintext P₁) |
| 385 | after the attack | 12 | 0 | the login (unknown plaintext P₂) |

Same TA, same PN, same key index means the AP encrypted both with the exact same keystream.
I just needed one frame where I already knew the content and one where I didn't. Frame 190 carries `expense-form.txt`, a file I had (my known plaintext), and frame 385 carries the login I wanted to read. Reusing the keystream on both is what lets me XOR them and get the password out.

## Recovering the password (script)

CCMP is AES-CTR, so a reused nonce+key gives the same keystream and `P₂ = C₁ ⊕ C₂ ⊕ P₁`
for the two frames. The app data sits behind 48 bytes of encrypted headers
(8 LLC/SNAP + 20 IPv4 + 20 TCP). I used `main.py` to read both frames, strip the CCMP header
and MIC, skip the 48 bytes and XOR the rest against `expense-form.txt`, which gave me the
`POST /login` body:

```
user=l.ferrari&password=netsec{70eca2ca80d5ef3d005ee0412f0bb273}
```

Flag: netsec{70eca2ca80d5ef3d005ee0412f0bb273}
