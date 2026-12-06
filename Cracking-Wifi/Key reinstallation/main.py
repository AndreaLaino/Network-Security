"""CHALLENGE
Key reinstallation

In 2017 Mathy Vanhoef showed that almost every WPA2 client could be tricked into reinstalling a key already in use (KRACK, Key Reinstallation Attack). This capture of Acme-WiFi (WPA2-Personal, channel 6) was taken while an attacker ran it against an employee's phone. The passphrase is long and random: don't try to crack it.

Before the attack the employee uploaded to the intranet the company's public expense form (expense-form.txt, in the attachments together with your capture). After the attack they logged in. Read their password: it is the flag netsec{...}.

Technique: nonce reuse in CCMP

After the 4-way handshake each frame is encrypted with CCMP: AES in counter mode, whose keystream depends on the key (TK), the transmitter address and the frame's 48-bit packet number (PN). The PN starts at 1 when the key is installed and must never repeat.
Message 3 of the handshake installs the key. If the AP does not get message 4, it retransmits message 3, and a vulnerable client installs the same key again, resetting its PN. The attacker, in the middle, replays message 3 on purpose.
From then on the client's frames reuse PNs, and so keystreams, of earlier frames. For two frames with the same keystream C1 ⊕ C2 = P1 ⊕ P2: knowing P1 gives P2.
An encrypted frame body is: CCMP header (8 bytes, holding the PN), then the encrypted LLC/SNAP header (8), IPv4 (20) and TCP (20) headers, the TCP payload, and an 8-byte MIC.
Beware: not every pair of frames with the same PN is useful.

Useful Wireshark fields: wlan.ta, wlan.ccmp.extiv (the PN), wlan.fc.protected, wlan.fc.retry, eapol, wlan_rsna_eapol.keydes.replay_counter, data.data, frame.len. Export the encrypted bodies with tshark -T fields or read them with scapy, and do the XOR in Python.

References:

M. Vanhoef, F. Piessens, Key Reinstallation Attacks: Forcing Nonce Reuse in WPA2, CCS 2017: https://www.krackattacks.com/
IEEE 802.11-2020, §12.5.3 CTR with CBC-MAC Protocol (CCMP).
ATTACHMENTS

expense-form.txt
capture-7.pcap
FLAG

Submit"""

from pathlib import Path
import struct


FORM = Path('expense-form.txt')
PCAP = Path('capture-7.pcap')

def read_pcap(path):
    raw = path.read_bytes()
    if raw[:4] != b'\xd4\xc3\xb2\xa1':
        raise ValueError('Questo script richiede un PCAP little-endian (microsecondi)')
    if struct.unpack_from('<I', raw, 20)[0] != 127:
        raise ValueError('Questo script richiede frame 802.11 con Radiotap')
    offset = 24
    frames = []
    while offset < len(raw):
        ts_sec, ts_usec, captured_len, original_len = struct.unpack_from('<IIII', raw, offset)
        offset += 16
        frames.append(raw[offset:offset + captured_len])
        offset += captured_len
    return frames

def encrypted_payload(frame):
    radiotap_length = struct.unpack_from('<H', frame, 2)[0]
    wifi = frame[radiotap_length:]
    fc = struct.unpack_from('<H', wifi, 0)[0]
    # Nei frame 190 e 385 si usa l'header 802.11 Data non-QoS di 24 byte.
    assert ((fc >> 2) & 3) == 2 and ((fc >> 4) & 15) == 0
    assert fc & 0x4000  # Protected
    assert not (fc & 0x0300 == 0x0300)
    transmitter = wifi[10:16]
    ccmp = wifi[24:32]
    pn = (ccmp[0] | ccmp[1] << 8 | ccmp[4] << 16 |
          ccmp[5] << 24 | ccmp[6] << 32 | ccmp[7] << 40)
    ciphertext = wifi[32:-8]  # esclude header 802.11, CCMP header e MIC
    return transmitter, pn, ciphertext

frames = read_pcap(PCAP)
ta1, pn1, c1 = encrypted_payload(frames[190 - 1])
ta2, pn2, c2 = encrypted_payload(frames[385 - 1])
assert ta1 == ta2 and pn1 == pn2 == 12
print('PN condiviso:', pn1)
print('Lunghezze cifrate:', len(c1), len(c2))

known_form = FORM.read_bytes()
# Nei due frame il plaintext ha 8 byte LLC/SNAP + 20 IPv4 + 20 TCP.
offset = 8 + 20 + 20
assert len(c1) - offset == len(known_form)
# Keystream: K = C1 XOR P1. Poi P2 = C2 XOR K.
known_keystream = bytes(x ^ p for x, p in zip(c1[offset:], known_form))
login = bytes(c ^ k for c, k in zip(c2[offset:], known_keystream))
print(login.decode('utf-8'))
