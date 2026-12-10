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
from scapy.all import rdpcap, Dot11, Dot11CCMP


FORM = Path('expense-form.txt')
PCAP = Path('capture-7.pcap')

def encrypted_payload(pkt):
    dot11 = pkt[Dot11]
    # Frame Data cifrato (Protected), non WDS: wlan.ta = addr2.
    assert dot11.type == 2 and dot11.FCfield.protected
    assert not (dot11.FCfield.to_DS and dot11.FCfield.from_DS)
    ccmp = pkt[Dot11CCMP]
    # Il PN a 48 bit e' sparso nel CCMP header (i byte 2-3 sono riservati).
    pn = (ccmp.PN0 | ccmp.PN1 << 8 | ccmp.PN2 << 16 |
          ccmp.PN3 << 24 | ccmp.PN4 << 32 | ccmp.PN5 << 40)
    # Dot11CCMP.data e' gia' il corpo dopo il CCMP header; esclude il MIC (8 byte).
    ciphertext = ccmp.data[:-8]
    return dot11.addr2, pn, ciphertext

frames = rdpcap(str(PCAP))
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
