# Crack the office Wi-Fi

## Cracking the passphrase (hashcat)

The passphrase is "Acme" + six digits, so I went with a mask attack:

```bash
hcxpcapngtool -o capture-7.hc22000 capture-7.pcap
hashcat -m 22000 -a 3 capture-7.hc22000 'Acme?d?d?d?d?d?d'
```

It gave me two candidates, Acme676196 and Acme619650, one per network. I didn't know yet
which was the real one, so I moved to Wireshark to tell them apart.

## Filters

```wireshark
eapol
```
I filtered the handshakes:

| No | Time | Source | Destination | Protocol | Length | Info |
| --- | --- | --- | --- | --- | --- | --- |
| 165 | 8.020504 | HewlettPacka_c1:76:... | Apple_52:4d:ce | EAPOL | 139 | Key (Message 1 of 4) |
| 166 | 8.024504 | Apple_52:4d:ce | HewlettPacka_c1:76:... | EAPOL | 161 | Key (Message 2 of 4) |
| 187 | 9.034504 | HewlettPacka_c1:76:... | Apple_52:4d:ce | EAPOL | 139 | Key (Message 1 of 4) |
| 188 | 9.038504 | Apple_52:4d:ce | HewlettPacka_c1:76:... | EAPOL | 161 | Key (Message 2 of 4) |
| 208 | 10.048504 | HewlettPacka_c1:76:... | Apple_52:4d:ce | EAPOL | 139 | Key (Message 1 of 4) |
| 209 | 10.052504 | Apple_52:4d:ce | HewlettPacka_c1:76:... | EAPOL | 161 | Key (Message 2 of 4) |
| 488 | 23.312946 | HewlettPacka_c1:76:... | Apple_1c:88:92 | EAPOL | 139 | Key (Message 1 of 4) |
| 489 | 23.316946 | Apple_1c:88:92 | HewlettPacka_c1:76:... | EAPOL | 161 | Key (Message 2 of 4) |
| 490 | 23.320946 | HewlettPacka_c1:76:... | Apple_1c:88:92 | EAPOL | 195 | Key (Message 3 of 4) |
| 491 | 23.324946 | Apple_1c:88:92 | HewlettPacka_c1:76:... | EAPOL | 139 | Key (Message 4 of 4) |
| 978 | 46.934747 | Ubiquiti_c1:88:7f | Apple_33:c8:a6 | EAPOL | 139 | Key (Message 1 of 4) |
| 979 | 46.938747 | Apple_33:c8:a6 | Ubiquiti_c1:88:7f | EAPOL | 161 | Key (Message 2 of 4) |
| 980 | 46.942747 | Ubiquiti_c1:88:7f | Apple_33:c8:a6 | EAPOL | 195 | Key (Message 3 of 4) |
| 981 | 46.946747 | Apple_33:c8:a6 | Ubiquiti_c1:88:7f | EAPOL | 139 | Key (Message 4 of 4) |
| 1130 | 53.909805 | HewlettPacka_c1:76:... | Apple_9c:e0:0c | EAPOL | 139 | Key (Message 1 of 4) |
| 1131 | 53.913805 | Apple_9c:e0:0c | HewlettPacka_c1:76:... | EAPOL | 161 | Key (Message 2 of 4) |
| 1132 | 53.917805 | HewlettPacka_c1:76:... | Apple_9c:e0:0c | EAPOL | 195 | Key (Message 3 of 4) |
| 1133 | 53.921805 | Apple_9c:e0:0c | HewlettPacka_c1:76:... | EAPOL | 139 | Key (Message 4 of 4) |

Grouping them by client, I saw three going to an HP AP and one to a Ubiquiti radio that
isn't office kit — that odd one out is the rogue:

| Client | AP | Handshake |
| --- | --- | --- |
| Apple_52:4d:ce | HP | only M1–M2, never completes |
| Apple_1c:88:92 | HP | complete |
| Apple_33:c8:a6 | Ubiquiti | complete (the odd one out) |
| Apple_9c:e0:0c | HP | complete |

So the attacker's rogue AP was `Ubiquiti_c1:88:7f` (74:83:c2:c1:88:7f).

```wireshark
wlan.bssid == 74:83:c2:c1:88:7f && wlan.fc.type_subtype == 0x08
```
```wireshark
wlan.bssid == 00:1a:1e:c1:76:50 && wlan.fc.type_subtype == 0x08
```
Subtype 0x08 is the beacon, so each one showed me the SSID its AP advertises:

| BSSID | Vendor | SSID | Role | Passphrase |
| --- | --- | --- | --- | --- |
| 00:1a:1e:c1:76:50 | HP | Acme-WiFi | legit (target) | Acme676196 |
| 74:83:c2:c1:88:7f | Ubiquiti | Acme_WiFi | rogue | Acme619650 |

The names differ only by hyphen vs underscore, so they're two separate networks. My target
was `Acme-WiFi`, so I kept Acme676196.

```wireshark
http.request
```
Once the traffic was decrypted, packet 1201 was a `POST /api/notes` to `intranet.acme.test`
whose plaintext payload held the flag.

## Decryption key

I added the passphrase to Wireshark as a wpa-pwd key in `password:SSID` form
(Edit > Preferences > Protocols > IEEE 802.11 > Decryption keys):

```
wpa-pwd : Acme676196:Acme-WiFi
```

Flag: netsec{81633e18c549f8cab9462eedef7edd0f}
