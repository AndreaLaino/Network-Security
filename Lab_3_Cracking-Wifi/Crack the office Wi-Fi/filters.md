# Crack the office Wi-Fi

## Cracking the passphrase (hashcat)

The passphrase is "Acme" followed by six digits, so I used a mask attack:

```bash
hcxpcapngtool -o capture-7.hc22000 capture-7.pcap
hashcat -m 22000 -a 3 capture-7.hc22000 'Acme?d?d?d?d?d?d'
```

Hashcat found two candidates, Acme676196 and Acme619650, one for each network. To find the
correct one I used Wireshark.

## Filters

```wireshark
eapol
```
I applied the eapol filter to see the handshakes:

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

I grouped them by client: three go to an HP AP and one to a Ubiquiti AP. Since all the others
use the HP AP, the Ubiquiti one is probably the rogue AP:

| Client | AP | Handshake |
| --- | --- | --- |
| Apple_52:4d:ce | HP | only M1–M2, never completes |
| Apple_1c:88:92 | HP | complete |
| Apple_33:c8:a6 | Ubiquiti | complete (different AP) |
| Apple_9c:e0:0c | HP | complete |

So the rogue AP is `Ubiquiti_c1:88:7f` (74:83:c2:c1:88:7f).

```wireshark
wlan.bssid == 74:83:c2:c1:88:7f && wlan.fc.type_subtype == 0x08
```
```wireshark
wlan.bssid == 00:1a:1e:c1:76:50 && wlan.fc.type_subtype == 0x08
```
Subtype 0x08 is the beacon, so I used these two filters to read the SSID of each AP:

| BSSID | Vendor | SSID | Role | Passphrase |
| --- | --- | --- | --- | --- |
| 00:1a:1e:c1:76:50 | HP | Acme-WiFi | legit (target) | Acme676196 |
| 74:83:c2:c1:88:7f | Ubiquiti | Acme_WiFi | rogue | Acme619650 |

The two names differ only by the hyphen and the underscore, so they are two different
networks. The target was `Acme-WiFi`, so I used Acme676196.

## Decryption key

I added the passphrase in Wireshark as a wpa-pwd key in the form `password:SSID`
(Edit > Preferences > Protocols > IEEE 802.11 > Decryption keys):

```
wpa-pwd : Acme676196:Acme-WiFi
```

## Decrypted traffic

```wireshark
http.request
```
After the decryption, packet 1201 was a `POST /api/notes` to `intranet.acme.test`, and its
plaintext payload contained the flag.

Flag: netsec{81633e18c549f8cab9462eedef7edd0f}
