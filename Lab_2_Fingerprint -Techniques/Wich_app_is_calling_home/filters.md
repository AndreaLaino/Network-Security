# Which app is calling home

The malware connects to `syncbridge.example` and to other domains with random names, and each
connection hides 6 hex digits of the flag in the first label of the SNI. The traffic is TLS,
but the ClientHello is in cleartext, so I used the JA4 fingerprint to find all the connections
of the malware's TLS client.

```wireshark
tls.handshake.type == 1
```
I filtered all the ClientHellos (287). The SNI is already in the Info column, but I also added
a column with `tls.handshake.extensions_server_name`.

```wireshark
tls.handshake.extensions_server_name contains "syncbridge.example"
```
I found the connection to the known C2 domain in frame 1815 (`c6e77c.syncbridge.example`) and
read its JA4:

```
t13d1516h2_8daaf6152771_9829734ff3cf
```

```wireshark
tls.handshake.type == 1 && tls.handshake.ja4 == "t13d1516h2_8daaf6152771_9829734ff3cf"
```
I found 8 ClientHellos, all from the malware. I had to use the full JA4: most of the normal
traffic has `t13d1516h2_8daaf6152771_02713d6af862`, which has the same first two parts and
differs only in the last one, so a partial match would also select the decoy traffic.

I took the first label of each SNI, in capture order:

| SNI | piece |
| --- | --- |
| f4003e.aemrsbfq.example | f4003e |
| 07f2e0.hpsdsllly.example | 07f2e0 |
| 469d43.igzpctjich.test | 469d43 |
| c6e77c.syncbridge.example | c6e77c |
| faf1d1.ysnbkuryyrm.test | faf1d1 |
| 8c4ac6.rwtnrkvep.example | 8c4ac6 |
| c150a4.jxhaqhit.example | c150a4 |
| c10e8c.gmxwqvgvfz.example | c10e8c |

The piece of the C2 domain (`c6e77c`) is also part of the flag. I joined them in order:

netsec{f4003e07f2e0469d43c6e77cfaf1d18c4ac6c150a4c10e8c}
