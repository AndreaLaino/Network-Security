# Which app is calling home

The malware talks to `syncbridge.example` and to a lot of other hosts with random names,
and each connection hides a 6-hex piece of the flag in the first label of its SNI. The
payload is TLS, but the ClientHello is in clear, so I fingerprinted the malware's TLS client
with JA4 and kept every connection with the same fingerprint.

```wireshark
tls.handshake.type == 1
```
All the ClientHellos (287). The SNI is already in the Info column; I also added a column with
`tls.handshake.extensions_server_name`.

```wireshark
tls.handshake.extensions_server_name contains "syncbridge.example"
```
The connection to the known C2, frame 1815 (`c6e77c.syncbridge.example`). Its JA4:

```
t13d1516h2_8daaf6152771_9829734ff3cf
```

```wireshark
tls.handshake.type == 1 && tls.handshake.ja4 == "t13d1516h2_8daaf6152771_9829734ff3cf"
```
8 ClientHellos, all the malware. Matching the full JA4 matters here: most of the benign
traffic is `t13d1516h2_8daaf6152771_02713d6af862`, identical in the first two blocks and
only different in the last one, so a partial match would pull in all the decoys.

First label of each SNI, in capture order:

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

The C2 domain itself (`c6e77c`) is one of the pieces. Joined in order:

netsec{f4003e07f2e0469d43c6e77cfaf1d18c4ac6c150a4c10e8c}
