# Who is behind the NAT?

Seen from the WAN side every PC is 198.51.100.7, only the port changes. The flag is in 8
`X-Trace: <n>-<hex>` headers, but every PC sends its own, so I separated the PCs by SYN
signature and then took the admin PC's pieces.

```wireshark
http.request.method == "POST" && http.request.uri == "/admin/login"
```
I found the one login, frame 1592: port 34368, tcp.stream 161, `X-Trace: 6-288224`. This is
the anchor connection.

```wireshark
tcp.stream == 161 && tcp.flags.syn == 1 && tcp.flags.ack == 0
```
Its SYN, frame 1589. I read the signature off it:

| TTL | Window | MSS | WScale | Option order |
| --- | --- | --- | --- | --- |
| 63 | 65535 | 1400 | 9 | MSS, NOP, WScale, SACK, Timestamps |

```wireshark
tcp.flags.syn==1 && tcp.flags.ack==0 && ip.ttl==63 && tcp.window_size_value==65535 && tcp.options.mss_val==1400 && tcp.options.wscale.shift==9
```
43 SYNs, but in the Length column they split into 74-byte and 78-byte frames — two PCs with
the same numbers but a different option order. The anchor (1589) is 74 bytes.

```wireshark
tcp.flags.syn==1 && tcp.flags.ack==0 && ip.ttl==63 && tcp.window_size_value==65535 && tcp.options.mss_val==1400 && tcp.options.wscale.shift==9 && frame.len==74
```
Adding `frame.len==74` leaves 24 SYNs, all the admin PC. Their source ports: 34214, 34235,
34236, 34242, 34244, 34255, 34276, 34291, 34295, 34319, 34328, 34329, 34344, 34347, 34368,
34377, 34380, 34381, 34384, 34388, 34404, 34405, 34421, 34429.

```wireshark
http.request && (tcp.srcport==34214 || tcp.srcport==34235 || ... || tcp.srcport==34429)
```
The HTTP requests on those 24 ports. I added a custom column (`http.request.line`,
occurrence 4) to show the X-Trace header, then kept one piece per position:

| n | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| hex | 7f2e83 | ac2cc5 | da1d16 | cc576d | ae4f66 | 288224 | 4adba8 | d2fc38 |

Position 6 is 288224, same as the login's own X-Trace. Joined in order:

netsec{7f2e83ac2cc5da1d16cc576dae4f662882244adba8d2fc38}
