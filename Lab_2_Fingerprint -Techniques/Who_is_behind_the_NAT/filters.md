# Who is behind the NAT?

All the PCs are behind the same NAT, so from outside they all have the IP 198.51.100.7 and
only the source port changes. The flag is split into 8 `X-Trace: <n>-<hex>` headers, but every
PC sends its own, so I used the SYN signature to find the connections of the admin PC.

```wireshark
http.request.method == "POST" && http.request.uri == "/admin/login"
```
I found the admin login in frame 1592: port 34368, tcp.stream 161, `X-Trace: 6-288224`.

```wireshark
tcp.stream == 161 && tcp.flags.syn == 1 && tcp.flags.ack == 0
```
I found the SYN of the same connection (frame 1589) and read its signature:

| TTL | Window | MSS | WScale | Option order |
| --- | --- | --- | --- | --- |
| 63 | 65535 | 1400 | 9 | MSS, NOP, WScale, SACK, Timestamps |

```wireshark
tcp.flags.syn==1 && tcp.flags.ack==0 && ip.ttl==63 && tcp.window_size_value==65535 && tcp.options.mss_val==1400 && tcp.options.wscale.shift==9
```
I found 43 SYNs with the same values. In the Length column they were split between 74 and 78
bytes, so they came from two PCs with the same values but a different option order. The SYN
of the admin login (1589) is 74 bytes.

```wireshark
tcp.flags.syn==1 && tcp.flags.ack==0 && ip.ttl==63 && tcp.window_size_value==65535 && tcp.options.mss_val==1400 && tcp.options.wscale.shift==9 && frame.len==74
```
Adding `frame.len==74` left 24 SYNs, all from the admin PC. Their source ports: 34214, 34235,
34236, 34242, 34244, 34255, 34276, 34291, 34295, 34319, 34328, 34329, 34344, 34347, 34368,
34377, 34380, 34381, 34384, 34388, 34404, 34405, 34421, 34429.

```wireshark
http.request && (tcp.srcport==34214 || tcp.srcport==34235 || ... || tcp.srcport==34429)
```
I filtered the HTTP requests on these 24 ports and added a custom column (`http.request.line`,
occurrence 4) to see the X-Trace header. I kept one fragment per position:

| n | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| hex | 7f2e83 | ac2cc5 | da1d16 | cc576d | ae4f66 | 288224 | 4adba8 | d2fc38 |

Position 6 is 288224, the same as the X-Trace of the admin login. I joined the fragments in
order:

netsec{7f2e83ac2cc5da1d16cc576dae4f662882244adba8d2fc38}
