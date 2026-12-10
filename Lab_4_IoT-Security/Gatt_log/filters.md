# GATT Log

The flag is split across the sensor's log notifications, so I chained three identifiers,
each filter giving me what the next one needs.

```wireshark
btcommon.eir_ad.entry.device_name == "ENV-MeetingRoom"
```
I found the sensor's ADV_IND and read its advertising address, 58:2d:34:c9:aa:4d
(QingpingElec_c9:aa:4d).

```wireshark
btle.advertising_address == 58:2d:34:c9:aa:4d
```
In the CONNECT_IND (frame 13) I read the access address the connection uses, 0x2ab08576
(in the Link Layer Data).

```wireshark
btle.access_address == 0x2ab08576
```
This gave me the whole GATT session. In the Read By Type Response (frame 35) I found the
Log Data characteristic: UUID 6e400001b5a3f393e0a9e50e24dc4179, Notify, value handle 0x002d.

```wireshark
btle.access_address == 0x2ab08576 && btatt.opcode == 0x1b && btatt.handle == 0x002d
```
This left only the log-fragment notifications (opcode 0x1b = Handle Value Notification on
handle 0x002d).

| Identifier | Value |
| --- | --- |
| Advertising address | 58:2d:34:c9:aa:4d |
| Access address | 0x2ab08576 |
| Log Data value handle | 0x002d |

Each notification value is a 2-byte little-endian sequence number + a text fragment (e.g.
frame 54 `0000` + `2026-11-24T00:00Z `, the trailing 0x20 being a space I kept). I let
`main.py` pull `btatt.value` with tshark, dedup by sequence, sort and join.

Flag: netsec{d075079205e3fe55d1aaae2b58747156}
