# GATT Log

The flag is split across the log notifications of the sensor. To find them I used three
identifiers, one after the other: each filter gave me the value for the next one.

```wireshark
btcommon.eir_ad.entry.device_name == "ENV-MeetingRoom"
```
I found the ADV_IND of the sensor and read its advertising address, 58:2d:34:c9:aa:4d
(QingpingElec_c9:aa:4d).

```wireshark
btle.advertising_address == 58:2d:34:c9:aa:4d
```
In the CONNECT_IND (frame 13), in the Link Layer Data, I read the access address of the
connection, 0x2ab08576.

```wireshark
btle.access_address == 0x2ab08576
```
This filter showed the whole GATT session. In the Read By Type Response (frame 35) I found
the Log Data characteristic: UUID 6e400001b5a3f393e0a9e50e24dc4179, Notify, value handle
0x002d.

```wireshark
btle.access_address == 0x2ab08576 && btatt.opcode == 0x1b && btatt.handle == 0x002d
```
With this filter only the notifications with the log fragments were left (opcode 0x1b is the
Handle Value Notification, on handle 0x002d).

| Identifier | Value |
| --- | --- |
| Advertising address | 58:2d:34:c9:aa:4d |
| Access address | 0x2ab08576 |
| Log Data value handle | 0x002d |

Each notification value is a 2-byte little-endian sequence number followed by a text fragment
(for example frame 54: `0000` + `2026-11-24T00:00Z `, where the last byte 0x20 is a space that
I kept). I used `main.py` to extract `btatt.value` with tshark, remove the duplicates, sort
the fragments by sequence number and join them.

Flag: netsec{d075079205e3fe55d1aaae2b58747156}
