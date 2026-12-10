"""
GATT log

This capture, taken with a BLE link-layer sniffer, shows a phone downloading the history log of two environmental sensors. The flag is in the log of the sensor named ENV-MeetingRoom. Nothing is encrypted, but the log is split into many small pieces: you will need a script.

How BLE looks on the air:

Advertising: a device announces itself with ADV_IND packets, carrying its address (AdvA) and its name. All advertising packets use the access address 0x8E89BED6.
Connection: the phone answers with a CONNECT_IND to that address. It sets a new 32-bit access address: every packet of that connection carries it.
ATT/GATT: inside a connection, the device exposes attributes, each with a 16-bit handle. Services and characteristics are identified by UUIDs. The phone finds them with Read By Group Type (services) and Read By Type (characteristics): each characteristic declaration gives its UUID and the handle of its value.
Notifications: once enabled, the device pushes values with Handle Value Notification (opcode 0x1b): handle and value.
The log is sent on the characteristic Log Data, UUID 6e400001-b5a3-f393-e0a9-e50e24dc4179. Each notification is seq (2 bytes, little-endian) | text. The pieces arrive out of order, and some are sent twice.

Useful Wireshark filters: btle.advertising_address, btle.access_address, btcommon.eir_ad.entry.device_name, btatt.opcode, btatt.handle. In Python, scapy reads the capture: rdpcap(), then the BTLE_RF, BTLE, BTLE_DATA, L2CAP_Hdr and ATT_Hdr layers (or parse the bytes yourself). All multi-byte values are little-endian on the air, UUIDs included.

References: Bluetooth Core Specification 5.4, Vol 6 Part B §2 (Air interface packets), Vol 3 Part F (ATT), Vol 3 Part G §4 (GATT procedures).
"""

import subprocess
import sys

CAPTURE_FILE = "capture-7.pcap"
TSHARK = "/Applications/Wireshark.app/Contents/MacOS/tshark"


# ENV-MeetingRoom: access address e handle Log Data ricavati dalla cattura.
valori = subprocess.check_output(
    [
        "tshark",
        "-r", CAPTURE_FILE,
        "-Y", "btle.access_address == 0x2ab08576 && btatt.opcode == 0x1b && btatt.handle == 0x002d",
        "-T", "fields",
        "-e", "btatt.value",
    ],
    text=True,
)

# Il Log Data è suddiviso in frammenti, ciascuno preceduto da un numero di sequenza a 2 byte.
frammenti = {}
for valore in valori.splitlines():
    if not valore.strip():
        continue
    dati = bytes.fromhex(valore.replace(":", ""))
    sequenza = int.from_bytes(dati[:2], "little")
    frammenti[sequenza] = dati[2:]  # Il dizionario elimina i duplicati.

# Ricostruzione del Log Data ordinando i frammenti per numero di sequenza.
log = b"".join(frammenti[seq] for seq in sorted(frammenti))
print(log.decode("utf-8"), end="")
