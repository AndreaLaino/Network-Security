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
