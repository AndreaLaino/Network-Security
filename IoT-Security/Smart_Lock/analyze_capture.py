"""Recover the lab's XOR keystream and verify recorded Smart Lock exchanges."""

import argparse
from pathlib import Path
import shutil
import subprocess
import zlib


ROLES = {
    ("0x0b", "0x0038"): ("counter", 2),
    ("0x1b", "0x0030"): ("challenge", 4),
    ("0x12", "0x0033"): ("command", 11),
    ("0x1b", "0x0035"): ("status", 11),
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def xor(left, right):
    require(len(left) == len(right), "XOR operands have different lengths")
    return bytes(a ^ b for a, b in zip(left, right))


def crc32_bytes(header):
    return (zlib.crc32(header) & 0xFFFFFFFF).to_bytes(4, "little")


def read_sessions(capture):
    tshark = shutil.which("tshark")
    if tshark is None:
        macos_tshark = Path("/Applications/Wireshark.app/Contents/MacOS/tshark")
        if macos_tshark.is_file():
            tshark = str(macos_tshark)
    if tshark is None:
        raise ValueError("TShark is required; install Wireshark or add tshark to PATH")

    command = [tshark, "-r", str(capture), "-Y", "btatt", "-T", "fields"]
    for field in ("frame.number", "btle.access_address", "btatt.opcode",
                  "btatt.handle", "btatt.value"):
        command.extend(["-e", field])
    output = subprocess.check_output(command, text=True)

    sessions = {}
    for line in output.splitlines():
        frame, address, opcode, handle, value = line.split("\t")
        definition = ROLES.get((opcode, handle))
        if definition is None:
            continue
        role, size = definition
        session = sessions.setdefault(address, {"access_address": address})
        require(role not in session,
                f"Connection {address}: multiple {role} messages; inspect the capture")
        data = bytes.fromhex(value.replace(":", ""))
        require(len(data) == size, f"Frame {frame}: unexpected {role} length")
        session[role] = (int(frame), data)

    require(bool(sessions), "No Smart Lock exchanges found")
    for address, session in sessions.items():
        require(all(role in session for role, size in ROLES.values()),
                f"Connection {address}: incomplete exchange")
        frames = [session[role][0] for role in ("counter", "challenge", "command", "status")]
        require(frames == sorted(frames), f"Connection {address}: unexpected message order")
    return sorted(sessions.values(), key=lambda session: session["command"][0])


def recover_key(session):
    # Lab protocol assumptions: successful status = 0x00; next counter = read + 1.
    counter = int.from_bytes(session["counter"][1], "little") + 1
    require(counter <= 0xFFFF, "Counter exceeds the lab's two-byte field")
    ciphertext = session["command"][1]
    key_prefix = (
        bytes([session["status"][1][0] ^ 0x00])
        + xor(ciphertext[1:3], counter.to_bytes(2, "little"))
        + xor(ciphertext[3:7], session["challenge"][1])
    )
    header = xor(ciphertext[:7], key_prefix)
    return key_prefix + xor(ciphertext[7:], crc32_bytes(header))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture", nargs="?", type=Path,
                        default=Path(__file__).with_name("capture-7.pcap"))
    args = parser.parse_args()
    sessions = read_sessions(args.capture)
    keys = [recover_key(session) for session in sessions]
    require(len(set(keys)) == 1, "Recovered keystream differs between connections")
    key = keys[0]
    print("Recovered keystream:", key.hex(" "))
    print("command_frame  read_counter  command_counter  opcode  status  CRCs")
    counters = []
    for session in sessions:
        command = xor(session["command"][1], key)
        status = xor(session["status"][1], key)
        counter = int.from_bytes(command[1:3], "little")
        read_counter = int.from_bytes(session["counter"][1], "little")
        require(command[0] in (0x01, 0x02), "Unexpected application opcode")
        require(counter == read_counter + 1, "Unexpected command counter")
        require(command[3:7] == session["challenge"][1], "Challenge mismatch")
        require(command[7:] == crc32_bytes(command[:7]), "Command CRC mismatch")
        require(status[0] == 0x00, "Unexpected application status")
        require(status[1:7] == command[1:7], "Status counter/challenge mismatch")
        require(status[7:] == crc32_bytes(status[:7]), "Status CRC mismatch")
        counters.append(counter)
        print(f"{session['command'][0]:13}  {read_counter:12}  {counter:15}"
              f"  0x{command[0]:02x}    0x{status[0]:02x}    OK/OK")
    first_command = xor(sessions[0]["command"][1], key)
    print("First decrypted command:", first_command.hex(" "))
    print(f"Verified {len(sessions)} connections and {2 * len(sessions)} CRCs")
    print("Highest recorded command counter:", max(counters))
    print("Candidate next counter after the recorded exchanges:", max(counters) + 1)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        raise SystemExit(f"Analysis failed: {error}")
