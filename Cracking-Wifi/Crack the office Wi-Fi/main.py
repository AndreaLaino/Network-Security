"""CHALLENGE
Crack the office Wi-Fi
✕
A pentester left a sniffer on channel 6 next to Acme's office for two minutes. The office network Acme-WiFi uses WPA2-Personal (PSK): every frame after the 4-way handshake is encrypted with CCMP.

Your capture is in the attachments. Acme's IT policy says the Wi-Fi passphrase is always Acme followed by six digits. Recover the passphrase, decrypt the traffic and find the flag netsec{...} that an employee sent to the intranet.

Technique: WPA2-PSK

The PMK is PBKDF2-HMAC-SHA1(passphrase, SSID, 4096 iterations, 32 bytes): the SSID is the salt, so a handshake is tied to its network.
During the 4-way handshake the AP and the station exchange two nonces (ANonce in message 1, SNonce in message 2). From PMK, nonces and MAC addresses both derive the PTK; message 2 carries a MIC computed with part of the PTK. A passphrase is right when the MIC it gives matches: this is the offline dictionary/brute-force attack.
The rest of the PTK (the TK) encrypts the station's traffic. Wireshark decrypts it once it knows the passphrase and has seen the station's handshake.
Beware: not every handshake in the capture belongs to the right network, and not every handshake ends with an associated station.

Tools: hcxpcapngtool + hashcat -m 22000 (mask attack, -a 3) or aircrack-ng; in Wireshark, Preferences → Protocols → IEEE 802.11 → Decryption keys (wpa-pwd, passphrase:SSID). Useful fields: eapol, wlan.rsn.ie.pmkid, wlan_rsna_eapol.keydes.key_info, wlan.fc.protected, http.request.

References:

IEEE 802.11-2020, §12.7.6 4-way handshake.
hashcat wiki, WPA/WPA2 cracking (mode 22000): https://hashcat.net/wiki/doku.php?id=cracking_wpawpa2
ATTACHMENTS

capture-7.pcap
FLAG
"""

#hashcat -m 22000 -a 3 capture-7.hccapx Acme?d?d?d?d?d?d 
#-m 22000 is the hash mode for WPA/WPA2 cracking, and -a 3 specifies a brute force attack. The mask "Acme?d?d?d?d?d?d" indicates that the passphrase starts with "Acme" followed by six digits (where ?d represents a digit).

