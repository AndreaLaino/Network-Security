# Network servers

## Onion service v3

Per Windows e' disponibile lo script autonomo `server_ONION_windows.py`,
con istruzioni in [README_ONION_WINDOWS.md](README_ONION_WINDOWS.md).

Richiede Python 3 e Tor. Su macOS installa Tor con `brew install tor`, poi
avvia dalla cartella che contiene `server_ONION.py` e `netsec.auth`:

```sh
python3 server_ONION.py
```

Il comando avvia il backend HTTP, l'endpoint VPN e un processo Tor dedicato.
Genera `.tor/torrc` e copia la chiave pubblica del corso in
`.tor/service/authorized_clients/netsec.auth` **prima** di avviare Tor,
abilitando l'autorizzazione client v3. La chiave privata corrispondente
rimane al checker: `netsec.auth` contiene solo la parte pubblica.

| Accesso | Richiesta | Risposta |
| --- | --- | --- |
| Onion, client autorizzato | `GET /` | `200` |
| Onion, client autorizzato | `POST /claim`, token nel corpo | `200`, memorizza il token |
| VPN, porta `8090` | `GET /claim` | `200`, ultimo token come testo semplice |

Tor inoltra la porta virtuale `80` a `127.0.0.1:8091`, raggiungibile solo
localmente. L'endpoint sulla porta `8090` ascolta su tutte le interfacce e
permette solo la lettura del token. I due listener condividono lo stesso
store in memoria, preservando il token ricevuto senza rimuovere spazi o newline.
Il token viene perso al riavvio.

L'indirizzo completo di 56 caratteri più `.onion` viene stampato nel terminale
ed è salvato in `.tor/service/hostname`. Attendi il bootstrap Tor al 100%
e altri 1–2 minuti per la pubblicazione prima di usare il checker. Mantieni
il processo aperto durante il test e consenti TCP `8090` dalla rete VPN.
Ctrl+C arresta Tor e i due endpoint.

Conserva `.tor/service` per mantenere lo stesso indirizzo onion: eliminarla
genera una nuova identità al prossimo avvio. `.tor/` contiene chiavi private
ed è esclusa da Git. Non modificare le impostazioni Tor di sistema:
questo launcher usa esclusivamente la configurazione del progetto.

Per provare solo lo stato condiviso senza avviare Tor:

```sh
python3 server_ONION.py --http-only
```

Da un altro terminale:

```sh
curl --data-binary 'token-di-prova' http://127.0.0.1:8091/claim
curl http://127.0.0.1:8090/claim
```

Configurazione conforme alle istruzioni del
[Tor Project per l'autorizzazione client v3](https://community.torproject.org/onion-services/advanced/client-auth/).

## HTTP/3 e QUIC

Il server `server_HTTPS_3.py` ascolta sulla porta **4433**, sia UDP (HTTP/3,
ALPN `h3`) sia TCP (HTTPS con HTTP/1.1). Richiede Python 3.11 o successivo,
OpenSSL e la dipendenza [aioquic](https://aioquic.readthedocs.io/en/latest/).

Installazione e avvio:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python server_HTTPS_3.py
```

La `.venv` di questo progetto è già pronta; per avviare il server basta
l'ultimo comando. Il certificato autofirmato viene riutilizzato da
`certs/server.crt`, con SAN DNS `server.netsec.lab`, e generato o rinnovato
automaticamente se necessario.

| Richiesta | HTTP/3 su UDP | HTTPS su TCP |
| --- | --- | --- |
| `GET /` | `200` | `200`, header `Alt-Svc: h3=":4433"` |
| `GET /proto` | Testo `HTTP/3` | Testo `HTTP/1.1` |
| `POST /hash` | SHA-256 esadecimale del corpo ricevuto | SHA-256 esadecimale del corpo ricevuto |

Ogni stream QUIC calcola il proprio hash in modo incrementale, senza
condividere lo stato con gli altri stream né conservare tutto il corpo
in memoria. Sono supportati stream simultanei con corpi da 256 KiB.

Per verificare HTTPS e l'header Alt-Svc:

```sh
curl -i --cacert certs/server.crt \
  --resolve server.netsec.lab:4433:127.0.0.1 \
  https://server.netsec.lab:4433/
```

Con un `curl` compilato con supporto HTTP/3, aggiungi `--http3-only` per
usare QUIC, per esempio sulla rotta `/proto`. Per il checker, rendi
raggiungibili **4433/UDP e 4433/TCP** sull'interfaccia VPN. Il firewall
applicativo di macOS risulta disattivato sulla macchina attuale; eventuali
regole di altri firewall o della rete VPN devono consentire entrambe le porte.

## HTTPS, sessioni e mTLS

Avvia entrambi i listener con un solo comando:

```sh
python3 server_HTTPS.py
```

Richiede Python 3 e il comando `openssl`. Al primo avvio genera automaticamente
`certs/server.crt` e `certs/server.key`: un certificato autofirmato valido per
365 giorni, con SAN DNS `server.netsec.lab`. Se scaduto, lo rigenera all'avvio.
La chiave privata ha permessi `600` ed è esclusa da Git.

| Porta | Richiesta | Risposta |
| --- | --- | --- |
| `8443` | `GET /` | `200` |
| `8443` | `POST /login`, JSON `{"user":"alice","password":"netsec"}` | `200` e cookie `session` con `Secure`, `HttpOnly`, `Path=/`, `SameSite=Lax` |
| `8443` | Login con password errata | `401`, senza `Set-Cookie` |
| `8443` | `GET /me` con cookie valido | `200`, JSON `{"user":"alice"}` |
| `8443` | `GET /me` senza sessione valida | `401` |
| `8444` | `GET /whoami` con certificato client valido | `200`, CN del certificato come testo semplice |

I due listener usano lo stesso certificato server. Sulla porta `8444` il
certificato client è obbligatorio durante l'handshake TLS e deve essere firmato
dalla sola CA del corso, fornita nel file `ca.crt` nella radice del progetto
e disponibile
dall'[allegato della challenge](https://lab.netsec.srdnlen.it/challenges/task3/files/ca.crt).
I client senza certificato o firmati da un'altra CA vengono rifiutati prima
di poter inviare richieste HTTP. TLS minimo: 1.2.

Le sessioni sono condivise tra le connessioni e si perdono al riavvio.
Per usare il nome richiesto dal certificato senza modificare il DNS locale:

```sh
curl --cacert certs/server.crt \
  --resolve server.netsec.lab:8443:127.0.0.1 \
  https://server.netsec.lab:8443/
curl --cacert certs/server.crt \
  --resolve server.netsec.lab:8443:127.0.0.1 \
  -H 'Content-Type: application/json' \
  -d '{"user":"alice","password":"netsec"}' \
  -c /tmp/netsec-session.cookies https://server.netsec.lab:8443/login
curl --cacert certs/server.crt \
  --resolve server.netsec.lab:8443:127.0.0.1 \
  -b /tmp/netsec-session.cookies https://server.netsec.lab:8443/me
```

Per mTLS, sostituisci `client.crt` e `client.key` con un certificato client
firmato dalla CA del corso e la sua chiave privata:

```sh
curl --cacert certs/server.crt \
  --resolve server.netsec.lab:8444:127.0.0.1 \
  --cert client.crt --key client.key https://server.netsec.lab:8444/whoami
```

## HTTP mini API

Server HTTP sulla porta **8080**, scritto in Python 3 senza dipendenze esterne:

```sh
python3 server_HTTP.py
```

| Richiesta | Risposta |
| --- | --- |
| `GET /` | `200` |
| `GET /echo?msg=hello%20world` | `200`, JSON `{"msg": "hello world"}` |
| `POST /notes`, JSON `{"text": "..."}` | `201`, JSON `{"id": 1}` |
| `GET /notes/1` | `200`, JSON `{"id": 1, "text": "..."}` |
| `DELETE /notes/1` | `204`, senza corpo |
| Percorso sconosciuto, ID non numerico o nota assente | `404` |
| Metodo non supportato su `/notes` | `405` |
| JSON malformato, `text` assente o non stringa | `400` |
| `Content-Type` diverso da `application/json` su `POST /notes` | `415` |

Le risposte JSON hanno `Content-Type: application/json`. Il server accetta
anche il parametro `charset` nell'header, per esempio
`application/json; charset=utf-8`. Le note sono condivise tra le connessioni,
con ID progressivi che non vengono riutilizzati dopo una cancellazione.
Lo store è in memoria: le note si perdono al riavvio. Usare Ctrl+C per arrestare
il server.

Esempio da un altro terminale:

```sh
curl 'http://127.0.0.1:8080/echo?msg=Ciao%20mondo'
curl -i -X POST http://127.0.0.1:8080/notes \
  -H 'Content-Type: application/json' -d '{"text":"Prima nota"}'
curl http://127.0.0.1:8080/notes/1
curl -i -X DELETE http://127.0.0.1:8080/notes/1
```

## TCP line-based server

Server TCP sulla porta **9001**, scritto in Python 3 senza dipendenze esterne.

```sh
python3 server_TCP.py
```

Il server ascolta su `0.0.0.0:9001`. Per provarlo da un altro terminale:

```sh
nc 127.0.0.1 9001
```

| Comando | Risposta |
| --- | --- |
| `PING` | `PONG` |
| `ECHO <text>` | Tutto il testo dopo il primo spazio, inclusi gli spazi |
| `SET <key> <value>` | `OK`; sovrascrive un eventuale valore precedente |
| `GET <key>` | Il valore salvato oppure `NOT_FOUND` |
| Comando sconosciuto o malformato | `ERR` |

Ogni comando e risposta termina con `\n`. `ECHO ` produce una risposta vuota
(solo `\n`). Le chiavi devono essere non vuote e senza spazi; il valore di
`SET` deve contenere almeno un carattere e può contenere spazi, anche iniziali
e finali. I comandi sono sensibili alle maiuscole. Il terminatore è LF:
un eventuale CR non viene rimosso. I caratteri non ASCII stampabili sono
rifiutati con `ERR`.

La connessione rimane aperta per più comandi. La lettura bufferizzata per righe
gestisce comandi frammentati e più comandi ricevuti insieme, senza un limite
prefissato alla lunghezza delle righe. Un comando senza `\n` alla chiusura
della connessione viene scartato.

Ogni connessione ha un thread dedicato; un lock protegge lo store condiviso
in memoria. I valori sono visibili a tutti i client e si perdono al riavvio.
Usare Ctrl+C per arrestare il server.

