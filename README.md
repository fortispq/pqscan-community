# PQScan Community

A local web page that shows where a network capture or a project still relies on
cryptography that a quantum computer could break. It needs Python 3.11 or newer
and nothing else.

```sh
python3 -m pqscan_community
```

Open <http://127.0.0.1:8080/>. Both analysers have a built-in example.

## Network capture

Upload a PCAP or PCAPNG file of up to 20 MiB. For each connection it can
classify, PQScan shows the protocol, the key exchange and whether it was
post-quantum. It reads TLS, QUIC, SSH, IKEv2, WireGuard and other handshakes.

Start the capture before the connections open. A connection that was already
running can't be classified.

## Code and configuration

Upload a ZIP of up to 10 MiB. PQScan looks for:

- RSA, ECDSA, X25519, Ed25519, ML-KEM and ML-DSA in Python, JavaScript,
  TypeScript and Go
- old TLS versions, weak ciphers and disabled certificate checks in server,
  Kubernetes and Terraform files
- weak settings in `sshd_config` and `openssl.cnf`
- who controls the encryption keys of some AWS and Google Cloud resources

You can download the result as JSON, and the algorithms as a CycloneDX 1.6 CBOM.

## What a result means

Capture results are passive observations. They don't prove who the server is.
Code results are text matches, and don't show what runs in production. Finding
nothing doesn't mean that something is safe.

## Privacy

Files are read in memory and dropped after the response. PQScan Community saves
nothing, sends nothing and never connects to an address it finds in a file. The
page has no login, so keep it on `127.0.0.1`.

## Tests

```sh
python3 -m unittest discover -s tests -t .
```

## Licence

PQScan Community is released under the [Apache License 2.0](LICENSE).

## PQScan Enterprise

PQScan Enterprise is a separate commercial product. It adds live monitoring,
authenticated checks of running servers, certificate tracking, compliance
profiles and suggested configuration fixes.
