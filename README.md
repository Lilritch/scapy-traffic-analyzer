# Network Traffic Analyzer

A lightweight command-line packet sniffer built with Python and Scapy. It
captures live IPv4 traffic, applies BPF filters, identifies TCP and UDP flows,
optionally previews plaintext payloads, and saves each session to a timestamped
log file.

This project is an educational networking and defensive-security lab. It shows
what packet metadata looks like in real time and why sensitive applications
should use encrypted protocols such as HTTPS.

> **Responsible use:** Capture only traffic and systems that you own or are
> explicitly authorized to inspect. Packet captures can contain credentials,
> cookies, personal data, and other sensitive information.

## Features

- Live IPv4 packet capture
- BPF-style capture filters such as `tcp port 80` and `udp port 53`
- Source and destination IP addresses and ports
- TCP, UDP, and other IPv4 protocol identification
- Optional preview of the first 100 decoded payload characters
- Interface selection with `--interface` or `-i`
- Finite captures with `--count`
- Timestamped terminal and file logging
- Automatic libpcap backend selection on macOS

## Project structure

```text
.
├── sniffer.py       # Packet capture CLI
├── requirements.txt # Pinned Python dependency
├── logs/            # Generated locally; capture logs are ignored by Git
└── README.md
```

## Requirements

- Python 3
- Scapy 2.6.1
- libpcap for BPF filtering and packet capture
- Administrator/root privileges for live capture

macOS includes libpcap with `tcpdump`. Linux users may need to install the
libpcap development package using their distribution's package manager.

## Setup

From the project directory:

```bash
python3 -m venv venv
source venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

Verify the installation:

```bash
python -c "import scapy; print(scapy.__version__)"
```

The expected version is `2.6.1`.

## Usage

Show all options:

```bash
sudo venv/bin/python3 sniffer.py --help
```

Capture IPv4 traffic on Scapy's default interface until `Ctrl+C`:

```bash
sudo venv/bin/python3 sniffer.py
```

Capture 20 IPv4 packets and stop automatically:

```bash
sudo venv/bin/python3 sniffer.py --count 20
```

Capture plaintext HTTP on TCP port 80:

```bash
sudo venv/bin/python3 sniffer.py --filter "tcp port 80"
```

Capture traditional DNS queries over UDP:

```bash
sudo venv/bin/python3 sniffer.py --filter "udp port 53"
```

Capture local HTTP traffic on macOS loopback and preview payloads:

```bash
sudo venv/bin/python3 sniffer.py \
  --interface lo0 \
  --filter "tcp port 8080" \
  --payload \
  --count 20
```

### Command-line options

| Option | Purpose | Default |
| --- | --- | --- |
| `-i`, `--interface` | Network interface, such as `lo0` or `en0` | Scapy default |
| `--filter` | BPF capture filter | `ip` |
| `--count` | Number of packets before stopping; `0` is unlimited | `0` |
| `--payload` | Display a preview of raw payload bytes | Disabled |

## Authorized DVWA demonstration

The analyzer was tested against a local
[Damn Vulnerable Web Application (DVWA)](https://github.com/digininja/DVWA)
container published on `127.0.0.1:8080`. This is intentionally vulnerable lab
software and should not be exposed to an untrusted network.

Start the capture in one terminal:

```bash
sudo venv/bin/python3 sniffer.py \
  --interface lo0 \
  --filter "tcp port 8080" \
  --payload \
  --count 20
```

Generate authorized test traffic in another terminal:

```bash
curl -4 http://127.0.0.1:8080/
```

Example sanitized output:

```text
Starting capture | interface='lo0' | backend='libpcap' | filter='tcp port 8080'
[19:30:51] 127.0.0.1 -> 127.0.0.1 [TCP] :51328 -> :8080
    Payload: GET / HTTP/1.1
[19:30:51] 127.0.0.1 -> 127.0.0.1 [TCP] :8080 -> :51328
    Payload: HTTP/1.1 302 Found
```

The test exposed an HTTP request, redirect response, and session-cookie headers
in plaintext. This demonstrates that unencrypted application data is readable
at the packet-capture point. It does **not** demonstrate interception of another
device or bypassing network encryption.

## Logs

Every run creates a file such as:

```text
logs/capture_20260829_193049.log
```

Capture logs are excluded by `.gitignore` because payloads may contain secrets
or personal data. Review and sanitize any capture before sharing it.

## Limitations

- Processes IPv4 packets only; IPv6 packets are not currently displayed.
- Displays packet-level payload fragments, not reconstructed TCP streams.
- Does not decrypt HTTPS, SSH, TLS, or other encrypted protocols.
- Payload previews discard undecodable bytes and are limited to 100 characters.
- Does not export PCAP files or provide intrusion-detection rules.
- Interface names and capture permissions vary by operating system.

## Roadmap

- [ ] Export captures to PCAP for Wireshark analysis
- [ ] Add IPv6 support
- [ ] Add structured protocol summaries for HTTP and DNS
- [ ] Add packet and byte statistics
- [ ] Add automated tests for packet processing and CLI arguments

## Key takeaways

- Learned how packet capture interfaces and BPF filters affect visibility.
- Inspected TCP handshakes, IP endpoints, ports, and plaintext payloads.
- Diagnosed the difference between macOS `en0` and loopback `lo0` traffic.
- Used libpcap on macOS for reliable local-loopback capture.
- Demonstrated why session data should be protected with HTTPS.
