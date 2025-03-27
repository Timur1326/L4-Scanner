
# Vysoké Učení Technické v Brně  
## Fakulta Informačních Technologií  

---

# Documentation for the IPK Project  
## Project 1 – OMEGA: L4 Scanner  

**Author:** Timur Nurtdinov (xnurtd00)  
**Date:** 27.03.2025 

---

## Introduction

The goal of this project is to create a simple TCP and UDP network L4 scanner. The program will scan the specified hostname or IP address(es) (plural IP addresses in the case of multiple answers to DNS query) and ports. It will output to stdout port statuses (open, filtered, closed).

---

## Theory

**The Transmission Control Protocol (TCP)** is intended for use as a highly reliable host-to-host protocol between hosts in packet-switched computer communication networks.

**The User Datagram Protocol (UDP)** is designed to provide a datagram-mode communication service in IP-based networks. It does not guarantee delivery or ordering of messages.

### TCP SYN Scanning Principle (RFC 793)

SYN scanning is a way to quickly determine the state of TCP ports without establishing a full connection. The algorithm:

- A **TCP** packet is sent with the flag `SYN` to the target port.
  - `SYN+ACK` — port is open
  - `RST` — port is closed
  - No response — port is filtered

### UDP Scanning Principle

UDP does not provide delivery acknowledgments, so scanning is based on observing ICMP messages:

- A **UDP** packet is sent to the specified port.
  - ICMP Type 3, Code 3 — port is closed
  - No response — port is open or filtered
  - Any other response — port may be open or filtered

---

## User Manual

### Project Assembly

To build the project, use the `make` utility. A `Makefile` is provided in the root directory.

```bash
make
```

This will produce an executable file `ipk-l4-scan`.

### Launch Examples

- Scan TCP ports 80, 443, and 8080 on `www.fir.vutbr.cz` using interface `eth0` with a timeout of 1 second:

```bash
sudo ./ipk-l4-scan -i eth0 -w 1000 -t 80,443,8080 www.fir.vutbr.cz
```

- Show help options:

```bash
./ipk-l4-scan -h
./ipk-l4-scan --help
```

### Command Line Options

- `-i <iface>` or `--interface <iface>` — specify network interface (e.g., `eth0`)
- `-t <list>` or `--pt <list>` — TCP port list. Examples:
  - Single port: `--pt 22`
  - Multiple ports: `--pt 22,80,443`
- `-u <list>` or `--pu <list>` — same as above but for UDP
- `-w <ms>` or `--wait <ms>` — timeout in milliseconds (default is `5000`)
- `<domain or IP>` — target to scan (can be IPv4, IPv6 or hostname)

Arguments can be provided in any order. Invalid arguments will result in an error and display of usage help.

---

## Implementation

### Structure of Project

- `main.c` — entry point; handles arguments, resolves host, initiates scanning
- `main.h` — shared structures, constants
- `tcp_send.c/h` — sending TCP SYN packets
- `tcp_response.c/h` — processing responses to TCP SYN packets
- `udp_send.c/h` — sending UDP datagrams
- `udp_response.c/h` — handling ICMP responses
- `pcap_init.c/h` — initializes packet capture (libpcap), sets filter, returns `pcap_t *`

### Program Description

The process is split into:

- **Command-line argument parsing**: done in `parse_arg()` → fills `arg_t`, calls `resolve_host()`
- **Sending requests**:
  - `send_syn()` for TCP — raw socket with custom headers
  - `send_udp()` for UDP — simple datagram send
- **Capturing responses**:
  - via `init_capture()` (libpcap + filters)
  - TCP filter: `tcp dst port 54321`, UDP: `icmp`
- **Evaluating responses**:
  - `tcp_response()` → `SYN+ACK`, `RST`, timeout = open/closed/filtered
  - `udp_response()` → ICMP 3/3 = closed, otherwise open/filtered

---

## Testing

### What Was Tested and Why 

- TCP states: open, closed, filtered
- UDP states: closed (ICMP), open/filtered
- Host resolution and invalid input handling
- Timeout per port
- Ctrl+C handling
- Argument parser reliability

Validated using `nmap`, `netcat`, `wireshark`.

### Testing Environment

- **OS**: Ubuntu 24.04 LTS, amd64

### Example Test Results

---

**1. TCP and UDP scan on localhost (all ports closed)**

```bash
sudo ./ipk-l4-scan -i enp0s3 -t 10,12,13 -u 1,2 localhost
127.0.0.1 10 tcp closed
127.0.0.1 12 tcp closed
127.0.0.1 13 tcp closed
127.0.0.1 1 udp closed
127.0.0.1 2 udp closed
```

**Comment:**  
This test demonstrates correct detection of closed TCP and UDP ports. For TCP, an RST response was received; for UDP, an ICMP Type 3 Code 3 message was observed. The scanner correctly classified all ports as `closed`.

---

**2. TCP SYN scan on an external server**

```bash
sudo ./ipk-l4-scan -i enp0s3 -t 80 www.fit.vutbr.cz
147.229.9.23 80 tcp open
```

**Comment:**  
Port 80 (HTTP) on the `www.fit.vutbr.cz` server was correctly identified as `open`. This confirms the proper functionality of SYN scanning — a SYN+ACK response was received from the service.

---

**3. UDP scan on localhost and user interruption**

```bash
sudo ./ipk-l4-scan -i enp0s3 -u 10,12,13 localhost
127.0.0.1 10 udp closed
127.0.0.1 12 udp closed
^C
```

**Comment:**  
During UDP scanning, the user interrupted the process with `Ctrl+C`. The program correctly handled the SIGINT signal and terminated immediately, skipping the remaining ports. This demonstrates robust and responsive interruption handling.

---

**4. TCP scan of filtered ports (no response)**

```bash
sudo ./ipk-l4-scan -i enp0s3 -w 1000 -t 23,28 www.vut.com
54.159.98.68 23 tcp filtered
54.159.98.68 28 tcp filtered
```

**Comment:**  
No response (neither RST nor SYN+ACK) was received from ports 23 and 28. This behavior is typical for filtered ports protected by firewalls. After the timeout period (1000 ms), the scanner correctly marked the ports as `filtered`.





### Summary

Scanner passed all functional tests:
- Correct protocol handling
- Timeout + signal support
- Consistent results
- No memory leaks or crashes detected

---

## Bibliography

- [RFC 793 - Transmission Control Protocol](https://datatracker.ietf.org/doc/html/rfc793)
- [RFC 768 - User Datagram Protocol](https://datatracker.ietf.org/doc/html/rfc768)
- [TCP and UDP theory on Habr](https://habr.com/ru/articles/711578/)
- [Nmap scan overview on Habr](https://habr.com/ru/articles/767590/)




