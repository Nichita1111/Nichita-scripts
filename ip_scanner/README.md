# Local IP Scanner

A functional C++ local IP scanner that identifies active network devices. 

## Features
- Detects the local subnet automatically.
- Performs multithreaded host discovery using ARP probing to bypass firewall limitations.
- Resolves device vendors via OUI database lookup.
- Implements OS fingerprinting (e.g., via TCP port analysis).

## Usage
Compile the code using the provided `Makefile`:
```bash
make
```

Then run the scanner:
```bash
sudo ./ip_scanner
```
*(Root privileges are usually required for ARP probing and raw sockets)*
