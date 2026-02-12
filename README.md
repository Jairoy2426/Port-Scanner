# Port Scanner - Educational Network Security Tool

> **Made by Hercules**

A simple, educational TCP port scanner written in Python for learning networking and security concepts.

> ⚠️ **PURPOSE: This tool is strictly for EDUCATIONAL PURPOSES ONLY.**

---

## Screenshot

![Port Scanner Results](https://h3rcules.space/u/audOsR.png)

---

## Disclaimer

> **IMPORTANT: This tool is for educational and authorized testing purposes ONLY.**
>
> - Only scan systems you **own** or have **explicit written permission** to scan.
> - Unauthorized port scanning may be **illegal** in your jurisdiction.
> - The authors are **not responsible** for any misuse of this tool.
> - Always follow your organization's security policies and applicable laws.

---

## What is a Port Scanner?

A **port scanner** is a networking tool used to discover which TCP or UDP ports are open on a target host. Ports are virtual endpoints that allow computers to manage multiple network connections simultaneously.

### Understanding Ports

- **Port Range**: Ports are numbered from 0 to 65535
- **Well-known Ports (0-1023)**: Reserved for common services (HTTP on 80, SSH on 22, etc.)
- **Registered Ports (1024-49151)**: Used by applications and services
- **Dynamic Ports (49152-65535)**: Temporary ports for client connections

### Port States

| State | Description |
|-------|-------------|
| **Open** | A service is listening and accepting connections |
| **Closed** | Port is accessible but no service is listening |
| **Filtered** | A firewall or filter is blocking access to the port |

### Legitimate Uses

- **Security Auditing**: Identify unnecessary open ports on your systems
- **Network Inventory**: Discover services running on your network
- **Compliance**: Verify firewall rules are working correctly
- **Troubleshooting**: Diagnose network connectivity issues

---

## How This Scanner Works

This tool performs **TCP Connect Scans**, which is the most basic and non-intrusive scanning method.

### TCP Connect Scan Process

```
┌──────────┐         ┌──────────┐
│  Scanner │         │  Target  │
└────┬─────┘         └────┬─────┘
     │                    │
     │   SYN ──────────>  │   1. Scanner initiates connection
     │                    │
     │   <────── SYN/ACK  │   2. Target responds (port OPEN)
     │                    │      OR RST (port CLOSED)
     │   ACK ──────────>  │   3. Connection established
     │                    │
     │   RST ──────────>  │   4. Scanner closes connection
     │                    │
```

### Key Features

1. **Full TCP Handshake**: Uses the operating system's `connect()` call
2. **Non-Privileged**: Does not require root/admin privileges
3. **Detectable**: Connections are logged by target systems (no stealth)
4. **Safe**: Does not exploit or damage target systems

### What This Scanner Does NOT Do

- Does NOT perform SYN stealth scans
- Does NOT craft raw packets
- Does NOT attempt to bypass firewalls
- Does NOT perform vulnerability exploitation
- Does NOT perform denial-of-service attacks

---

## Installation

### Prerequisites

- Python 3.6 or higher
- Standard library only (no external dependencies)

### Setup

```bash
# Clone or download the project
cd Port-Scanner

# Make the script executable (Linux/macOS)
chmod +x port_scanner.py

# Verify Python installation
python --version
```

---

## Usage

### Basic Syntax

```bash
python port_scanner.py <target> [options]
```

### Command Line Arguments

| Argument | Description | Default |
|----------|-------------|---------|
| `target` | IP address or hostname to scan | Required |
| `-p, --ports` | Port(s) to scan (e.g., "80", "1-1024", "22,80,443") | 1-1024 |
| `-t, --timeout` | Connection timeout in seconds | 1.0 |
| `-T, --threads` | Number of concurrent threads | 100 |
| `-o, --output` | Save results to specified file | None |
| `-v, --verbose` | Show verbose output (including closed ports) | False |
| `--no-banner` | Suppress the banner display | False |

### Examples

#### Scan default ports (1-1024)
```bash
python port_scanner.py 192.168.1.1
```

#### Scan specific ports
```bash
python port_scanner.py 192.168.1.1 -p 22,80,443,3306,8080
```

#### Scan a port range
```bash
python port_scanner.py 192.168.1.1 -p 1-100
```

#### Scan all ports with custom settings
```bash
python port_scanner.py 192.168.1.1 -p 1-65535 -T 200 -t 0.5
```

#### Save results to file
```bash
python port_scanner.py 192.168.1.1 -p 1-1024 -o scan_results.txt
```

#### Scan hostname with verbose output
```bash
python port_scanner.py localhost -p 1-1024 -v
```

---

## Sample Output

```
╔══════════════════════════════════════════════════════════════════╗
║                    PORT SCANNER - Educational Tool                ║
║                  Network Security Assessment Utility              ║
╚══════════════════════════════════════════════════════════════════╝

[!] DISCLAIMER:
    This tool is for educational purposes only.
    Only scan systems you own or have explicit permission to scan.
    Unauthorized scanning may violate laws in your jurisdiction.

[*] Target: 192.168.1.1 (192.168.1.1)
[*] Port range: 1-1024 (1024 ports)
[*] Timeout: 1.0s | Threads: 100
[*] Scan started at: 2024-01-15 14:30:00
[*] Starting scan with 100 threads...
[*] Progress: 1024/1024 ports scanned (100.0%)

============================================================
                      SCAN RESULTS
============================================================

Summary:
  Total ports scanned: 1024
  Open: 4
  Closed: 1020
  Filtered: 0

Open Ports:
──────────────────────────────────────────────────
PORT      STATE       SERVICE             
──────────────────────────────────────────────────
22        open        SSH                 
80        open        HTTP                
443       open        HTTPS               
3306      open        MySQL               
──────────────────────────────────────────────────

[*] Scan completed in 12.45 seconds
[*] Scan ended at: 2024-01-15 14:30:12
```

---

## Understanding the Code

### Project Structure

```
port_scanner/
├── port_scanner.py    # Main scanner script
└── README.md          # Documentation
```

### Key Components

| Component | Description |
|-----------|-------------|
| `COMMON_PORTS` | Dictionary mapping port numbers to service names |
| `scan_port()` | Core function that scans a single port |
| `scan_ports_threaded()` | Multi-threaded wrapper for faster scanning |
| `parse_port_range()` | Parses port specifications from command line |
| `print_results()` | Formats and displays scan results |
| `save_results_to_file()` | Exports results to a text file |

### How Threading Works

The scanner uses Python's `ThreadPoolExecutor` to manage concurrent connections:

```python
with ThreadPoolExecutor(max_workers=max_threads) as executor:
    future_to_port = {executor.submit(scan_port, port): port for port in ports}
    for future in as_completed(future_to_port):
        result = future.result()
```

This allows scanning multiple ports simultaneously, significantly reducing total scan time.

---

## Networking Concepts Learned

### TCP/IP Fundamentals

1. **Socket Programming**: Using Python's `socket` module to create network connections
2. **Connection States**: Understanding how TCP connections are established
3. **Timeouts**: Managing connection timeouts for unreachable hosts
4. **Port Addressing**: How services bind to specific port numbers

### Security Concepts

1. **Attack Surface**: Open ports represent potential entry points
2. **Defense in Depth**: Firewalls filter connections before they reach services
3. **Service Hardening**: Running only necessary services reduces risk
4. **Network Monitoring**: Scanning activity is often logged and detected

---

## Best Practices

### For Using This Tool

1. **Always get permission** before scanning any system
2. **Start with small port ranges** to test functionality
3. **Use reasonable thread counts** to avoid overwhelming targets
4. **Document your scans** for audit and compliance purposes

### For Securing Your Systems

1. **Close unnecessary ports** - Run only required services
2. **Use firewalls** - Filter incoming connections
3. **Keep services updated** - Patch known vulnerabilities
4. **Monitor for scans** - Detect reconnaissance activity
5. **Use port knocking** - Hide services behind sequences

---

## Troubleshooting

### Common Issues

| Problem | Solution |
|---------|----------|
| "Cannot resolve hostname" | Check DNS settings or use IP address |
| All ports show as filtered | Target may have firewall blocking connections |
| Scan is very slow | Reduce timeout or increase thread count |
| Permission denied | Some OSes require elevated privileges for raw sockets |

### Performance Tips

- Scanning localhost is fastest for testing
- Reduce timeout for responsive networks
- Increase threads for large port ranges (but respect target resources)

---

## Legal and Ethical Considerations

### When Port Scanning is Generally Legal

- Scanning your own systems
- Authorized penetration testing (with written permission)
- Network administration of systems you manage
- Educational environments with isolated networks

### When Port Scanning May Be Illegal

- Scanning systems without authorization
- Scanning with intent to exploit discovered services
- Scanning as part of a denial-of-service attack
- Scanning government or critical infrastructure without permission

### Professional Guidelines

If you're pursuing a career in cybersecurity:

1. **Get Certified**: CompTIA Security+, CEH, OSCP
2. **Follow Ethics**: ISC² Code of Ethics, EC-Council Code of Ethics
3. **Stay Legal**: Always have written authorization
4. **Be Responsible**: Report vulnerabilities responsibly

---

## Further Learning

### Topics to Explore

- [ ] UDP scanning techniques
- [ ] Service version detection
- [ ] OS fingerprinting
- [ ] Nmap and its capabilities
- [ ] Firewall evasion (for authorized testing)
- [ ] Network defense strategies

### Recommended Resources

- **Books**: "Nmap Network Scanning" by Gordon Lyon
- **Courses**: CompTIA Network+, Security+
- **Labs**: TryHackMe, HackTheBox (legal practice environments)
- **Tools**: Wireshark, Nmap, Netcat

---

## License

This project is released under the MIT License for educational purposes.

```
MIT License

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND.
```

---

## Contributing

This is an educational project. Feel free to:

- Report bugs or issues
- Suggest improvements
- Add new educational features
- Improve documentation

---

**Remember**: Knowledge of security tools comes with responsibility. Use this tool ethically and legally.

---

<p align="center">
  <b>Made by Hercules</b><br>
  <i>Educational Purpose Only</i>
</p>
