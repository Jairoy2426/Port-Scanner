#!/usr/bin/env python3
"""
Port Scanner - Educational Network Security Assessment Tool

This tool performs TCP connect scans to identify open ports on a target host.
It is designed for learning networking and security concepts only.

DISCLAIMER:
This tool should ONLY be used on systems you own or have explicit permission to scan.
Unauthorized port scanning may be illegal in your jurisdiction.
The authors are not responsible for any misuse of this tool.

Author: Educational Purpose
License: MIT
"""

import socket
import threading
import argparse
import time
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed


# =============================================================================
# COMMON PORT SERVICES DATABASE
# =============================================================================
# A dictionary mapping well-known ports to their service names
# This helps identify what services might be running on open ports

COMMON_PORTS = {
    20: "FTP-DATA",
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    67: "DHCP",
    68: "DHCP",
    80: "HTTP",
    110: "POP3",
    119: "NNTP",
    123: "NTP",
    135: "MS-RPC",
    137: "NetBIOS",
    138: "NetBIOS",
    139: "NetBIOS",
    143: "IMAP",
    161: "SNMP",
    162: "SNMP-Trap",
    194: "IRC",
    443: "HTTPS",
    445: "SMB",
    465: "SMTPS",
    514: "Syslog",
    587: "SMTP-TLS",
    631: "IPP",
    993: "IMAPS",
    995: "POP3S",
    1433: "MSSQL",
    1434: "MSSQL-UDP",
    1521: "Oracle",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    8080: "HTTP-Proxy",
    8443: "HTTPS-Alt",
    27017: "MongoDB",
}


# =============================================================================
# STYLING AND OUTPUT HELPERS
# =============================================================================

class Colors:
    """ANSI color codes for terminal output styling."""
    GREEN = '\033[92m'
    RED = '\033[91m'
    YELLOW = '\033[93m'
    BLUE = '\033[94m'
    CYAN = '\033[96m'
    BOLD = '\033[1m'
    END = '\033[0m'


def print_banner():
    """Display the tool banner with disclaimer."""
    banner = f"""
{Colors.CYAN}╔══════════════════════════════════════════════════════════════════╗
║                    PORT SCANNER - Educational Tool                ║
║                  Network Security Assessment Utility              ║
╚══════════════════════════════════════════════════════════════════╝{Colors.END}

{Colors.YELLOW}[!] DISCLAIMER:{Colors.END}
    This tool is for educational purposes only.
    Only scan systems you own or have explicit permission to scan.
    Unauthorized scanning may violate laws in your jurisdiction.
"""
    print(banner)


def get_service_name(port: int) -> str:
    """
    Get the common service name for a given port number.
    
    Args:
        port: The port number to look up
        
    Returns:
        Service name string or "Unknown" if not in database
    """
    return COMMON_PORTS.get(port, "Unknown")


# =============================================================================
# CORE SCANNING FUNCTIONALITY
# =============================================================================

def resolve_hostname(target: str) -> str:
    """
    Resolve a hostname to an IP address.
    
    Args:
        target: Hostname or IP address string
        
    Returns:
        Resolved IP address string
        
    Raises:
        socket.gaierror: If hostname cannot be resolved
    """
    try:
        ip_address = socket.gethostbyname(target)
        return ip_address
    except socket.gaierror as e:
        raise socket.gaierror(f"Cannot resolve hostname '{target}': {e}")


def scan_port(target_ip: str, port: int, timeout: float = 1.0) -> dict:
    """
    Perform a TCP connect scan on a single port.
    
    This function attempts to establish a full TCP connection to the target port.
    A successful connection indicates the port is open; connection refused means
    closed; timeout suggests filtered or the host is unreachable.
    
    Args:
        target_ip: IP address of the target host
        port: Port number to scan (1-65535)
        timeout: Connection timeout in seconds
        
    Returns:
        Dictionary with scan result:
        {
            'port': int,
            'state': str ('open', 'closed', or 'filtered'),
            'service': str (service name if known)
        }
    """
    result = {
        'port': port,
        'state': 'unknown',
        'service': get_service_name(port)
    }
    
    # Create a new socket for each scan attempt
    # AF_INET = IPv4, SOCK_STREAM = TCP
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    
    try:
        # Attempt to connect to the target port
        # connect_ex returns 0 on success, error code otherwise
        connection_result = sock.connect_ex((target_ip, port))
        
        if connection_result == 0:
            result['state'] = 'open'
        else:
            result['state'] = 'closed'
            
    except socket.timeout:
        # Connection timed out - port may be filtered by firewall
        result['state'] = 'filtered'
    except socket.error:
        # Other socket errors - treat as closed
        result['state'] = 'closed'
    finally:
        # Always close the socket to free resources
        sock.close()
    
    return result


def scan_ports_threaded(target_ip: str, ports: list, timeout: float = 1.0, 
                         max_threads: int = 100, verbose: bool = False) -> list:
    """
    Scan multiple ports using a thread pool for faster results.
    
    Uses ThreadPoolExecutor to manage concurrent scanning threads.
    This significantly speeds up scanning compared to sequential scans.
    
    Args:
        target_ip: IP address of the target host
        ports: List of port numbers to scan
        timeout: Connection timeout per port in seconds
        max_threads: Maximum number of concurrent threads
        verbose: If True, print status for all ports (not just open)
        
    Returns:
        List of scan result dictionaries
    """
    results = []
    open_ports = []
    total_ports = len(ports)
    scanned = 0
    
    # Lock for thread-safe counter updates
    lock = threading.Lock()
    
    def scan_with_progress(port):
        """Wrapper function to track scanning progress."""
        nonlocal scanned
        result = scan_port(target_ip, port, timeout)
        
        with lock:
            scanned += 1
            # Print progress every 100 ports
            if scanned % 100 == 0 or scanned == total_ports:
                progress = (scanned / total_ports) * 100
                print(f"\r{Colors.BLUE}[*] Progress: {scanned}/{total_ports} ports scanned ({progress:.1f}%){Colors.END}", end='')
        
        return result
    
    print(f"\n{Colors.BLUE}[*] Starting scan with {max_threads} threads...{Colors.END}")
    
    # Use ThreadPoolExecutor for managed thread pooling
    with ThreadPoolExecutor(max_workers=max_threads) as executor:
        # Submit all port scan tasks
        future_to_port = {executor.submit(scan_with_progress, port): port for port in ports}
        
        # Collect results as they complete
        for future in as_completed(future_to_port):
            try:
                result = future.result()
                results.append(result)
                
                # Track open ports for immediate feedback
                if result['state'] == 'open':
                    open_ports.append(result)
                    
            except Exception as e:
                port = future_to_port[future]
                print(f"\n{Colors.RED}[!] Error scanning port {port}: {e}{Colors.END}")
    
    print()  # New line after progress display
    return results


# =============================================================================
# RESULTS HANDLING AND OUTPUT
# =============================================================================

def print_results(results: list, show_closed: bool = False):
    """
    Print scan results in a formatted table.
    
    Args:
        results: List of scan result dictionaries
        show_closed: If True, also display closed ports
    """
    # Sort results by port number
    sorted_results = sorted(results, key=lambda x: x['port'])
    
    # Filter results based on state
    open_ports = [r for r in sorted_results if r['state'] == 'open']
    closed_ports = [r for r in sorted_results if r['state'] == 'closed']
    filtered_ports = [r for r in sorted_results if r['state'] == 'filtered']
    
    print(f"\n{Colors.CYAN}{'='*60}")
    print("                      SCAN RESULTS")
    print(f"{'='*60}{Colors.END}\n")
    
    # Summary statistics
    print(f"{Colors.BOLD}Summary:{Colors.END}")
    print(f"  Total ports scanned: {len(results)}")
    print(f"  {Colors.GREEN}Open:{Colors.END} {len(open_ports)}")
    print(f"  {Colors.RED}Closed:{Colors.END} {len(closed_ports)}")
    print(f"  {Colors.YELLOW}Filtered:{Colors.END} {len(filtered_ports)}")
    
    # Open ports table
    if open_ports:
        print(f"\n{Colors.GREEN}{Colors.BOLD}Open Ports:{Colors.END}")
        print(f"{'─'*50}")
        print(f"{'PORT':<10}{'STATE':<12}{'SERVICE':<20}")
        print(f"{'─'*50}")
        
        for result in open_ports:
            print(f"{result['port']:<10}{Colors.GREEN}{'open':<12}{Colors.END}{result['service']:<20}")
        
        print(f"{'─'*50}")
    else:
        print(f"\n{Colors.YELLOW}[*] No open ports found in the scanned range.{Colors.END}")
    
    # Optionally show closed ports
    if show_closed and closed_ports:
        print(f"\n{Colors.RED}Closed Ports:{Colors.END}")
        print(f"{'─'*50}")
        for result in closed_ports[:20]:  # Limit to first 20
            print(f"{result['port']:<10}{Colors.RED}{'closed':<12}{Colors.END}{result['service']:<20}")
        if len(closed_ports) > 20:
            print(f"  ... and {len(closed_ports) - 20} more closed ports")
        print(f"{'─'*50}")


def save_results_to_file(results: list, target: str, filename: str = None):
    """
    Save scan results to a text file.
    
    Args:
        results: List of scan result dictionaries
        target: Target hostname/IP that was scanned
        filename: Output filename (auto-generated if None)
    """
    if filename is None:
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        safe_target = target.replace('.', '_').replace(':', '_')
        filename = f"scan_results_{safe_target}_{timestamp}.txt"
    
    sorted_results = sorted(results, key=lambda x: x['port'])
    open_ports = [r for r in sorted_results if r['state'] == 'open']
    
    with open(filename, 'w') as f:
        f.write("=" * 60 + "\n")
        f.write("PORT SCANNER - SCAN RESULTS\n")
        f.write("=" * 60 + "\n\n")
        f.write(f"Target: {target}\n")
        f.write(f"Scan Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        f.write(f"Total Ports Scanned: {len(results)}\n")
        f.write(f"Open Ports Found: {len(open_ports)}\n\n")
        
        f.write("-" * 50 + "\n")
        f.write(f"{'PORT':<10}{'STATE':<12}{'SERVICE':<20}\n")
        f.write("-" * 50 + "\n")
        
        for result in sorted_results:
            if result['state'] == 'open':
                f.write(f"{result['port']:<10}{result['state']:<12}{result['service']:<20}\n")
        
        f.write("-" * 50 + "\n")
        f.write("\n[!] This scan was performed for educational purposes only.\n")
    
    print(f"\n{Colors.GREEN}[+] Results saved to: {filename}{Colors.END}")


# =============================================================================
# COMMAND LINE INTERFACE
# =============================================================================

def parse_port_range(port_string: str) -> list:
    """
    Parse a port range string into a list of ports.
    
    Supports formats:
    - Single port: "80"
    - Range: "1-1024"
    - Mixed: "22,80,443,8000-8100"
    
    Args:
        port_string: Port specification string
        
    Returns:
        List of port numbers
        
    Raises:
        ValueError: If port specification is invalid
    """
    ports = []
    
    # Split by comma for multiple specifications
    parts = port_string.split(',')
    
    for part in parts:
        part = part.strip()
        
        if '-' in part:
            # Range specification (e.g., "1-1024")
            try:
                start, end = part.split('-')
                start_port = int(start.strip())
                end_port = int(end.strip())
                
                # Validate range
                if start_port < 1 or end_port > 65535:
                    raise ValueError(f"Port numbers must be between 1 and 65535")
                if start_port > end_port:
                    raise ValueError(f"Invalid range: {start_port}-{end_port}")
                
                ports.extend(range(start_port, end_port + 1))
            except ValueError as e:
                raise ValueError(f"Invalid port range '{part}': {e}")
        else:
            # Single port
            try:
                port = int(part)
                if port < 1 or port > 65535:
                    raise ValueError(f"Port {port} out of valid range (1-65535)")
                ports.append(port)
            except ValueError:
                raise ValueError(f"Invalid port number: '{part}'")
    
    # Remove duplicates and sort
    return sorted(list(set(ports)))


def parse_arguments():
    """
    Parse command line arguments.
    
    Returns:
        Namespace object with parsed arguments
    """
    parser = argparse.ArgumentParser(
        description="Educational Port Scanner - TCP Connect Scan Tool",
        epilog="""
Examples:
  %(prog)s 192.168.1.1                    # Scan default ports (1-1024)
  %(prog)s example.com -p 80,443,8080     # Scan specific ports
  %(prog)s 192.168.1.1 -p 1-65535         # Scan all ports
  %(prog)s 10.0.0.1 -p 1-1000 -t 2 -T 50  # Custom timeout and threads

DISCLAIMER: Only scan systems you own or have permission to scan!
        """,
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    
    parser.add_argument(
        'target',
        help='Target IP address or hostname to scan'
    )
    
    parser.add_argument(
        '-p', '--ports',
        default='1-1024',
        help='Port(s) to scan. Examples: "80", "1-1024", "22,80,443" (default: 1-1024)'
    )
    
    parser.add_argument(
        '-t', '--timeout',
        type=float,
        default=1.0,
        help='Connection timeout in seconds (default: 1.0)'
    )
    
    parser.add_argument(
        '-T', '--threads',
        type=int,
        default=100,
        help='Number of concurrent threads (default: 100)'
    )
    
    parser.add_argument(
        '-o', '--output',
        help='Save results to specified file'
    )
    
    parser.add_argument(
        '-v', '--verbose',
        action='store_true',
        help='Show verbose output including closed ports'
    )
    
    parser.add_argument(
        '--no-banner',
        action='store_true',
        help='Suppress the banner display'
    )
    
    return parser.parse_args()


# =============================================================================
# MAIN ENTRY POINT
# =============================================================================

def main():
    """
    Main function - entry point for the port scanner.
    
    Coordinates the overall scanning workflow:
    1. Parse command line arguments
    2. Resolve target hostname
    3. Execute the scan
    4. Display and optionally save results
    """
    # Parse command line arguments
    args = parse_arguments()
    
    # Display banner unless suppressed
    if not args.no_banner:
        print_banner()
    
    # Validate and parse port range
    try:
        ports = parse_port_range(args.ports)
    except ValueError as e:
        print(f"{Colors.RED}[!] Error: {e}{Colors.END}")
        return 1
    
    # Resolve target hostname to IP
    try:
        target_ip = resolve_hostname(args.target)
        print(f"{Colors.BLUE}[*] Target: {args.target} ({target_ip}){Colors.END}")
    except socket.gaierror as e:
        print(f"{Colors.RED}[!] Error: {e}{Colors.END}")
        return 1
    
    # Display scan parameters
    print(f"{Colors.BLUE}[*] Port range: {min(ports)}-{max(ports)} ({len(ports)} ports){Colors.END}")
    print(f"{Colors.BLUE}[*] Timeout: {args.timeout}s | Threads: {args.threads}{Colors.END}")
    
    # Record start time for timing information
    start_time = time.time()
    print(f"{Colors.BLUE}[*] Scan started at: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}{Colors.END}")
    
    # Perform the scan
    try:
        results = scan_ports_threaded(
            target_ip=target_ip,
            ports=ports,
            timeout=args.timeout,
            max_threads=args.threads,
            verbose=args.verbose
        )
    except KeyboardInterrupt:
        print(f"\n{Colors.YELLOW}[!] Scan interrupted by user.{Colors.END}")
        return 1
    
    # Calculate scan duration
    end_time = time.time()
    duration = end_time - start_time
    
    # Display results
    print_results(results, show_closed=args.verbose)
    
    # Display timing information
    print(f"\n{Colors.BLUE}[*] Scan completed in {duration:.2f} seconds{Colors.END}")
    print(f"{Colors.BLUE}[*] Scan ended at: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}{Colors.END}")
    
    # Save results if output file specified
    if args.output:
        save_results_to_file(results, args.target, args.output)
    
    return 0


if __name__ == "__main__":
    exit(main())
