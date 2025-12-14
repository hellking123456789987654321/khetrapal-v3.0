"""Network scanner module for detecting devices and monitoring activity."""

import ipaddress
import netifaces
import socket
import subprocess
import os
import logging
import struct
import time
import threading
from datetime import datetime

try:
    from scapy.all import ARP, Ether, srp
except ImportError:
    # Fallback if scapy is not available
    ARP = None
    Ether = None
    srp = None


class NetworkScanner:
    def __init__(self, integration_manager=None):
        self.network_info = {}
        self.connected_devices = []
        self.scanning = False
        self.integration_manager = integration_manager

    def set_integration_manager(self, integration_manager):
        """Set the integration manager for event emission"""
        self.integration_manager = integration_manager

    def get_network_info(self):
        """Get comprehensive network information"""
        try:
            # Get default gateway and interface
            gateways = netifaces.gateways()
            default_gateway = gateways.get('default', {}).get(
                netifaces.AF_INET
            )

            if default_gateway:
                gateway_ip, interface = default_gateway
            else:
                gateway_ip, interface = None, None

            # Get interface details
            if interface:
                addresses = netifaces.ifaddresses(interface)
                inet_info = addresses.get(netifaces.AF_INET, [{}])[0]
                local_ip = inet_info.get('addr')
                netmask = inet_info.get('netmask')

                # Calculate subnet
                if local_ip and netmask:
                    network = ipaddress.IPv4Network(
                        f"{local_ip}/{netmask}", strict=False
                    )
                    subnet = (str(network.network_address) + '/' +
                              str(network.prefixlen))
                else:
                    subnet = None
            else:
                local_ip = socket.gethostbyname(socket.gethostname())
                subnet = None
                netmask = None

            # Get DNS servers
            dns_servers = self._get_dns_servers()

            # Get MAC address
            mac_address = None
            if interface:
                mac_info = netifaces.ifaddresses(interface).get(
                    netifaces.AF_LINK, [{}]
                )[0]
                mac_address = mac_info.get('addr')

            # Get network speed (approximate)
            speed = self._get_network_speed(interface) if interface else None

            self.network_info = {
                'interface': interface,
                'local_ip': local_ip,
                'gateway': gateway_ip,
                'subnet': subnet,
                'netmask': netmask,
                'dns_primary': dns_servers[0] if dns_servers else None,
                'dns_secondary': (dns_servers[1] if len(dns_servers) > 1
                                  else None),
                'mac_address': mac_address,
                'speed': speed,
                'timestamp': datetime.now().isoformat()
            }

            return self.network_info

        except (OSError, ConnectionError, AttributeError, ValueError) as e:
            logging.error("Error getting network info: %s", e)
            return {'error': str(e)}

    def _get_dns_servers(self):
        """Get DNS servers"""
        dns_servers = []
        try:
            if os.name == 'nt':  # Windows
                result = subprocess.run(
                    ['nslookup'], capture_output=True, text=True,
                    input='\n', check=False
                )
                lines = result.stdout.split('\n')
                for line in lines:
                    if 'Server:' in line:
                        dns_ip = line.split('Server:')[-1].strip()
                        if dns_ip and dns_ip != '127.0.0.1':
                            dns_servers.append(dns_ip)
            else:  # Linux/Mac
                with open('/etc/resolv.conf', 'r', encoding='utf-8') as f:
                    for line in f:
                        if line.startswith('nameserver'):
                            dns_ip = line.split()[1]
                            dns_servers.append(dns_ip)
        except (FileNotFoundError, PermissionError, OSError, IndexError):
            # Fallback to common DNS servers
            dns_servers = ['8.8.8.8', '1.1.1.1']

        return dns_servers

    def _get_network_speed(self, interface):
        """Get network interface speed"""
        try:
            if os.name == 'nt':  # Windows
                result = subprocess.run([
                    'wmic', 'path', 'win32_networkadapter', 'where',
                    f'NetConnectionID="{interface}"', 'get', 'Speed'
                ], capture_output=True, text=True, check=False)
                if result.stdout:
                    lines = result.stdout.strip().split('\n')
                    for line in lines:
                        if line.strip() and line.strip() != 'Speed':
                            speed_bps = int(line.strip())
                            speed_mbps = speed_bps // 1000000
                            return f"{speed_mbps} Mbps"
            return "Unknown"
        except (OSError, ValueError, IndexError, AttributeError):
            return "Unknown"

    def scan_network(self):
        """Scan network for connected devices using multiple methods"""
        if self.scanning:
            return self.connected_devices

        self.scanning = True
        devices = []
        all_ips = set()

        try:
            network_info = self.get_network_info()
            subnet = network_info.get('subnet')

            if not subnet:
                logging.warning("Could not determine subnet for scanning")
                return devices

            logging.info("=== COMPREHENSIVE NETWORK SCAN STARTED ===")
            logging.info("Scanning network: %s", subnet)

            # Method 1: ARP scan (Layer 2)
            logging.info("Method 1: ARP Discovery")
            arp_devices = self._arp_scan(subnet)
            for device in arp_devices:
                if device['ip'] not in all_ips:
                    devices.append(device)
                    all_ips.add(device['ip'])
            logging.info(f"ARP found {len(arp_devices)} devices")

            # Method 2: Broadcast Discovery (Multiple protocols)
            logging.info("Method 2: Broadcast Discovery")
            broadcast_devices = self._broadcast_discovery(subnet)
            for device in broadcast_devices:
                if device['ip'] not in all_ips:
                    devices.append(device)
                    all_ips.add(device['ip'])
            logging.info(
                f"Broadcast found {len(broadcast_devices)} new devices"
            )

            # Method 3: Ping sweep (ICMP)
            logging.info("Method 3: Ping Sweep")
            ping_devices = self._ping_scan(subnet)
            for device in ping_devices:
                if device['ip'] not in all_ips:
                    devices.append(device)
                    all_ips.add(device['ip'])
            logging.info(f"Ping found {len(ping_devices)} new devices")

            # Port scan and finalize all detected devices
            logging.info("Scanning ports on all discovered devices...")
            for device in devices:
                device['open_ports'] = self._quick_port_scan(device['ip'])
                device['last_seen'] = datetime.now().isoformat()

            self.connected_devices = devices
            
            logging.info(
                f"=== SCAN COMPLETE: {len(devices)} total devices found ==="
            )
            
            # Emit network scan completion event
            if self.integration_manager:
                self.integration_manager.emit_event(
                    'network_scan_complete',
                    {
                        'results': {
                            'devices': devices,
                            'scan_time': datetime.now().isoformat(),
                            'device_count': len(devices)
                        },
                        'scan_id': (f"network_scan_"
                                   f"{datetime.now().strftime('%Y%m%d_%H%M%S')}")
                    },
                    'network_scanner'
                )

        except (OSError, ConnectionError, AttributeError, ValueError) as e:
            logging.error("Error during network scan: %s", e)
        finally:
            self.scanning = False

        return devices

    def _arp_scan(self, subnet):
        """Perform ARP scan to discover devices"""
        devices = []

        try:
            # Check if Scapy is available
            if ARP is None or Ether is None or srp is None:
                logging.warning(
                    "Scapy not available, falling back to ping scan"
                )
                return self._ping_scan(subnet)

            # Create ARP request
            arp_request = ARP(pdst=subnet)
            broadcast = Ether(dst="ff:ff:ff:ff:ff:ff")
            arp_request_broadcast = broadcast / arp_request

            # Send request and receive response with longer timeout
            answered_list = srp(
                arp_request_broadcast, timeout=5, verbose=False, retry=3
            )[0]

            for element in answered_list:
                device = {
                    'ip': element[1].psrc,
                    'mac': element[1].hwsrc,
                    'hostname': self._get_hostname(element[1].psrc),
                    'vendor': self._get_vendor(element[1].hwsrc),
                    'type': self._detect_device_type(element[1].psrc),
                    'threats': 0,
                    'warnings': 0,
                    'suspicious': False
                }
                devices.append(device)
            
            # Also try multicast discovery for devices that don't respond to ARP
            logging.info(f"ARP scan found {len(devices)} devices, trying additional discovery methods...")
            
            # Add ping sweep for devices that might have ARP blocked
            additional_devices = self._ping_scan(subnet)
            existing_ips = {d['ip'] for d in devices}
            for device in additional_devices:
                if device['ip'] not in existing_ips:
                    devices.append(device)
                    logging.info(f"Found additional device via ping: {device['ip']}")

        except (OSError, AttributeError, ImportError) as e:
            logging.error("Error during ARP scan: %s", e)

        return devices

    def _ping_scan(self, subnet):
        """Fallback ping scan when Scapy is not available"""
        devices = []

        try:
            # Extract network base and range
            if '/' in subnet:
                network, prefix = subnet.split('/')
                prefix = int(prefix)

                # For /24 networks, scan full range more aggressively
                if prefix == 24:
                    base_ip = '.'.join(network.split('.')[:-1])
                    logging.info(f"Starting ping sweep on {base_ip}.0/24")
                    
                    # Use concurrent pings for faster scanning
                    import concurrent.futures
                    
                    def check_host(i):
                        ip = f"{base_ip}.{i}"
                        if self._ping_host(ip):
                            return {
                                'ip': ip,
                                'mac': self._get_mac_address(ip),
                                'hostname': self._get_hostname(ip),
                                'vendor': 'Unknown',
                                'type': self._detect_device_type(ip),
                                'threats': 0,
                                'warnings': 0,
                                'suspicious': False
                            }
                        return None
                    
                    # Scan all IPs concurrently (faster)
                    with concurrent.futures.ThreadPoolExecutor(
                        max_workers=50
                    ) as executor:
                        results = executor.map(check_host, range(1, 255))
                        devices = [d for d in results if d is not None]
                    
                    logging.info(f"Ping scan found {len(devices)} devices")
                    
        except (OSError, ValueError, AttributeError) as e:
            logging.error("Error during ping scan: %s", e)

        return devices

    def _ping_host(self, ip):
        """Ping a single host to check if it's alive"""
        try:
            if os.name == 'nt':  # Windows
                result = subprocess.run([
                    'ping', '-n', '1', '-w', '500', ip
                ], capture_output=True, text=True, check=False,
                   timeout=2)
            else:  # Unix/Linux
                result = subprocess.run([
                    'ping', '-c', '1', '-W', '1', ip
                ], capture_output=True, text=True, check=False,
                   timeout=2)
            return result.returncode == 0
        except (OSError, subprocess.SubprocessError, subprocess.TimeoutExpired):
            return False
    
    def _get_mac_address(self, ip):
        """Get MAC address for IP using ARP cache or ARP request"""
        try:
            if os.name == 'nt':  # Windows
                result = subprocess.run([
                    'arp', '-a', ip
                ], capture_output=True, text=True, check=False, timeout=2)
                output = result.stdout
                # Parse ARP output for MAC address
                for line in output.split('\n'):
                    if ip in line:
                        parts = line.split()
                        for part in parts:
                            if '-' in part and len(part) == 17:
                                # Convert Windows format to standard MAC
                                return part.replace('-', ':').lower()
            else:  # Unix/Linux
                result = subprocess.run([
                    'arp', '-n', ip
                ], capture_output=True, text=True, check=False, timeout=2)
                output = result.stdout
                for line in output.split('\n'):
                    if ip in line:
                        parts = line.split()
                        if len(parts) >= 3:
                            mac = parts[2]
                            if ':' in mac:
                                return mac.lower()
        except (OSError, subprocess.SubprocessError, subprocess.TimeoutExpired):
            pass
        return 'Unknown'

    def _get_hostname(self, ip):
        """Get hostname for IP address"""
        try:
            hostname = socket.gethostbyaddr(ip)[0]
            return hostname
        except (socket.herror, socket.gaierror, OSError):
            return f"Unknown-{ip.split('.')[-1]}"

    def _get_vendor(self, mac):
        """Get vendor information from MAC address"""
        # This would typically use an OUI database
        # For now, return a placeholder
        oui = mac[:8].upper()
        vendors = {
            '00:50:56': 'VMware',
            '08:00:27': 'VirtualBox',
            '52:54:00': 'QEMU',
            '00:0C:29': 'VMware',
            '00:1C:42': 'Parallels',
        }
        return vendors.get(oui, 'Unknown')

    def _detect_device_type(self, ip):
        """Detect device type based on characteristics"""
        # Basic device type detection
        try:
            # Check common ports
            if self._check_port(ip, 22):  # SSH
                return 'server'
            elif (self._check_port(ip, 80) or
                  self._check_port(ip, 443)):  # HTTP/HTTPS
                return 'server'
            elif self._check_port(ip, 3389):  # RDP
                return 'computer'
            else:
                return 'unknown'
        except (OSError, AttributeError):
            return 'unknown'

    def _check_port(self, ip, port, timeout=1):
        """Check if a port is open"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            result = sock.connect_ex((ip, port))
            sock.close()
            return result == 0
        except (OSError, socket.error):
            return False

    def _quick_port_scan(self, ip):
        """Perform a quick port scan on common ports"""
        common_ports = [
            21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443,
            993, 995, 1723, 3306, 3389, 5900, 8080
        ]
        open_ports = []

        for port in common_ports:
            if self._check_port(ip, port, timeout=0.5):
                open_ports.append(port)

        return open_ports

    def _broadcast_discovery(self, subnet):
        """
        Advanced broadcast discovery using multiple protocols
        to find devices that block ARP/ping
        """
        discovered_devices = []
        discovered_ips = set()
        
        logging.info("Starting broadcast discovery on %s", subnet)
        
        # Get broadcast address
        try:
            network = ipaddress.IPv4Network(subnet, strict=False)
            broadcast_addr = str(network.broadcast_address)
            local_ip = self.network_info.get('local_ip', '192.168.0.100')
        except (ValueError, AttributeError) as e:
            logging.error("Error calculating broadcast address: %s", e)
            return discovered_devices
        
        # Method 1: UDP Broadcast Discovery (Custom protocol)
        try:
            logging.info("Trying UDP broadcast discovery...")
            devices = self._udp_broadcast_scan(broadcast_addr, local_ip)
            for device in devices:
                if device['ip'] not in discovered_ips:
                    discovered_devices.append(device)
                    discovered_ips.add(device['ip'])
                    logging.info(f"UDP discovered: {device['ip']}")
        except Exception as e:
            logging.error("UDP broadcast error: %s", e)
        
        # Method 2: NetBIOS Name Service Broadcast
        try:
            logging.info("Trying NetBIOS broadcast discovery...")
            devices = self._netbios_broadcast_scan(broadcast_addr)
            for device in devices:
                if device['ip'] not in discovered_ips:
                    discovered_devices.append(device)
                    discovered_ips.add(device['ip'])
                    logging.info(f"NetBIOS discovered: {device['ip']}")
        except Exception as e:
            logging.error("NetBIOS broadcast error: %s", e)
        
        # Method 3: SSDP Discovery (UPnP devices)
        try:
            logging.info("Trying SSDP/UPnP discovery...")
            devices = self._ssdp_discovery()
            for device in devices:
                if device['ip'] not in discovered_ips:
                    discovered_devices.append(device)
                    discovered_ips.add(device['ip'])
                    logging.info(f"SSDP discovered: {device['ip']}")
        except Exception as e:
            logging.error("SSDP discovery error: %s", e)
        
        # Method 4: mDNS Discovery (Bonjour/Avahi)
        try:
            logging.info("Trying mDNS discovery...")
            devices = self._mdns_discovery()
            for device in devices:
                if device['ip'] not in discovered_ips:
                    discovered_devices.append(device)
                    discovered_ips.add(device['ip'])
                    logging.info(f"mDNS discovered: {device['ip']}")
        except Exception as e:
            logging.error("mDNS discovery error: %s", e)
        
        logging.info(
            f"Broadcast discovery found {len(discovered_devices)} devices"
        )
        return discovered_devices
    
    def _udp_broadcast_scan(self, broadcast_addr, local_ip):
        """Send UDP broadcast packets to discover devices"""
        devices = []
        responses = []
        
        def listen_for_responses(sock, timeout=3):
            """Listen for UDP responses"""
            sock.settimeout(0.1)
            end_time = time.time() + timeout
            while time.time() < end_time:
                try:
                    data, addr = sock.recvfrom(1024)
                    if addr[0] != local_ip:
                        responses.append(addr[0])
                except socket.timeout:
                    continue
                except Exception as e:
                    logging.debug(f"UDP listen error: {e}")
                    break
        
        try:
            # Create UDP socket
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            sock.bind(('', 0))
            
            # Start listener thread
            listener = threading.Thread(
                target=listen_for_responses, args=(sock, 3)
            )
            listener.start()
            
            # Send discovery packets to multiple ports
            discovery_ports = [137, 138, 1900, 5353, 7, 9, 67, 68]
            discovery_message = b"KHETRAPAL_DISCOVERY_REQUEST"
            
            for port in discovery_ports:
                try:
                    sock.sendto(
                        discovery_message, (broadcast_addr, port)
                    )
                except Exception as e:
                    logging.debug(f"UDP send to port {port} failed: {e}")
            
            # Wait for responses
            listener.join()
            sock.close()
            
            # Create device entries from responses
            for ip in set(responses):
                devices.append({
                    'ip': ip,
                    'mac': self._get_mac_address(ip),
                    'hostname': self._get_hostname(ip),
                    'vendor': 'Unknown',
                    'type': self._detect_device_type(ip),
                    'threats': 0,
                    'warnings': 0,
                    'suspicious': False,
                    'discovery_method': 'UDP Broadcast'
                })
        
        except Exception as e:
            logging.error(f"UDP broadcast scan error: {e}")
        
        return devices
    
    def _netbios_broadcast_scan(self, broadcast_addr):
        """NetBIOS Name Service broadcast discovery"""
        devices = []
        
        try:
            # NetBIOS Name Query packet
            transaction_id = b'\x00\x01'
            flags = b'\x01\x10'  # Broadcast query
            questions = b'\x00\x01'
            answer_rrs = b'\x00\x00'
            authority_rrs = b'\x00\x00'
            additional_rrs = b'\x00\x00'
            
            # Query for "*" (all devices)
            name_query = b'\x20' + b'A' * 32 + b'\x00'
            query_type = b'\x00\x21'  # NBSTAT
            query_class = b'\x00\x01'  # IN
            
            packet = (transaction_id + flags + questions +
                     answer_rrs + authority_rrs + additional_rrs +
                     name_query + query_type + query_class)
            
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            sock.settimeout(2)
            sock.bind(('', 0))
            
            # Send NetBIOS query
            sock.sendto(packet, (broadcast_addr, 137))
            
            # Collect responses
            start_time = time.time()
            while time.time() - start_time < 2:
                try:
                    data, addr = sock.recvfrom(1024)
                    if len(data) > 56:  # Valid NetBIOS response
                        ip = addr[0]
                        # Extract NetBIOS name if possible
                        devices.append({
                            'ip': ip,
                            'mac': self._get_mac_address(ip),
                            'hostname': self._get_hostname(ip),
                            'vendor': 'Unknown',
                            'type': 'computer',
                            'threats': 0,
                            'warnings': 0,
                            'suspicious': False,
                            'discovery_method': 'NetBIOS'
                        })
                except socket.timeout:
                    break
                except Exception as e:
                    logging.debug(f"NetBIOS response error: {e}")
                    break
            
            sock.close()
        
        except Exception as e:
            logging.error(f"NetBIOS broadcast error: {e}")
        
        return devices
    
    def _ssdp_discovery(self):
        """SSDP/UPnP discovery for smart devices"""
        devices = []
        
        try:
            # SSDP M-SEARCH packet
            ssdp_request = (
                'M-SEARCH * HTTP/1.1\r\n'
                'HOST: 239.255.255.250:1900\r\n'
                'MAN: "ssdp:discover"\r\n'
                'MX: 2\r\n'
                'ST: ssdp:all\r\n'
                '\r\n'
            )
            
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(3)
            sock.sendto(
                ssdp_request.encode(), ('239.255.255.250', 1900)
            )
            
            # Collect responses
            discovered_ips = set()
            start_time = time.time()
            while time.time() - start_time < 3:
                try:
                    data, addr = sock.recvfrom(2048)
                    ip = addr[0]
                    if ip not in discovered_ips:
                        discovered_ips.add(ip)
                        # Parse SSDP response for device info
                        response = data.decode('utf-8', errors='ignore')
                        device_type = 'smart_device'
                        if 'SERVER:' in response:
                            device_type = 'upnp_device'
                        
                        devices.append({
                            'ip': ip,
                            'mac': self._get_mac_address(ip),
                            'hostname': self._get_hostname(ip),
                            'vendor': 'Unknown',
                            'type': device_type,
                            'threats': 0,
                            'warnings': 0,
                            'suspicious': False,
                            'discovery_method': 'SSDP/UPnP'
                        })
                except socket.timeout:
                    break
                except Exception as e:
                    logging.debug(f"SSDP response error: {e}")
                    break
            
            sock.close()
        
        except Exception as e:
            logging.error(f"SSDP discovery error: {e}")
        
        return devices
    
    def _mdns_discovery(self):
        """mDNS discovery for devices (Bonjour/Avahi)"""
        devices = []
        
        try:
            # mDNS query packet
            mdns_query = (
                b'\x00\x00'  # Transaction ID
                b'\x00\x00'  # Flags
                b'\x00\x01'  # Questions
                b'\x00\x00'  # Answer RRs
                b'\x00\x00'  # Authority RRs
                b'\x00\x00'  # Additional RRs
                b'\x09_services\x07_dns-sd\x04_udp\x05local\x00'
                b'\x00\x0c'  # Type PTR
                b'\x00\x01'  # Class IN
            )
            
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(2)
            sock.sendto(mdns_query, ('224.0.0.251', 5353))
            
            # Collect responses
            discovered_ips = set()
            start_time = time.time()
            while time.time() - start_time < 2:
                try:
                    data, addr = sock.recvfrom(2048)
                    ip = addr[0]
                    if ip not in discovered_ips:
                        discovered_ips.add(ip)
                        devices.append({
                            'ip': ip,
                            'mac': self._get_mac_address(ip),
                            'hostname': self._get_hostname(ip),
                            'vendor': 'Unknown',
                            'type': 'mobile',
                            'threats': 0,
                            'warnings': 0,
                            'suspicious': False,
                            'discovery_method': 'mDNS'
                        })
                except socket.timeout:
                    break
                except Exception as e:
                    logging.debug(f"mDNS response error: {e}")
                    break
            
            sock.close()
        
        except Exception as e:
            logging.error(f"mDNS discovery error: {e}")
        
        return devices

    def malware_scan(self):
        """Scan network devices for malware indicators"""
        results = {
            'threats': [],
            'warnings': [],
            'clean_devices': [],
            'suspicious_devices': []
        }

        try:
            devices = self.get_connected_devices()

            for device in devices:
                # Check for suspicious ports
                suspicious_ports = [4444, 4445, 5555, 6666, 7777, 8888, 9999]
                open_suspicious = [
                    port for port in device.get('open_ports', [])
                    if port in suspicious_ports
                ]

                if open_suspicious:
                    results['threats'].append({
                        'device': device['ip'],
                        'issue': f"Suspicious ports open: {open_suspicious}",
                        'severity': 'high'
                    })
                    results['suspicious_devices'].append(device)
                else:
                    results['clean_devices'].append(device)

                # Check for too many open ports (potential security issue)
                if len(device.get('open_ports', [])) > 10:
                    results['warnings'].append({
                        'device': device['ip'],
                        'issue': (f"Many ports open "
                                  f"({len(device['open_ports'])})"),
                        'severity': 'medium'
                    })

        except (OSError, ConnectionError, AttributeError, ValueError) as e:
            logging.error("Error during network malware scan: %s", e)
            results['threats'].append({
                'device': 'network',
                'issue': f"Scan error: {str(e)}",
                'severity': 'low'
            })

        return results

    def get_connected_devices(self):
        """Get list of currently connected devices"""
        if not self.connected_devices:
            self.scan_network()
        return self.connected_devices
