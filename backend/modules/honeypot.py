"""Honeypot manager module for detecting and logging attack attempts."""

import logging
import socket
import threading
from collections import defaultdict
from datetime import datetime


class HoneypotManager:
    """Manages honeypot services for threat detection."""

    def __init__(self, integration_manager=None):
        self.active = False
        self.ports = []
        self.listeners = []
        self.logs = []
        self.attackers = defaultdict(dict)
        self.running = False
        self.integration_manager = integration_manager

    def set_integration_manager(self, integration_manager):
        """Set the integration manager for event emission"""
        self.integration_manager = integration_manager

    def get_status(self):
        """Get honeypot status"""
        return {
            'active': self.active,
            'ports': self.ports,
            'attackers_detected': len(self.attackers),
            'logs_count': len(self.logs)
        }

    def start(self, ports):
        """Start honeypot on specified ports"""
        if self.active:
            self.stop()

        self.ports = ports
        self.active = True
        self.running = True
        self.listeners = []

        # Start listeners for each port
        for port in ports:
            listener_thread = threading.Thread(
                target=self._start_listener,
                args=(port,),
                daemon=True
            )
            listener_thread.start()
            self.listeners.append(listener_thread)

        self.log(f"Honeypot started on ports: {ports}")
        logging.info("Honeypot deployed on ports: %s", ports)

        return True

    def stop(self):
        """Stop honeypot"""
        self.active = False
        self.running = False
        self.listeners = []

        self.log("Honeypot stopped")
        logging.info("Honeypot stopped")

        return True

    def _start_listener(self, port):
        """Start listener on a specific port"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.settimeout(1.0)  # Non-blocking with timeout

            sock.bind(('0.0.0.0', port))
            sock.listen(5)

            self.log(f"Honeypot listener started on port {port}")

            while self.running:
                try:
                    client_socket, address = sock.accept()

                    # Log the connection attempt
                    attacker_ip = address[0]
                    self._handle_connection(attacker_ip, port, client_socket)

                except socket.timeout:
                    continue
                except (socket.error, OSError, ConnectionError) as e:
                    # Only log if we're supposed to be running
                    if self.running:
                        logging.error(
                            "Error in honeypot listener for port %s: %s",
                            port, e
                        )
                    break

            sock.close()

        except (socket.error, OSError, PermissionError) as e:
            logging.error(
                "Error starting honeypot listener on port %s: %s",
                port, e
            )

    def _handle_connection(self, attacker_ip, port, client_socket):
        """Handle incoming connection to honeypot"""
        try:
            timestamp = datetime.now().isoformat()

            # Log the attack attempt
            self.log(f"Connection attempt from {attacker_ip} on port {port}")
            
            # Emit honeypot interaction event
            if self.integration_manager:
                self.integration_manager.emit_event(
                    'honeypot_interaction',
                    {
                        'source_ip': attacker_ip,
                        'target_port': port,
                        'timestamp': timestamp,
                        'connection_type': 'tcp'
                    },
                    'honeypot_manager'
                )

            # Track attacker
            if attacker_ip not in self.attackers:
                self.attackers[attacker_ip] = {
                    'ip': attacker_ip,
                    'firstSeen': timestamp,
                    'attempts': 0,
                    'targetPorts': set(),
                    'country': 'Unknown'
                }

            attacker = self.attackers[attacker_ip]
            attacker['attempts'] += 1
            attacker['lastSeen'] = timestamp
            attacker['targetPorts'].add(port)

            # Try to read data from the connection
            try:
                client_socket.settimeout(5.0)
                data = client_socket.recv(1024)
                if data:
                    # Limit payload size for logging
                    payload = data.decode('utf-8', errors='ignore')[:200]
                    self.log(f"Payload from {attacker_ip}: {payload}")

                    # Send fake response based on port
                    response = self._generate_fake_response(port)
                    if response:
                        client_socket.send(response.encode())

            except socket.timeout:
                pass
            except (socket.error, OSError, ConnectionError) as e:
                logging.debug(
                    "Error reading from honeypot connection: %s", e
                )

            finally:
                client_socket.close()

            # Auto-block attacker after multiple attempts
            if attacker['attempts'] >= 3:
                self._auto_block_attacker(attacker_ip)

        except (AttributeError, KeyError, OSError) as e:
            logging.error(
                "Error handling honeypot connection: %s", e
            )

    def _generate_fake_response(self, port):
        """Generate fake response based on port"""
        responses = {
            21: "220 Microsoft FTP Service\r\n",  # FTP
            22: "SSH-2.0-OpenSSH_7.4\r\n",       # SSH
            23: "Telnet Service Ready\r\n",       # Telnet
            25: "220 mail.example.com ESMTP\r\n",  # SMTP
            80: ("HTTP/1.1 200 OK\r\n"
                 "Server: Apache/2.4.41\r\n\r\n"
                 "<html><body>Welcome</body></html>"),  # HTTP
            443: ("HTTP/1.1 200 OK\r\n"
                  "Server: nginx/1.18.0\r\n\r\n"
                  "<html><body>Secure Site</body></html>"),  # HTTPS
            3389: "RDP Connection Available\r\n",  # RDP
            5900: "VNC Server Ready\r\n"          # VNC
        }

        return responses.get(port, "Service Ready\r\n")

    def _auto_block_attacker(self, attacker_ip):
        """Automatically block persistent attacker"""
        try:
            # Import here to avoid circular imports
            try:
                from backend.modules.firewall_manager import FirewallManager
            except ImportError:
                # Fallback for different import contexts
                from firewall_manager import FirewallManager

            firewall = FirewallManager()
            if firewall.block_ip(attacker_ip, "Honeypot attacker"):
                self.log(f"Automatically blocked attacker: {attacker_ip}")
                logging.warning(
                    "Auto-blocked honeypot attacker: %s", attacker_ip
                )

        except (ImportError, AttributeError, OSError) as e:
            logging.error(
                "Error auto-blocking attacker %s: %s", attacker_ip, e
            )

    def log(self, message):
        """Add log entry"""
        timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        log_entry = {
            'timestamp': timestamp,
            'message': message
        }
        self.logs.append(log_entry)

        # Keep only last 1000 logs
        if len(self.logs) > 1000:
            self.logs = self.logs[-1000:]

    def get_logs(self):
        """Get honeypot logs"""
        return self.logs[-50:]  # Return last 50 logs

    def get_attackers(self):
        """Get detected attackers"""
        attackers_list = []
        for attacker_data in self.attackers.values():
            # Convert set to list for JSON serialization
            attacker_copy = attacker_data.copy()
            attacker_copy['targetPorts'] = list(attacker_data['targetPorts'])
            attackers_list.append(attacker_copy)

        # Sort by last seen (most recent first)
        attackers_list.sort(key=lambda x: x.get('lastSeen', ''), reverse=True)
        return attackers_list
