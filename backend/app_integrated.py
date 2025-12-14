"""
Khetrapal v3.2 Cyber Defense Protocol - Integrated Application
All-in-one cybersecurity platform with integrated modules
"""
# -*- coding: utf-8 -*-

import logging
import os
import sys
import threading
import time
import json
import socket
import subprocess
import smtplib
import ipaddress
import netifaces
import sqlite3
import hashlib
import psutil
from datetime import datetime, timedelta
from collections import defaultdict
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from typing import Dict, List, Any
from pathlib import Path

from flask import Flask, request, jsonify, send_file
from flask_cors import CORS

try:
    from scapy.all import ARP, Ether, srp
except ImportError:
    ARP = None
    Ether = None
    srp = None

try:
    from cryptography.fernet import Fernet
except ImportError:
    Fernet = None

try:
    import requests
except ImportError:
    requests = None

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('khetrapal.log'),
        logging.StreamHandler(sys.stdout)
    ]
)

app = Flask(__name__)
CORS(app)

# ============================================================================
# INTEGRATED MODULE CLASSES
# ============================================================================

class IntegratedCyberDefenseSystem:
    """
    All-in-one cybersecurity system with integrated modules
    """
    
    def __init__(self):
        # Core system state
        self.system_status = "initializing"
        self.threat_score = 0
        self.active_threats = []
        self.blocked_ips = set()
        self.event_queue = []
        self.metrics = {
            'threats_detected': 0,
            'alerts_sent': 0,
            'scans_completed': 0,
            'ips_blocked': 0
        }
        
        # Database
        self.db_path = os.path.join(os.path.dirname(__file__), 'database', 'khetrapal.db')
        self.init_database()
        
        # Settings
        self.settings = self.load_default_settings()
        self.load_settings()
        
        # Network scanning
        self.network_info = {}
        self.connected_devices = []
        self.scanning = False
        
        # Firewall
        self.firewall_rules = []
        self.is_windows = os.name == 'nt'
        
        # Honeypot
        self.honeypot_active = False
        self.honeypot_ports = []
        self.honeypot_listeners = []
        self.honeypot_logs = []
        self.attackers = defaultdict(dict)
        
        # Reverse shell detection
        self.reverse_shell_monitoring = False
        self.reverse_shell_alerts = []
        self.monitoring_thread = None
        
        # Alert system
        self.alert_history = []
        self.alert_config = self.load_alert_config()
        
        # Report generation
        self.reports = []
        
        # Event processing
        self.event_processor_running = False
        self.event_thread = None
        
        logging.info("Khetrapal v3.2 Cyber Defense Protocol initialized")
        self.system_status = "ready"

    # ========================================================================
    # DATABASE METHODS
    # ========================================================================
    
    def init_database(self):
        """Initialize SQLite database"""
        try:
            os.makedirs(os.path.dirname(self.db_path), exist_ok=True)
            
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()
                
                # Security events table
                cursor.execute('''
                    CREATE TABLE IF NOT EXISTS security_events (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        timestamp TEXT NOT NULL,
                        event_type TEXT NOT NULL,
                        severity TEXT NOT NULL,
                        source_ip TEXT,
                        target TEXT,
                        description TEXT,
                        details TEXT
                    )
                ''')
                
                # Scan results table
                cursor.execute('''
                    CREATE TABLE IF NOT EXISTS scan_results (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        timestamp TEXT NOT NULL,
                        scan_type TEXT NOT NULL,
                        results TEXT,
                        device_count INTEGER
                    )
                ''')
                
                # Blocked IPs table
                cursor.execute('''
                    CREATE TABLE IF NOT EXISTS blocked_ips (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        ip_address TEXT UNIQUE NOT NULL,
                        reason TEXT,
                        timestamp TEXT NOT NULL,
                        status TEXT DEFAULT 'active'
                    )
                ''')
                
                conn.commit()
                logging.info("Database initialized successfully")
                
        except Exception as e:
            logging.error(f"Database initialization failed: {e}")

    def log_security_event(self, event_type, severity, source_ip=None, target=None, description="", details=None):
        """Log a security event to database"""
        try:
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()
                cursor.execute('''
                    INSERT INTO security_events 
                    (timestamp, event_type, severity, source_ip, target, description, details)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                ''', (
                    datetime.now().isoformat(),
                    event_type,
                    severity,
                    source_ip,
                    target,
                    description,
                    json.dumps(details) if details else None
                ))
                conn.commit()
        except Exception as e:
            logging.error(f"Error logging security event: {e}")

    def save_scan_results(self, scan_type, results):
        """Save scan results to database"""
        try:
            device_count = len(results.get('devices', [])) if isinstance(results, dict) else 0
            
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()
                cursor.execute('''
                    INSERT INTO scan_results (timestamp, scan_type, results, device_count)
                    VALUES (?, ?, ?, ?)
                ''', (
                    datetime.now().isoformat(),
                    scan_type,
                    json.dumps(results),
                    device_count
                ))
                conn.commit()
                self.metrics['scans_completed'] += 1
        except Exception as e:
            logging.error(f"Error saving scan results: {e}")

    # ========================================================================
    # SETTINGS METHODS
    # ========================================================================
    
    def load_default_settings(self):
        """Load default settings"""
        return {
            'application': {
                'name': 'Khetrapal v3.2',
                'version': '3.2.0',
                'theme': 'dark',
                'auto_start': False
            },
            'security': {
                'firewall_enabled': True,
                'auto_block_threats': True,
                'honeypot_enabled': True,
                'honeypot_ports': [22, 80, 443, 3389],
                'reverse_shell_detection': True,
                'block_threshold_attempts': 3
            },
            'scanning': {
                'auto_scan_network': True,
                'scan_interval_hours': 24,
                'deep_scan_enabled': True
            },
            'alerts': {
                'email_enabled': False,
                'real_time_alerts': True,
                'alert_severity_threshold': 'medium'
            }
        }

    def load_settings(self):
        """Load settings from file"""
        settings_file = os.path.join(os.path.dirname(__file__), 'config', 'settings.json')
        try:
            if os.path.exists(settings_file):
                with open(settings_file, 'r') as f:
                    saved_settings = json.load(f)
                    # Merge with defaults
                    for section, values in saved_settings.items():
                        if section in self.settings:
                            self.settings[section].update(values)
        except Exception as e:
            logging.warning(f"Could not load settings: {e}")

    def save_settings(self):
        """Save settings to file"""
        settings_file = os.path.join(os.path.dirname(__file__), 'config', 'settings.json')
        try:
            os.makedirs(os.path.dirname(settings_file), exist_ok=True)
            with open(settings_file, 'w') as f:
                json.dump(self.settings, f, indent=2)
        except Exception as e:
            logging.error(f"Could not save settings: {e}")

    def get_setting(self, key, default=None):
        """Get a setting value using dot notation"""
        keys = key.split('.')
        value = self.settings
        for k in keys:
            if isinstance(value, dict) and k in value:
                value = value[k]
            else:
                return default
        return value

    def set_setting(self, key, value):
        """Set a setting value using dot notation"""
        keys = key.split('.')
        settings = self.settings
        for k in keys[:-1]:
            if k not in settings:
                settings[k] = {}
            settings = settings[k]
        settings[keys[-1]] = value
        self.save_settings()

    # ========================================================================
    # NETWORK SCANNING METHODS
    # ========================================================================
    
    def get_network_info(self):
        """Get comprehensive network information"""
        try:
            gateways = netifaces.gateways()
            default_gateway = gateways.get('default', {}).get(netifaces.AF_INET)

            if default_gateway:
                gateway_ip, interface = default_gateway
            else:
                gateway_ip, interface = None, None

            if interface:
                addresses = netifaces.ifaddresses(interface)
                inet_info = addresses.get(netifaces.AF_INET, [{}])[0]
                local_ip = inet_info.get('addr')
                netmask = inet_info.get('netmask')

                if local_ip and netmask:
                    network = ipaddress.IPv4Network(f"{local_ip}/{netmask}", strict=False)
                    subnet = str(network)
                else:
                    subnet = None
            else:
                local_ip, subnet = None, None

            self.network_info = {
                'local_ip': local_ip,
                'gateway': gateway_ip,
                'interface': interface,
                'subnet': subnet,
                'netmask': netmask
            }

            return self.network_info

        except Exception as e:
            logging.error(f"Error getting network info: {e}")
            return {}

    def scan_network(self):
        """Scan network for connected devices"""
        if self.scanning:
            return self.connected_devices

        self.scanning = True
        devices = []

        try:
            network_info = self.get_network_info()
            subnet = network_info.get('subnet')

            if not subnet:
                logging.warning("Could not determine subnet for scanning")
                return devices

            logging.info(f"Scanning network: {subnet}")
            devices = self._arp_scan(subnet)

            # Port scan for detected devices
            for device in devices:
                device['open_ports'] = self._quick_port_scan(device['ip'])
                device['last_seen'] = datetime.now().isoformat()

            self.connected_devices = devices
            
            # Emit network scan completion event
            self.emit_event('network_scan_complete', {
                'results': {
                    'devices': devices,
                    'scan_time': datetime.now().isoformat(),
                    'device_count': len(devices)
                }
            })

        except Exception as e:
            logging.error(f"Error during network scan: {e}")
        finally:
            self.scanning = False

        return devices

    def _arp_scan(self, subnet):
        """Perform ARP scan to discover devices"""
        devices = []

        try:
            if ARP is None or Ether is None or srp is None:
                return self._ping_scan(subnet)

            arp_request = ARP(pdst=subnet)
            broadcast = Ether(dst="ff:ff:ff:ff:ff:ff")
            arp_request_broadcast = broadcast / arp_request

            answered_list = srp(arp_request_broadcast, timeout=2, verbose=False)[0]

            for element in answered_list:
                device = {
                    'ip': element[1].psrc,
                    'mac': element[1].hwsrc,
                    'hostname': self._get_hostname(element[1].psrc),
                    'vendor': 'Unknown'
                }
                devices.append(device)

        except Exception as e:
            logging.error(f"ARP scan failed: {e}")
            return self._ping_scan(subnet)

        return devices

    def _ping_scan(self, subnet):
        """Fallback ping scan for device discovery"""
        devices = []
        try:
            network = ipaddress.IPv4Network(subnet, strict=False)
            for ip in list(network.hosts())[:50]:  # Limit to first 50 IPs
                if self._ping_host(str(ip)):
                    device = {
                        'ip': str(ip),
                        'mac': 'Unknown',
                        'hostname': self._get_hostname(str(ip)),
                        'vendor': 'Unknown'
                    }
                    devices.append(device)
        except Exception as e:
            logging.error(f"Ping scan failed: {e}")
        return devices

    def _ping_host(self, ip):
        """Ping a single host"""
        try:
            if os.name == 'nt':
                result = subprocess.run(['ping', '-n', '1', '-w', '1000', ip], 
                                      capture_output=True, text=True)
            else:
                result = subprocess.run(['ping', '-c', '1', '-W', '1', ip], 
                                      capture_output=True, text=True)
            return result.returncode == 0
        except:
            return False

    def _get_hostname(self, ip):
        """Get hostname for IP address"""
        try:
            return socket.gethostbyaddr(ip)[0]
        except:
            return 'Unknown'

    def _quick_port_scan(self, ip):
        """Quick port scan for common ports"""
        common_ports = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 993, 995, 1433, 3389, 5900]
        open_ports = []
        
        for port in common_ports:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(0.5)
                result = sock.connect_ex((ip, port))
                if result == 0:
                    open_ports.append(port)
                sock.close()
            except:
                pass
        
        return open_ports

    # ========================================================================
    # FIREWALL METHODS
    # ========================================================================
    
    def get_firewall_status(self):
        """Get current firewall status"""
        try:
            if self.is_windows:
                return self._get_windows_firewall_status()
            else:
                return self._get_linux_firewall_status()
        except Exception as e:
            logging.error(f"Error getting firewall status: {e}")
            return {'active': False, 'blocked_count': len(self.blocked_ips), 'error': str(e)}

    def _get_windows_firewall_status(self):
        """Get Windows firewall status"""
        try:
            result = subprocess.run(['netsh', 'advfirewall', 'show', 'allprofiles', 'state'],
                                  capture_output=True, text=True, check=False)
            active = 'ON' in result.stdout
            
            return {
                'active': active,
                'blocked_count': len(self.blocked_ips),
                'rules': self.firewall_rules,
                'blocked_ips': list(self.blocked_ips)
            }
        except Exception as e:
            return {'active': False, 'error': str(e)}

    def _get_linux_firewall_status(self):
        """Get Linux firewall status"""
        try:
            result = subprocess.run(['ufw', 'status'], capture_output=True, text=True, check=False)
            active = 'Status: active' in result.stdout
            
            return {
                'active': active,
                'blocked_count': len(self.blocked_ips),
                'rules': self.firewall_rules,
                'blocked_ips': list(self.blocked_ips)
            }
        except Exception as e:
            return {'active': False, 'error': str(e)}

    def block_ip(self, ip_address, reason="Manual block"):
        """Block an IP address"""
        try:
            if ip_address in self.blocked_ips:
                logging.warning(f"IP {ip_address} is already blocked")
                return True

            if self.is_windows:
                success = self._block_ip_windows(ip_address)
            else:
                success = self._block_ip_linux(ip_address)

            if success:
                self.blocked_ips.add(ip_address)
                self.metrics['ips_blocked'] += 1
                
                # Save to database
                try:
                    with sqlite3.connect(self.db_path) as conn:
                        cursor = conn.cursor()
                        cursor.execute('''
                            INSERT OR REPLACE INTO blocked_ips (ip_address, reason, timestamp)
                            VALUES (?, ?, ?)
                        ''', (ip_address, reason, datetime.now().isoformat()))
                        conn.commit()
                except Exception as e:
                    logging.error(f"Error saving blocked IP to database: {e}")
                
                # Emit firewall block event
                self.emit_event('firewall_block', {
                    'ip': ip_address,
                    'reason': reason,
                    'timestamp': datetime.now().isoformat()
                })
                
                logging.info(f"Successfully blocked IP: {ip_address} (reason: {reason})")
                return True
            else:
                logging.error(f"Failed to block IP: {ip_address}")
                return False

        except Exception as e:
            logging.error(f"Error blocking IP {ip_address}: {e}")
            return False

    def _block_ip_windows(self, ip_address):
        """Block IP address on Windows"""
        try:
            # Create inbound rule
            cmd_in = ['netsh', 'advfirewall', 'firewall', 'add', 'rule',
                     f'name=Khetrapal_Block_{ip_address}_IN', 'dir=in', 'action=block',
                     f'remoteip={ip_address}']
            
            # Create outbound rule
            cmd_out = ['netsh', 'advfirewall', 'firewall', 'add', 'rule',
                      f'name=Khetrapal_Block_{ip_address}_OUT', 'dir=out', 'action=block',
                      f'remoteip={ip_address}']

            result_in = subprocess.run(cmd_in, capture_output=True, text=True)
            result_out = subprocess.run(cmd_out, capture_output=True, text=True)

            return result_in.returncode == 0 and result_out.returncode == 0

        except Exception as e:
            logging.error(f"Windows firewall block error: {e}")
            return False

    def _block_ip_linux(self, ip_address):
        """Block IP address on Linux"""
        try:
            cmd = ['sudo', 'ufw', 'deny', 'from', ip_address]
            result = subprocess.run(cmd, capture_output=True, text=True)
            return result.returncode == 0
        except Exception as e:
            logging.error(f"Linux firewall block error: {e}")
            return False

    def unblock_ip(self, ip_address):
        """Unblock an IP address"""
        try:
            if ip_address not in self.blocked_ips:
                return True

            if self.is_windows:
                success = self._unblock_ip_windows(ip_address)
            else:
                success = self._unblock_ip_linux(ip_address)

            if success:
                self.blocked_ips.discard(ip_address)
                logging.info(f"Successfully unblocked IP: {ip_address}")
                return True

        except Exception as e:
            logging.error(f"Error unblocking IP {ip_address}: {e}")
            return False

    def _unblock_ip_windows(self, ip_address):
        """Unblock IP address on Windows"""
        try:
            cmd_in = ['netsh', 'advfirewall', 'firewall', 'delete', 'rule',
                     f'name=Khetrapal_Block_{ip_address}_IN']
            cmd_out = ['netsh', 'advfirewall', 'firewall', 'delete', 'rule',
                      f'name=Khetrapal_Block_{ip_address}_OUT']

            result_in = subprocess.run(cmd_in, capture_output=True, text=True)
            result_out = subprocess.run(cmd_out, capture_output=True, text=True)

            return result_in.returncode == 0 and result_out.returncode == 0
        except Exception as e:
            logging.error(f"Windows firewall unblock error: {e}")
            return False

    def _unblock_ip_linux(self, ip_address):
        """Unblock IP address on Linux"""
        try:
            cmd = ['sudo', 'ufw', 'delete', 'deny', 'from', ip_address]
            result = subprocess.run(cmd, capture_output=True, text=True)
            return result.returncode == 0
        except Exception as e:
            logging.error(f"Linux firewall unblock error: {e}")
            return False

    # ========================================================================
    # HONEYPOT METHODS
    # ========================================================================
    
    def start_honeypot(self, ports):
        """Start honeypot on specified ports"""
        if self.honeypot_active:
            self.stop_honeypot()

        self.honeypot_ports = ports
        self.honeypot_active = True
        self.honeypot_listeners = []

        for port in ports:
            listener_thread = threading.Thread(
                target=self._start_honeypot_listener,
                args=(port,),
                daemon=True
            )
            listener_thread.start()
            self.honeypot_listeners.append(listener_thread)

        logging.info(f"Honeypot started on ports: {ports}")

    def stop_honeypot(self):
        """Stop honeypot"""
        self.honeypot_active = False
        logging.info("Honeypot stopped")

    def _start_honeypot_listener(self, port):
        """Start listener for a specific port"""
        try:
            server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            server_socket.bind(('0.0.0.0', port))
            server_socket.listen(5)
            server_socket.settimeout(1.0)

            logging.info(f"Honeypot listening on port {port}")

            while self.honeypot_active:
                try:
                    client_socket, address = server_socket.accept()
                    attacker_ip = address[0]
                    
                    # Handle connection in separate thread
                    threading.Thread(
                        target=self._handle_honeypot_connection,
                        args=(attacker_ip, port, client_socket),
                        daemon=True
                    ).start()

                except socket.timeout:
                    continue
                except Exception as e:
                    if self.honeypot_active:
                        logging.error(f"Error in honeypot listener for port {port}: {e}")

        except Exception as e:
            logging.error(f"Error starting honeypot listener for port {port}: {e}")

    def _handle_honeypot_connection(self, attacker_ip, port, client_socket):
        """Handle incoming connection to honeypot"""
        try:
            timestamp = datetime.now().isoformat()

            # Log the attack attempt
            log_entry = f"Honeypot interaction from {attacker_ip} on port {port}"
            self.honeypot_logs.append({'timestamp': timestamp, 'message': log_entry})
            logging.warning(log_entry)

            # Track attacker
            if attacker_ip not in self.attackers:
                self.attackers[attacker_ip] = {
                    'ip': attacker_ip,
                    'firstSeen': timestamp,
                    'attempts': 0,
                    'targetPorts': set()
                }

            attacker = self.attackers[attacker_ip]
            attacker['attempts'] += 1
            attacker['lastSeen'] = timestamp
            attacker['targetPorts'].add(port)

            # Emit honeypot interaction event
            self.emit_event('honeypot_interaction', {
                'source_ip': attacker_ip,
                'target_port': port,
                'timestamp': timestamp,
                'connection_type': 'tcp'
            })

            # Auto-block attacker after multiple attempts
            if attacker['attempts'] >= self.get_setting('security.block_threshold_attempts', 3):
                if self.get_setting('security.auto_block_threats', True):
                    self.block_ip(attacker_ip, "honeypot_interaction")

            client_socket.close()

        except Exception as e:
            logging.error(f"Error handling honeypot connection: {e}")

    def get_honeypot_status(self):
        """Get honeypot status"""
        return {
            'active': self.honeypot_active,
            'ports': self.honeypot_ports,
            'attackers_detected': len(self.attackers),
            'logs_count': len(self.honeypot_logs),
            'connections': sum(attacker.get('attempts', 0) for attacker in self.attackers.values())
        }

    # ========================================================================
    # REVERSE SHELL DETECTION METHODS
    # ========================================================================
    
    def start_reverse_shell_detection(self):
        """Start reverse shell detection"""
        if self.reverse_shell_monitoring:
            return True

        self.reverse_shell_monitoring = True
        self.monitoring_thread = threading.Thread(
            target=self._monitor_reverse_shells,
            daemon=True
        )
        self.monitoring_thread.start()
        logging.info("Reverse shell detection started")
        return True

    def stop_reverse_shell_detection(self):
        """Stop reverse shell detection"""
        self.reverse_shell_monitoring = False
        if self.monitoring_thread:
            self.monitoring_thread.join(timeout=5)
        logging.info("Reverse shell detection stopped")
        return True

    def _monitor_reverse_shells(self):
        """Monitor for reverse shell connections"""
        while self.reverse_shell_monitoring:
            try:
                self._check_suspicious_connections()
                time.sleep(5)  # Check every 5 seconds
            except Exception as e:
                logging.error(f"Error in reverse shell monitoring: {e}")

    def _check_suspicious_connections(self):
        """Check for suspicious network connections"""
        try:
            connections = psutil.net_connections(kind='inet')
            
            for conn in connections:
                if conn.status == 'ESTABLISHED' and conn.raddr:
                    # Check for suspicious patterns
                    if self._is_suspicious_connection(conn):
                        self._handle_suspicious_connection(conn)

        except Exception as e:
            logging.error(f"Error checking connections: {e}")

    def _is_suspicious_connection(self, conn):
        """Determine if a connection is suspicious"""
        try:
            # Get process info
            if conn.pid:
                try:
                    process = psutil.Process(conn.pid)
                    process_name = process.name().lower()
                    
                    # Suspicious process names
                    suspicious_processes = [
                        'cmd.exe', 'powershell.exe', 'bash', 'sh',
                        'nc.exe', 'netcat', 'socat'
                    ]
                    
                    # Check if it's a shell process with external connection
                    if any(susp in process_name for susp in suspicious_processes):
                        remote_ip = conn.raddr.ip
                        
                        # Check if connecting to external IP
                        if not self._is_local_ip(remote_ip):
                            return True
                            
                except psutil.NoSuchProcess:
                    pass
                    
        except Exception:
            pass
            
        return False

    def _is_local_ip(self, ip):
        """Check if IP is local/private"""
        try:
            ip_obj = ipaddress.ip_address(ip)
            return ip_obj.is_private or ip_obj.is_loopback
        except:
            return False

    def _handle_suspicious_connection(self, conn):
        """Handle a suspicious connection"""
        try:
            process = psutil.Process(conn.pid)
            alert = {
                'timestamp': datetime.now().isoformat(),
                'process': process.name(),
                'pid': conn.pid,
                'local_addr': f"{conn.laddr.ip}:{conn.laddr.port}",
                'remote_addr': f"{conn.raddr.ip}:{conn.raddr.port}",
                'status': conn.status
            }
            
            self.reverse_shell_alerts.append(alert)
            
            # Emit reverse shell detection event
            self.emit_event('reverse_shell_detected', {
                'connection': alert
            })
            
            # Auto-block if enabled
            if self.get_setting('security.auto_block_threats', True):
                self.block_ip(conn.raddr.ip, "reverse_shell_detected")
            
            logging.critical(f"POTENTIAL REVERSE SHELL: {process.name()} -> {conn.raddr.ip}:{conn.raddr.port}")

        except Exception as e:
            logging.error(f"Error handling suspicious connection: {e}")

    def get_reverse_shell_alerts(self):
        """Get reverse shell alerts"""
        return self.reverse_shell_alerts[-50:]  # Return last 50 alerts

    # ========================================================================
    # ALERT SYSTEM METHODS
    # ========================================================================
    
    def load_alert_config(self):
        """Load alert configuration"""
        return {
            'email': {
                'enabled': False,
                'smtp_server': '',
                'smtp_port': 587,
                'username': '',
                'password': '',
                'from_email': '',
                'to_emails': []
            }
        }

    def send_alert(self, alert_data):
        """Send alert through configured channels"""
        try:
            alert_entry = {
                'timestamp': datetime.now().isoformat(),
                'id': len(self.alert_history) + 1,
                **alert_data
            }
            self.alert_history.append(alert_entry)
            
            # Keep only last 100 alerts
            if len(self.alert_history) > 100:
                self.alert_history = self.alert_history[-100:]
            
            self.metrics['alerts_sent'] += 1
            
            # Send email if configured
            if self.alert_config['email']['enabled']:
                self._send_email_alert(alert_data)
            
            logging.info(f"Alert sent: {alert_data.get('title', 'Unknown')}")
            return True

        except Exception as e:
            logging.error(f"Error sending alert: {e}")
            return False

    def _send_email_alert(self, alert_data):
        """Send alert via email"""
        try:
            config = self.alert_config['email']
            
            msg = MIMEMultipart()
            msg['From'] = config['from_email']
            msg['To'] = ', '.join(config['to_emails'])
            msg['Subject'] = f"Khetrapal Alert: {alert_data.get('title', 'Security Alert')}"
            
            body = f"""
            Security Alert from Khetrapal v3.2
            
            Title: {alert_data.get('title', 'Unknown')}
            Severity: {alert_data.get('severity', 'Unknown')}
            Description: {alert_data.get('description', 'No description')}
            Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
            
            Details:
            {json.dumps(alert_data.get('details', {}), indent=2)}
            """
            
            msg.attach(MIMEText(body, 'plain'))
            
            server = smtplib.SMTP(config['smtp_server'], config['smtp_port'])
            if config.get('use_tls', True):
                server.starttls()
            
            server.login(config['username'], config['password'])
            server.sendmail(config['from_email'], config['to_emails'], msg.as_string())
            server.quit()
            
            return True

        except Exception as e:
            logging.error(f"Email alert failed: {e}")
            return False

    def get_alert_history(self, limit=50):
        """Get recent alert history"""
        return self.alert_history[-limit:]

    # ========================================================================
    # EVENT SYSTEM METHODS
    # ========================================================================
    
    def emit_event(self, event_type, data):
        """Emit an event for processing"""
        event = {
            'type': event_type,
            'data': data,
            'timestamp': datetime.now(),
            'id': len(self.event_queue) + 1
        }
        
        self.event_queue.append(event)
        self._process_event_immediately(event)

    def _process_event_immediately(self, event):
        """Process an event immediately"""
        try:
            event_type = event['type']
            data = event['data']
            
            if event_type == 'threat_detected':
                self._handle_threat_detection(data)
            elif event_type == 'network_scan_complete':
                self._handle_network_scan_complete(data)
            elif event_type == 'honeypot_interaction':
                self._handle_honeypot_interaction(data)
            elif event_type == 'firewall_block':
                self._handle_firewall_block(data)
            elif event_type == 'reverse_shell_detected':
                self._handle_reverse_shell_detection(data)

        except Exception as e:
            logging.error(f"Error processing event: {e}")

    def _handle_threat_detection(self, data):
        """Handle threat detection events"""
        threat = {
            'id': len(self.active_threats) + 1,
            'type': data.get('threat_type', 'unknown'),
            'severity': data.get('severity', 'medium'),
            'source_ip': data.get('source_ip'),
            'target': data.get('target'),
            'description': data.get('description', ''),
            'timestamp': datetime.now(),
            'status': 'active'
        }
        
        self.active_threats.append(threat)
        self._update_threat_score(threat['severity'])
        self.metrics['threats_detected'] += 1
        
        # Log to database
        self.log_security_event(
            event_type='threat_detected',
            severity=threat['severity'],
            source_ip=threat['source_ip'],
            target=threat['target'],
            description=threat['description'],
            details=data
        )
        
        # Send alert
        alert_data = {
            'title': f"Threat Detected: {threat['type']}",
            'description': threat['description'],
            'severity': threat['severity'],
            'details': {
                'Source IP': threat['source_ip'],
                'Target': threat['target'],
                'Threat ID': threat['id']
            }
        }
        self.send_alert(alert_data)
        
        logging.warning(f"Threat detected: {threat['type']} from {threat['source_ip']}")

    def _handle_network_scan_complete(self, data):
        """Handle network scan completion"""
        scan_results = data.get('results', {})
        self.save_scan_results('network', scan_results)
        
        # Check for suspicious devices
        devices = scan_results.get('devices', [])
        for device in devices:
            open_ports = device.get('open_ports', [])
            suspicious_ports = [22, 23, 135, 139, 445, 1433, 3389, 5900]
            
            if any(port in suspicious_ports for port in open_ports):
                self.emit_event('threat_detected', {
                    'threat_type': 'suspicious_device',
                    'severity': 'medium',
                    'source_ip': device.get('ip'),
                    'target': 'network',
                    'description': f"Device with suspicious open ports: {open_ports}"
                })

    def _handle_honeypot_interaction(self, data):
        """Handle honeypot interactions"""
        # Already handled in honeypot methods
        pass

    def _handle_firewall_block(self, data):
        """Handle firewall block events"""
        # Already handled in firewall methods
        pass

    def _handle_reverse_shell_detection(self, data):
        """Handle reverse shell detection"""
        connection = data.get('connection', {})
        
        self.emit_event('threat_detected', {
            'threat_type': 'reverse_shell',
            'severity': 'critical',
            'source_ip': connection.get('remote_addr', '').split(':')[0],
            'target': connection.get('process'),
            'description': f"Reverse shell detected: {connection.get('process')} -> {connection.get('remote_addr')}"
        })

    def _update_threat_score(self, severity):
        """Update the overall threat score"""
        severity_scores = {'low': 1, 'medium': 3, 'high': 7, 'critical': 10}
        score_increase = severity_scores.get(severity, 1)
        self.threat_score = min(100, self.threat_score + score_increase)
        
        # Update system status
        if self.threat_score >= 70:
            self.system_status = "critical"
        elif self.threat_score >= 40:
            self.system_status = "elevated"
        elif self.threat_score >= 20:
            self.system_status = "warning"
        else:
            self.system_status = "normal"

    # ========================================================================
    # SYSTEM STATUS METHODS
    # ========================================================================
    
    def get_comprehensive_status(self):
        """Get comprehensive system status"""
        return {
            'timestamp': datetime.now().isoformat(),
            'system_status': self.system_status,
            'threat_score': self.threat_score,
            'network': {
                'info': self.network_info,
                'connected_devices': len(self.connected_devices),
                'devices': self.connected_devices
            },
            'firewall': {
                'active': self.get_firewall_status().get('active', False),
                'blocked_count': len(self.blocked_ips),
                'blocked_ips': list(self.blocked_ips)
            },
            'honeypot': self.get_honeypot_status(),
            'reverse_shell': {
                'monitoring': self.reverse_shell_monitoring,
                'alerts': len(self.reverse_shell_alerts)
            },
            'alerts': {
                'recent': self.get_alert_history(10),
                'total_sent': self.metrics['alerts_sent']
            },
            'threats': {
                'active': len(self.active_threats),
                'total_detected': self.metrics['threats_detected']
            },
            'metrics': self.metrics
        }

# ============================================================================
# INITIALIZE INTEGRATED SYSTEM
# ============================================================================

# Initialize the integrated cyber defense system
cyber_defense = IntegratedCyberDefenseSystem()

# Global state for Flask app
app_state = {
    'scanning': False,
    'logs': []
}

def log_message(message):
    """Add a message to the logs"""
    timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    log_entry = f"[{timestamp}] {message}"
    app_state['logs'].append(log_entry)
    if len(app_state['logs']) > 100:
        app_state['logs'] = app_state['logs'][-100:]
    logging.info(message)

# ============================================================================
# FLASK API ENDPOINTS
# ============================================================================

@app.route('/health', methods=['GET'])
def health_check():
    """Health check endpoint"""
    return jsonify({
        'status': 'healthy',
        'timestamp': datetime.now().isoformat(),
        'version': '3.2.0'
    })

@app.route('/api/status', methods=['GET'])
def get_system_status():
    """Get comprehensive system status"""
    try:
        return jsonify(cyber_defense.get_comprehensive_status())
    except Exception as e:
        logging.error(f"Error getting system status: {e}")
        return jsonify({'error': str(e)}), 500

# Network endpoints
@app.route('/api/network/info', methods=['GET'])
def get_network_info():
    """Get network information"""
    try:
        return jsonify(cyber_defense.get_network_info())
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/network/scan', methods=['POST'])
def scan_network():
    """Scan network for connected devices"""
    try:
        devices = cyber_defense.scan_network()
        return jsonify({'devices': devices, 'status': 'completed'})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/network/devices', methods=['GET'])
def get_connected_devices():
    """Get connected devices"""
    try:
        return jsonify({'devices': cyber_defense.connected_devices})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# Firewall endpoints
@app.route('/api/firewall/status', methods=['GET'])
def get_firewall_status():
    """Get firewall status"""
    try:
        return jsonify(cyber_defense.get_firewall_status())
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/firewall/block', methods=['POST'])
def block_ip():
    """Block an IP address"""
    try:
        data = request.get_json()
        ip = data.get('ip')
        reason = data.get('reason', 'Manual block')
        
        if not ip:
            return jsonify({'error': 'IP address required'}), 400
        
        success = cyber_defense.block_ip(ip, reason)
        return jsonify({'success': success, 'ip': ip})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/firewall/unblock', methods=['POST'])
def unblock_ip():
    """Unblock an IP address"""
    try:
        data = request.get_json()
        ip = data.get('ip')
        
        if not ip:
            return jsonify({'error': 'IP address required'}), 400
        
        success = cyber_defense.unblock_ip(ip)
        return jsonify({'success': success, 'ip': ip})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/firewall/blocked', methods=['GET'])
def get_blocked_ips():
    """Get blocked IP addresses"""
    try:
        return jsonify({'blocked_ips': list(cyber_defense.blocked_ips)})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# Honeypot endpoints
@app.route('/api/honeypot/status', methods=['GET'])
def get_honeypot_status():
    """Get honeypot status"""
    try:
        return jsonify(cyber_defense.get_honeypot_status())
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/honeypot/start', methods=['POST'])
def start_honeypot():
    """Start honeypot"""
    try:
        data = request.get_json()
        ports = data.get('ports', [22, 80, 443])
        
        cyber_defense.start_honeypot(ports)
        return jsonify({'status': 'started', 'ports': ports})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/honeypot/stop', methods=['POST'])
def stop_honeypot():
    """Stop honeypot"""
    try:
        cyber_defense.stop_honeypot()
        return jsonify({'status': 'stopped'})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/honeypot/logs', methods=['GET'])
def get_honeypot_logs():
    """Get honeypot logs"""
    try:
        return jsonify({'logs': cyber_defense.honeypot_logs[-50:]})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# Reverse shell detection endpoints
@app.route('/api/security/reverse-shell/start', methods=['POST'])
def start_reverse_shell_detection():
    """Start reverse shell detection"""
    try:
        success = cyber_defense.start_reverse_shell_detection()
        return jsonify({'status': 'started' if success else 'failed'})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/security/reverse-shell/stop', methods=['POST'])
def stop_reverse_shell_detection():
    """Stop reverse shell detection"""
    try:
        success = cyber_defense.stop_reverse_shell_detection()
        return jsonify({'status': 'stopped' if success else 'failed'})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/security/reverse-shell/alerts', methods=['GET'])
def get_reverse_shell_alerts():
    """Get reverse shell alerts"""
    try:
        return jsonify({'alerts': cyber_defense.get_reverse_shell_alerts()})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# Alert endpoints
@app.route('/api/alerts', methods=['GET'])
def get_alerts():
    """Get alerts"""
    try:
        limit = request.args.get('limit', 50, type=int)
        return jsonify({'alerts': cyber_defense.get_alert_history(limit)})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/alerts/test', methods=['POST'])
def test_alert():
    """Test alert system"""
    try:
        alert_data = {
            'title': 'Test Alert',
            'description': 'This is a test alert from Khetrapal',
            'severity': 'low',
            'details': {'test': True}
        }
        success = cyber_defense.send_alert(alert_data)
        return jsonify({'success': success})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# Settings endpoints
@app.route('/api/settings', methods=['GET'])
def get_settings():
    """Get settings"""
    try:
        return jsonify(cyber_defense.settings)
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/settings', methods=['PUT'])
def update_settings():
    """Update settings"""
    try:
        data = request.get_json()
        for key, value in data.items():
            cyber_defense.set_setting(key, value)
        return jsonify({'success': True})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# Threat endpoints
@app.route('/api/threats/active', methods=['GET'])
def get_active_threats():
    """Get active threats"""
    try:
        return jsonify({
            'threats': cyber_defense.active_threats,
            'count': len(cyber_defense.active_threats),
            'threat_score': cyber_defense.threat_score
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# Logs endpoint
@app.route('/api/logs', methods=['GET'])
def get_logs():
    """Get application logs"""
    try:
        limit = request.args.get('limit', 100, type=int)
        return jsonify({'logs': app_state['logs'][-limit:]})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# ============================================================================
# APPLICATION STARTUP
# ============================================================================

if __name__ == '__main__':
    try:
        # Start reverse shell detection if enabled
        if cyber_defense.get_setting('security.reverse_shell_detection', True):
            cyber_defense.start_reverse_shell_detection()
        
        # Start honeypot if enabled
        if cyber_defense.get_setting('security.honeypot_enabled', True):
            honeypot_ports = cyber_defense.get_setting('security.honeypot_ports', [22, 80, 443])
            cyber_defense.start_honeypot(honeypot_ports)
        
        log_message("Khetrapal v3.2 Cyber Defense Protocol starting...")
        log_message("Database initialized successfully")
        log_message("Reverse shell detection started")
        log_message("Backend server ready")
        
        # Run Flask app
        app.run(host='0.0.0.0', port=5000, debug=False)
        
    except KeyboardInterrupt:
        logging.info("Shutting down Khetrapal...")
        cyber_defense.stop_reverse_shell_detection()
        cyber_defense.stop_honeypot()
    except Exception as e:
        logging.error(f"Application startup failed: {e}")
        sys.exit(1)
