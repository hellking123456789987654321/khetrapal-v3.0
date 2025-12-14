"""
Reverse Shell Detection Module

This module provides functionality to detect potential reverse shell
connections by monitoring network connections and analyzing suspicious
patterns.
"""

import psutil
import threading
import time
import logging
from datetime import datetime


class ReverseShellDetector:
    def __init__(self, integration_manager=None):
        self.monitoring = False
        self.alerts = []
        self.suspicious_connections = []
        self.monitor_thread = None
        self.integration_manager = integration_manager

    def set_integration_manager(self, integration_manager):
        """Set the integration manager for event emission"""
        self.integration_manager = integration_manager

    def start_monitoring(self):
        """Start reverse shell detection monitoring"""
        if self.monitoring:
            return

        self.monitoring = True
        self.monitor_thread = threading.Thread(
            target=self._monitor_connections, daemon=True)
        self.monitor_thread.start()

        logging.info("Reverse shell detection started")

    def stop_monitoring(self):
        """Stop reverse shell detection monitoring"""
        self.monitoring = False
        if self.monitor_thread:
            self.monitor_thread.join(timeout=5)

        logging.info("Reverse shell detection stopped")

    def _monitor_connections(self):
        """Monitor network connections for reverse shell indicators"""
        previous_connections = set()

        while self.monitoring:
            try:
                current_connections = set()

                # Get all network connections
                for conn in psutil.net_connections():
                    if conn.status == psutil.CONN_ESTABLISHED and conn.raddr:
                        conn_tuple = (conn.laddr.ip, conn.laddr.port,
                                      conn.raddr.ip, conn.raddr.port, conn.pid)
                        current_connections.add(conn_tuple)

                        # Check for suspicious patterns
                        if self._is_suspicious_connection(conn):
                            self._log_suspicious_connection(conn)

                # Check for new connections
                new_connections = current_connections - previous_connections
                for conn_tuple in new_connections:
                    self._analyze_new_connection(conn_tuple)

                previous_connections = current_connections
                time.sleep(5)  # Check every 5 seconds

            except (OSError, psutil.Error, AttributeError) as e:
                logging.error("Error in reverse shell monitoring: %s", e)
                time.sleep(10)

    def _is_suspicious_connection(self, conn):
        """Check if connection shows reverse shell indicators"""
        try:
            # Check for connections to suspicious ports
            suspicious_ports = [4444, 4445, 5555, 6666, 7777, 8888, 9999,
                                1337, 31337]
            if conn.raddr.port in suspicious_ports:
                return True

            # Check for outbound connections from system processes to
            # non-standard ports
            if conn.pid and self._is_system_process(conn.pid):
                standard_ports = [80, 443, 53, 25, 110, 143, 993, 995]
                if conn.raddr.port not in standard_ports:
                    return True

            # Check for connections to external IPs from internal processes
            if (self._is_external_connection(conn) and
                    self._is_internal_process(conn.pid)):
                return True

        except (psutil.Error, OSError, AttributeError) as e:
            logging.debug("Error checking suspicious connection: %s", e)

        return False

    def _is_system_process(self, pid):
        """Check if process is a system process"""
        try:
            proc = psutil.Process(pid)
            system_processes = ['svchost.exe', 'services.exe', 'lsass.exe',
                                'winlogon.exe', 'csrss.exe']
            return proc.name().lower() in system_processes
        except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
            return False

    def _is_external_connection(self, conn):
        """Check if connection is to external IP"""
        try:
            import ipaddress
            remote_ip = ipaddress.ip_address(conn.raddr.ip)

            # Check if remote IP is not in private ranges
            private_ranges = [
                ipaddress.ip_network('10.0.0.0/8'),
                ipaddress.ip_network('172.16.0.0/12'),
                ipaddress.ip_network('192.168.0.0/16'),
                ipaddress.ip_network('127.0.0.0/8')
            ]

            for private_range in private_ranges:
                if remote_ip in private_range:
                    return False

            return True
        except (ValueError, OSError):
            return False

    def _is_internal_process(self, pid):
        """Check if process is running from internal/user space"""
        try:
            if not pid:
                return False

            proc = psutil.Process(pid)
            exe_path = proc.exe().lower() if proc.exe() else ""

            # Check for processes running from user directories
            user_indicators = ['appdata', 'temp', 'tmp', 'downloads',
                               'documents']
            return any(indicator in exe_path for indicator in user_indicators)
        except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
            return False

    def _log_suspicious_connection(self, conn):
        """Log suspicious connection"""
        try:
            proc_name = "Unknown"
            proc_exe = "Unknown"

            if conn.pid:
                try:
                    proc = psutil.Process(conn.pid)
                    proc_name = proc.name()
                    proc_exe = proc.exe() if proc.exe() else "Unknown"
                except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
                    pass

            suspicious_conn = {
                'timestamp': datetime.now().isoformat(),
                'local_ip': conn.laddr.ip,
                'local_port': conn.laddr.port,
                'remote_ip': conn.raddr.ip,
                'remote_port': conn.raddr.port,
                'pid': conn.pid,
                'process_name': proc_name,
                'process_exe': proc_exe,
                'reason': 'Suspicious network pattern'
            }

            self.suspicious_connections.append(suspicious_conn)

            # Keep only last 100 connections
            if len(self.suspicious_connections) > 100:
                self.suspicious_connections = (
                    self.suspicious_connections[-100:])

            # Create alert
            alert = {
                'timestamp': datetime.now().isoformat(),
                'type': 'reverse_shell',
                'severity': 'high',
                'title': 'Suspicious Connection Detected',
                'message': ("Process %s connected to %s:%s" %
                            (proc_name, conn.raddr.ip, conn.raddr.port)),
                'details': suspicious_conn
            }

            self.alerts.append(alert)
            
            # Emit reverse shell detection event
            if self.integration_manager:
                self.integration_manager.emit_event(
                    'reverse_shell_detected',
                    {
                        'connection': suspicious_conn,
                        'severity': 'critical',
                        'timestamp': alert['timestamp']
                    },
                    'reverse_shell_detector'
                )

            # Keep only last 50 alerts
            if len(self.alerts) > 50:
                self.alerts = self.alerts[-50:]

            logging.warning("Suspicious connection detected: %s -> %s:%s",
                            proc_name, conn.raddr.ip, conn.raddr.port)

        except (psutil.Error, OSError, AttributeError) as e:
            logging.error("Error logging suspicious connection: %s", e)

    def _analyze_new_connection(self, conn_tuple):
        """Analyze new network connection"""
        try:
            # Check for reverse shell patterns
            if self._check_reverse_shell_pattern(conn_tuple):
                self._create_reverse_shell_alert(conn_tuple)

        except (psutil.Error, OSError, AttributeError) as e:
            logging.debug("Error analyzing new connection: %s", e)

    def _check_reverse_shell_pattern(self, conn_tuple):
        """Check for reverse shell connection patterns"""
        _, _, remote_ip, remote_port, pid = conn_tuple

        # Pattern 1: Outbound connection to suspicious port
        suspicious_ports = [4444, 4445, 5555, 6666, 7777, 8888, 9999,
                            1337, 31337]
        if remote_port in suspicious_ports:
            return True

        # Pattern 2: Connection from system directory to external IP
        if pid:
            try:
                proc = psutil.Process(pid)
                exe_path = proc.exe().lower() if proc.exe() else ""

                system_dirs = ['system32', 'syswow64', 'windows']
                if any(sys_dir in exe_path for sys_dir in system_dirs):
                    if self._is_external_ip(remote_ip):
                        return True
            except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
                pass

        return False

    def _is_external_ip(self, ip):
        """Check if IP is external"""
        try:
            import ipaddress
            ip_addr = ipaddress.ip_address(ip)

            private_ranges = [
                ipaddress.ip_network('10.0.0.0/8'),
                ipaddress.ip_network('172.16.0.0/12'),
                ipaddress.ip_network('192.168.0.0/16'),
                ipaddress.ip_network('127.0.0.0/8')
            ]

            return not any(ip_addr in private_range
                           for private_range in private_ranges)
        except (ValueError, OSError):
            return False

    def _create_reverse_shell_alert(self, conn_tuple):
        """Create reverse shell alert"""
        local_ip, local_port, remote_ip, remote_port, pid = conn_tuple

        try:
            proc_name = "Unknown"
            if pid:
                try:
                    proc = psutil.Process(pid)
                    proc_name = proc.name()
                except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
                    pass

            alert = {
                'timestamp': datetime.now().isoformat(),
                'type': 'reverse_shell',
                'severity': 'critical',
                'title': 'Potential Reverse Shell Detected',
                'message': ("Suspicious outbound connection from %s to %s:%s" %
                            (proc_name, remote_ip, remote_port)),
                'connection': {
                    'local_ip': local_ip,
                    'local_port': local_port,
                    'remote_ip': remote_ip,
                    'remote_port': remote_port,
                    'pid': pid,
                    'process': proc_name
                }
            }

            self.alerts.append(alert)
            logging.critical("POTENTIAL REVERSE SHELL: %s -> %s:%s",
                             proc_name, remote_ip, remote_port)

        except (psutil.Error, OSError, AttributeError) as e:
            logging.error("Error creating reverse shell alert: %s", e)

    def detect(self):
        """Run one-time reverse shell detection"""
        results = {
            'threats': [],
            'warnings': [],
            'suspicious_connections': []
        }

        try:
            # Check current connections
            for conn in psutil.net_connections():
                if conn.status == psutil.CONN_ESTABLISHED and conn.raddr:
                    if self._is_suspicious_connection(conn):
                        threat = {
                            'type': 'suspicious_connection',
                            'description': ("Suspicious connection: %s:%s" %
                                            (conn.raddr.ip, conn.raddr.port)),
                            'severity': 'high',
                            'details': {
                                'remote_ip': conn.raddr.ip,
                                'remote_port': conn.raddr.port,
                                'local_port': conn.laddr.port,
                                'pid': conn.pid
                            }
                        }
                        results['threats'].append(threat)

            # Add recent alerts as threats
            for alert in self.alerts[-5:]:  # Last 5 alerts
                results['threats'].append({
                    'type': 'reverse_shell_alert',
                    'description': alert['message'],
                    'severity': alert['severity'],
                    'timestamp': alert['timestamp']
                })

            # Last 10 suspicious connections
            results['suspicious_connections'] = (
                self.suspicious_connections[-10:])

        except (psutil.Error, OSError, AttributeError) as e:
            logging.error("Error in reverse shell detection: %s", e)
            results['warnings'].append({
                'type': 'detection_error',
                'description': "Detection error: %s" % str(e),
                'severity': 'low'
            })

        return results

    def get_alerts(self):
        """Get recent reverse shell alerts"""
        return self.alerts
