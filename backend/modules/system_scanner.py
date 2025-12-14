"""System scanner module for comprehensive system security scanning."""

import psutil
import os
import hashlib
import subprocess
import logging


class SystemScanner:
    def __init__(self):
        self.scanning = False
        self.scan_results = {}

    def deep_scan(self):
        """Perform deep system scan"""
        results = {
            'threats': [],
            'warnings': [],
            'clean_files': 0,
            'scanned_files': 0,
            'processes_checked': 0,
            'suspicious_processes': []
        }

        try:
            logging.info("Starting system deep scan")

            # Scan running processes
            results.update(self._scan_processes())

            # Scan critical system files
            results.update(self._scan_system_files())

            # Check for suspicious network connections
            results.update(self._scan_network_connections())

            # Scan startup programs
            results.update(self._scan_startup_programs())

            threat_count = len(results['threats'])
            warning_count = len(results['warnings'])
            logging.info(
                "System scan completed. Found %d threats, %d warnings",
                threat_count, warning_count
            )

        except (OSError, PermissionError, psutil.Error) as e:
            logging.error("Error during system deep scan: %s", e)
            results['threats'].append({
                'type': 'scan_error',
                'description': f"Scan error: {str(e)}",
                'severity': 'low'
            })

        return results

    def _scan_processes(self):
        """Scan running processes for suspicious activity"""
        results = {'suspicious_processes': [], 'processes_checked': 0}

        try:
            process_attrs = ['pid', 'name', 'exe', 'cmdline']
            for proc in psutil.process_iter(process_attrs):
                try:
                    results['processes_checked'] += 1

                    # Check for suspicious process names
                    if self._is_suspicious_process(proc.info):
                        results['suspicious_processes'].append({
                            'pid': proc.info['pid'],
                            'name': proc.info['name'],
                            'exe': proc.info['exe'],
                            'reason': 'Suspicious process name'
                        })

                    # Check for processes with suspicious network connections
                    if self._has_suspicious_connections(proc.info):
                        results['suspicious_processes'].append({
                            'pid': proc.info['pid'],
                            'name': proc.info['name'],
                            'exe': proc.info['exe'],
                            'reason': 'Suspicious network activity'
                        })

                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue

        except (OSError, psutil.Error) as e:
            logging.error("Error scanning processes: %s", e)

        return results

    def _is_suspicious_process(self, proc_info):
        """Check if process name is suspicious"""
        suspicious_names = [
            'keylogger', 'backdoor', 'trojan', 'virus', 'malware',
            'stealer', 'crypter', 'inject', 'hack', 'crack'
        ]

        name = proc_info.get('name', '').lower()
        exe = proc_info.get('exe', '').lower() if proc_info.get('exe') else ''

        return any(sus in name or sus in exe for sus in suspicious_names)

    def _has_suspicious_connections(self, proc_info):
        """Check if process has suspicious network connections"""
        try:
            # Get process PID and check its connections directly
            pid = proc_info.get('pid')
            if not pid:
                return False
            
            proc = psutil.Process(pid)
            connections = proc.connections()
            
            if not connections:
                return False

            # Check for connections to suspicious ports
            suspicious_ports = [
                4444, 4445, 5555, 6666, 7777, 8888, 9999, 1337, 31337
            ]

            for conn in connections:
                if hasattr(conn, 'raddr') and conn.raddr:
                    if conn.raddr.port in suspicious_ports:
                        return True

        except (psutil.Error, AttributeError):
            pass

        return False

    def _scan_system_files(self):
        """Scan critical system files"""
        results = {'scanned_files': 0, 'clean_files': 0}

        try:
            # Define critical directories to scan
            if os.name == 'nt':  # Windows
                critical_dirs = [
                    os.path.expandvars('%USERPROFILE%\\Desktop'),
                    os.path.expandvars('%USERPROFILE%\\Downloads'),
                    os.path.expandvars('%USERPROFILE%\\Documents'),
                    os.path.expandvars('%TEMP%'),
                    'C:\\Windows\\System32',
                    'C:\\Windows\\Temp'
                ]
            else:  # Linux/Mac
                critical_dirs = [
                    '/tmp',
                    '/var/tmp',
                    os.path.expanduser('~/Downloads'),
                    os.path.expanduser('~/Desktop'),
                    '/usr/bin',
                    '/usr/local/bin'
                ]

            for directory in critical_dirs:
                if os.path.exists(directory):
                    self._scan_directory(directory, results)

        except (OSError, PermissionError) as e:
            logging.error("Error scanning system files: %s", e)

        return results

    def _scan_directory(self, directory, results, max_files=1000):
        """Scan files in a directory"""
        try:
            file_count = 0
            for root, dirs, files in os.walk(directory):
                # Suppress unused variable warning - dirs is needed for os.walk
                _ = dirs
                for file in files:
                    if file_count >= max_files:
                        break

                    file_path = os.path.join(root, file)

                    try:
                        if self._scan_file(file_path):
                            results['clean_files'] += 1
                        results['scanned_files'] += 1
                        file_count += 1

                    except (OSError, PermissionError, IOError, ValueError):
                        continue

                if file_count >= max_files:
                    break

        except (OSError, PermissionError, IOError, ValueError) as e:
            logging.error("Error scanning directory %s: %s", directory, e)

    def _scan_file(self, file_path):
        """Scan individual file for threats"""
        try:
            # Check file extension
            if self._is_suspicious_extension(file_path):
                return False

            # Check file size (skip very large files)
            if os.path.getsize(file_path) > 100 * 1024 * 1024:  # 100MB
                return True

            # Basic hash check (would normally check against threat database)
            file_hash = self._get_file_hash(file_path)
            if self._is_known_threat_hash(file_hash):
                return False

            return True

        except (OSError, PermissionError, IOError, ValueError):
            return True

    def _is_suspicious_extension(self, file_path):
        """Check if file extension is suspicious"""
        suspicious_extensions = [
            '.exe', '.scr', '.bat', '.cmd', '.com', '.pif', '.vbs', '.js',
            '.jar', '.ps1', '.ps2', '.wsh', '.wsf', '.msi'
        ]

        _, ext = os.path.splitext(file_path.lower())
        return ext in suspicious_extensions

    def _get_file_hash(self, file_path):
        """Get SHA256 hash of file"""
        try:
            hash_sha256 = hashlib.sha256()
            with open(file_path, "rb") as f:
                # Read in chunks to handle large files
                for chunk in iter(lambda: f.read(4096), b""):
                    hash_sha256.update(chunk)
            return hash_sha256.hexdigest()
        except (OSError, PermissionError, IOError, ValueError):
            return None

    def _is_known_threat_hash(self, file_hash):
        """Check if hash is in threat database"""
        # This would normally check against a real threat database
        # For demo purposes, return False
        known_threats = [
            # Example malware hashes (these are fake for demo)
            '44d88612fea8a8f36de82e1278abb02f',
            '5d41402abc4b2a76b9719d911017c592'
        ]
        return file_hash in known_threats

    def _scan_network_connections(self):
        """Scan for suspicious network connections"""
        results = {'warnings': []}

        try:
            connections = psutil.net_connections()

            for conn in connections:
                if conn.status == psutil.CONN_ESTABLISHED and conn.raddr:
                    # Check for connections to suspicious IPs or ports
                    if self._is_suspicious_connection(conn):
                        desc = (f"Suspicious connection to "
                                f"{conn.raddr.ip}:{conn.raddr.port}")
                        results['warnings'].append({
                            'type': 'network_connection',
                            'description': desc,
                            'severity': 'medium'
                        })

        except (OSError, PermissionError, IOError, ValueError) as e:
            logging.error("Error scanning network connections: %s", e)

        return results

    def _is_suspicious_connection(self, conn):
        """Check if network connection is suspicious"""
        # Check for connections to known bad ports
        suspicious_ports = [
            4444, 4445, 5555, 6666, 7777, 8888, 9999, 1337, 31337
        ]

        if conn.raddr.port in suspicious_ports:
            return True

        # Check for connections to private IP ranges from outside
        if self._is_external_to_private_connection(conn):
            return True

        return False

    def _is_external_to_private_connection(self, conn):
        """Check if connection is from external to private IP"""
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

        except (OSError, PermissionError, IOError, ValueError):
            return False

    def _scan_startup_programs(self):
        """Scan startup programs for suspicious entries"""
        results = {'warnings': []}

        try:
            if os.name == 'nt':  # Windows
                import winreg

                # Check common startup registry keys
                startup_keys = [
                    (winreg.HKEY_CURRENT_USER,
                     "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run"),
                    (winreg.HKEY_LOCAL_MACHINE,
                     "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run"),
                    (winreg.HKEY_CURRENT_USER,
                     "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce"),
                    (winreg.HKEY_LOCAL_MACHINE,
                     "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce")
                ]

                for hkey, subkey in startup_keys:
                    try:
                        key = winreg.OpenKey(hkey, subkey)
                        for i in range(winreg.QueryInfoKey(key)[1]):
                            name, value, _ = winreg.EnumValue(key, i)
                            if self._is_suspicious_startup_entry(name, value):
                                desc = (f"Suspicious startup entry: "
                                        f"{name} -> {value}")
                                results['warnings'].append({
                                    'type': 'startup_program',
                                    'description': desc,
                                    'severity': 'medium'
                                })
                        winreg.CloseKey(key)
                    except (OSError, PermissionError, IOError, ValueError):
                        continue

        except (OSError, PermissionError, IOError, ValueError) as e:
            logging.error("Error scanning startup programs: %s", e)

        return results

    def _is_suspicious_startup_entry(self, name, value):
        """Check if startup entry is suspicious"""
        # Suppress unused argument warning - name may be used for future checks
        _ = name
        suspicious_indicators = [
            'temp', 'tmp', 'appdata', 'roaming', 'local',
            'system32', 'syswow64', 'programdata'
        ]

        value_lower = value.lower()
        return any(indicator in value_lower
                   for indicator in suspicious_indicators)

    def storage_scan(self):
        """Scan storage devices and network shares"""
        results = {
            'threats': [],
            'warnings': [],
            'scanned_drives': [],
            'network_shares': []
        }

        try:
            # Scan local drives
            for drive in psutil.disk_partitions():
                try:
                    if 'fixed' in drive.opts or 'removable' in drive.opts:
                        drive_info = {
                            'device': drive.device,
                            'mountpoint': drive.mountpoint,
                            'fstype': drive.fstype,
                            'threats_found': 0
                        }

                        # Quick scan of root directory
                        self._quick_scan_drive(drive.mountpoint, drive_info)
                        results['scanned_drives'].append(drive_info)

                except (OSError, PermissionError, IOError, ValueError):
                    continue

            # Scan for network shares (Windows)
            if os.name == 'nt':
                results['network_shares'] = self._scan_network_shares()

        except (OSError, PermissionError, IOError, ValueError) as e:
            logging.error("Error during storage scan: %s", e)
            results['threats'].append({
                'type': 'scan_error',
                'description': f"Storage scan error: {str(e)}",
                'severity': 'low'
            })

        return results

    def _quick_scan_drive(self, mountpoint, drive_info):
        """Quick scan of drive root directory"""
        try:
            file_count = 0
            for item in os.listdir(mountpoint):
                if file_count >= 50:  # Limit for quick scan
                    break

                item_path = os.path.join(mountpoint, item)
                if os.path.isfile(item_path):
                    if self._is_suspicious_extension(item_path):
                        drive_info['threats_found'] += 1
                    file_count += 1

        except (OSError, PermissionError, IOError, ValueError):
            pass

    def _scan_network_shares(self):
        """Scan for accessible network shares"""
        shares = []

        try:
            if os.name == 'nt':
                # Use net view command to find network shares
                result = subprocess.run(
                    ['net', 'view'],
                    capture_output=True,
                    text=True,
                    check=False
                )
                if result.returncode == 0:
                    lines = result.stdout.split('\n')
                    for line in lines:
                        if line.startswith('\\\\'):
                            computer_name = line.split()[0]
                            shares.append({
                                'computer': computer_name,
                                'accessible': True,
                                'scanned': False
                            })

        except (OSError, PermissionError, IOError, ValueError) as e:
            logging.error("Error scanning network shares: %s", e)

        return shares
