"""Firewall manager module for handling firewall operations."""

import logging
import os
import subprocess
from datetime import datetime


class FirewallManager:
    """Manages firewall operations and IP blocking."""
    def __init__(self, integration_manager=None):
        self.blocked_ips = set()
        self.rules = []
        self.is_windows = os.name == 'nt'
        self.integration_manager = integration_manager
    
    def set_integration_manager(self, integration_manager):
        """Set the integration manager for event emission"""
        self.integration_manager = integration_manager
    
    def get_status(self):
        """Get current firewall status"""
        try:
            if self.is_windows:
                return self._get_windows_firewall_status()
            else:
                return self._get_linux_firewall_status()
        except (OSError, subprocess.SubprocessError, FileNotFoundError) as e:
            logging.error("Error getting firewall status: %s", e)
            return {
                'active': False,
                'blocked_count': len(self.blocked_ips),
                'rules': [],
                'error': str(e)
            }
    
    def _get_windows_firewall_status(self):
        """Get Windows firewall status"""
        try:
            # Check if Windows Firewall is enabled
            result = subprocess.run(
                ['netsh', 'advfirewall', 'show', 'allprofiles', 'state'],
                capture_output=True,
                text=True,
                check=False
            )
            
            active = 'ON' in result.stdout
            
            return {
                'active': active,
                'blocked_count': len(self.blocked_ips),
                'rules': self.rules,
                'allowedIPs': [],
                'blockedCount': len(self.blocked_ips)
            }
            
        except (OSError, subprocess.SubprocessError, FileNotFoundError) as e:
            logging.error("Error checking Windows firewall: %s", e)
            return {'active': False, 'blocked_count': 0, 'rules': []}
    
    def _get_linux_firewall_status(self):
        """Get Linux firewall status (iptables/ufw)"""
        try:
            # Try ufw first
            result = subprocess.run(
                ['ufw', 'status'],
                capture_output=True,
                text=True,
                check=False
            )
            if result.returncode == 0:
                active = 'Status: active' in result.stdout
                return {
                    'active': active,
                    'blocked_count': len(self.blocked_ips),
                    'rules': self.rules,
                    'allowedIPs': [],
                    'blockedCount': len(self.blocked_ips)
                }
            
            # Fallback to iptables
            result = subprocess.run(
                ['iptables', '-L'],
                capture_output=True,
                text=True,
                check=False
            )
            active = result.returncode == 0
            
            return {
                'active': active,
                'blocked_count': len(self.blocked_ips),
                'rules': self.rules,
                'allowedIPs': [],
                'blockedCount': len(self.blocked_ips)
            }
            
        except (OSError, subprocess.SubprocessError, FileNotFoundError) as e:
            logging.error("Error checking Linux firewall: %s", e)
            return {'active': False, 'blocked_count': 0, 'rules': []}
    
    def block_ip(self, ip_address, reason="Manual block"):
        """Block an IP address"""
        try:
            if ip_address in self.blocked_ips:
                logging.warning("IP %s is already blocked", ip_address)
                return True
            
            if self.is_windows:
                success = self._block_ip_windows(ip_address)
            else:
                success = self._block_ip_linux(ip_address)
            
            if success:
                self.blocked_ips.add(ip_address)
                logging.info("Successfully blocked IP: %s (reason: %s)",
                             ip_address, reason)
                
                # Emit firewall block event
                if self.integration_manager:
                    self.integration_manager.emit_event(
                        'firewall_block',
                        {
                            'ip': ip_address,
                            'reason': reason,
                            'timestamp': datetime.now().isoformat(),
                            'method': 'windows_firewall' if self.is_windows else 'iptables'
                        },
                        'firewall_manager'
                    )
                
                return True
            else:
                logging.error("Failed to block IP: %s", ip_address)
                return False
                
        except (OSError, subprocess.SubprocessError, ValueError) as e:
            logging.error("Error blocking IP %s: %s", ip_address, e)
            return False
    
    def _block_ip_windows(self, ip_address):
        """Block IP address on Windows"""
        try:
            # Create inbound rule
            cmd_in = [
                'netsh', 'advfirewall', 'firewall', 'add', 'rule',
                f'name=Khetrapal_Block_{ip_address}_IN',
                'dir=in', 'action=block',
                f'remoteip={ip_address}'
            ]
            
            # Create outbound rule
            cmd_out = [
                'netsh', 'advfirewall', 'firewall', 'add', 'rule',
                f'name=Khetrapal_Block_{ip_address}_OUT',
                'dir=out', 'action=block',
                f'remoteip={ip_address}'
            ]
            
            result_in = subprocess.run(
                cmd_in, capture_output=True, text=True, check=False
            )
            result_out = subprocess.run(
                cmd_out, capture_output=True, text=True, check=False
            )
            
            return result_in.returncode == 0 and result_out.returncode == 0
            
        except (OSError, subprocess.SubprocessError) as e:
            logging.error("Error creating Windows firewall rule: %s", e)
            return False
    
    def _block_ip_linux(self, ip_address):
        """Block IP address on Linux"""
        try:
            # Try ufw first
            result = subprocess.run(
                ['ufw', 'deny', 'from', ip_address],
                capture_output=True,
                text=True,
                check=False
            )
            if result.returncode == 0:
                return True
            
            # Fallback to iptables
            cmd = ['iptables', '-A', 'INPUT', '-s', ip_address, '-j', 'DROP']
            result = subprocess.run(
                cmd, capture_output=True, text=True, check=False
            )
            
            return result.returncode == 0
            
        except (OSError, subprocess.SubprocessError, FileNotFoundError) as e:
            logging.error("Error creating Linux firewall rule: %s", e)
            return False
    
    def unblock_ip(self, ip_address):
        """Unblock an IP address"""
        try:
            if ip_address not in self.blocked_ips:
                logging.warning("IP %s is not currently blocked", ip_address)
                return True
            
            if self.is_windows:
                success = self._unblock_ip_windows(ip_address)
            else:
                success = self._unblock_ip_linux(ip_address)
            
            if success:
                self.blocked_ips.discard(ip_address)
                logging.info("Successfully unblocked IP: %s", ip_address)
                return True
            else:
                logging.error("Failed to unblock IP: %s", ip_address)
                return False
                
        except (OSError, subprocess.SubprocessError, ValueError) as e:
            logging.error("Error unblocking IP %s: %s", ip_address, e)
            return False
    
    def _unblock_ip_windows(self, ip_address):
        """Unblock IP address on Windows"""
        try:
            # Remove inbound rule
            cmd_in = [
                'netsh', 'advfirewall', 'firewall', 'delete', 'rule',
                f'name=Khetrapal_Block_{ip_address}_IN'
            ]
            
            # Remove outbound rule
            cmd_out = [
                'netsh', 'advfirewall', 'firewall', 'delete', 'rule',
                f'name=Khetrapal_Block_{ip_address}_OUT'
            ]
            
            result_in = subprocess.run(
                cmd_in, capture_output=True, text=True, check=False
            )
            result_out = subprocess.run(
                cmd_out, capture_output=True, text=True, check=False
            )
            
            return result_in.returncode == 0 or result_out.returncode == 0
            
        except (OSError, subprocess.SubprocessError) as e:
            logging.error("Error removing Windows firewall rule: %s", e)
            return False
    
    def _unblock_ip_linux(self, ip_address):
        """Unblock IP address on Linux"""
        try:
            # Try ufw first
            result = subprocess.run(
                ['ufw', 'delete', 'deny', 'from', ip_address],
                capture_output=True,
                text=True,
                check=False
            )
            if result.returncode == 0:
                return True
            
            # Fallback to iptables
            cmd = ['iptables', '-D', 'INPUT', '-s', ip_address, '-j', 'DROP']
            result = subprocess.run(
                cmd, capture_output=True, text=True, check=False
            )
            
            return result.returncode == 0
            
        except (OSError, subprocess.SubprocessError, FileNotFoundError) as e:
            logging.error("Error removing Linux firewall rule: %s", e)
            return False
    
    def get_blocked_ips(self):
        """Get list of currently blocked IPs"""
        blocked_list = []
        for ip in self.blocked_ips:
            blocked_list.append({
                'address': ip,
                'blockedAt': datetime.now().isoformat(),
                'reason': 'Manual block',
                'threatLevel': 'medium'
            })
        return blocked_list
    
    def auto_block_ip(self, ip_address, reason):
        """Automatically block IP with reason"""
        return self.block_ip(ip_address, reason)
