"""
Settings Manager Module

This module provides comprehensive settings management functionality for the
Khetrapal v3.2 cybersecurity application, including configuration loading,
saving, encryption, and validation.
"""

import json
import os
import logging
from datetime import datetime
from cryptography.fernet import Fernet


class SettingsManager:
    def __init__(self):
        self.config_dir = os.path.join(os.path.dirname(__file__), '..',
                                       'config')
        self.settings_file = os.path.join(self.config_dir, 'settings.json')
        self.encrypted_settings_file = os.path.join(self.config_dir,
                                                    'secure_settings.enc')
        self.key_file = os.path.join(self.config_dir, 'settings.key')

        # Ensure config directory exists
        os.makedirs(self.config_dir, exist_ok=True)

        # Default settings
        self.default_settings = {
            'application': {
                'name': 'Khetrapal v3.2',
                'version': '3.2.0',
                'theme': 'dark',
                'language': 'en',
                'auto_start': False,
                'minimize_to_tray': True,
                'show_notifications': True,
                'log_level': 'INFO'
            },
            'scanning': {
                'auto_scan_network': True,
                'scan_interval_hours': 24,
                'deep_scan_enabled': True,
                'malware_scan_enabled': True,
                'scan_on_startup': False,
                'scan_timeout_minutes': 30,
                'max_concurrent_scans': 3,
                'exclude_private_networks': False,
                'scan_network_range': 'auto'
            },
            'security': {
                'firewall_enabled': True,
                'auto_block_threats': True,
                'honeypot_enabled': True,
                'honeypot_ports': [22, 23, 80, 443, 3389, 5900],
                'reverse_shell_detection': True,
                'quarantine_threats': True,
                'auto_update_signatures': True,
                'block_threshold_attempts': 3,
                'unblock_after_hours': 24
            },
            'alerts': {
                'email_enabled': False,
                'teams_enabled': False,
                'whatsapp_enabled': False,
                'alert_severity_threshold': 'medium',
                'daily_report_enabled': True,
                'weekly_report_enabled': True,
                'real_time_alerts': True,
                'sound_alerts': True
            },
            'network': {
                'interface': 'auto',
                'scan_range': '192.168.1.0/24',
                'port_scan_enabled': True,
                'port_scan_range': '1-1000',
                'ping_timeout_seconds': 3,
                'arp_scan_enabled': True,
                'dns_resolution': True
            },
            'database': {
                'encrypt_data': True,
                'backup_enabled': True,
                'backup_interval_days': 7,
                'retention_days': 90,
                'compress_backups': True,
                'auto_cleanup': True
            },
            'performance': {
                'max_cpu_usage_percent': 50,
                'max_memory_usage_percent': 70,
                'thread_pool_size': 10,
                'cache_enabled': True,
                'cache_size_mb': 100,
                'optimize_scans': True
            },
            'ui': {
                'refresh_interval_seconds': 5,
                'chart_animation': True,
                'auto_refresh_dashboard': True,
                'show_system_tray': True,
                'window_position': 'center',
                'window_size': '1200x800',
                'full_screen_mode': False
            }
        }

        # Sensitive settings that should be encrypted
        self.sensitive_keys = [
            'alerts.email_password',
            'alerts.email_username',
            'alerts.teams_webhook_url',
            'alerts.whatsapp_auth_token',
            'alerts.whatsapp_account_sid',
            'database.encryption_key'
        ]

        self.settings = {}
        self.encryption_key = None

        self._initialize_encryption()
        self.load_settings()

    def _initialize_encryption(self):
        """Initialize encryption for sensitive settings"""
        try:
            if os.path.exists(self.key_file):
                # Load existing key
                with open(self.key_file, 'rb') as f:
                    self.encryption_key = f.read()
            else:
                # Generate new key
                self.encryption_key = Fernet.generate_key()
                with open(self.key_file, 'wb') as f:
                    f.write(self.encryption_key)

                # Set file permissions (Windows)
                try:
                    os.chmod(self.key_file, 0o600)
                except (OSError, AttributeError):
                    pass

            self.fernet = Fernet(self.encryption_key)
            logging.info("Settings encryption initialized")

        except (OSError, ValueError, FileNotFoundError) as e:
            logging.error("Failed to initialize encryption: %s", e)
            self.fernet = None

    def load_settings(self):
        """Load settings from files"""
        try:
            # Load regular settings
            if os.path.exists(self.settings_file):
                with open(self.settings_file, 'r', encoding='utf-8') as f:
                    self.settings = json.load(f)
            else:
                self.settings = self.default_settings.copy()

            # Load encrypted settings
            if os.path.exists(self.encrypted_settings_file) and self.fernet:
                try:
                    with open(self.encrypted_settings_file, 'rb') as f:
                        encrypted_data = f.read()

                    decrypted_data = self.fernet.decrypt(encrypted_data)
                    sensitive_settings = json.loads(decrypted_data.decode())

                    # Merge sensitive settings
                    self._merge_sensitive_settings(sensitive_settings)

                except (ValueError, json.JSONDecodeError, OSError) as e:
                    logging.warning("Failed to load encrypted settings: %s", e)

            # Ensure all default keys exist
            self._ensure_default_keys()

            logging.info("Settings loaded successfully")

        except (OSError, PermissionError, json.JSONDecodeError) as e:
            logging.error("Failed to load settings: %s", e)
            self.settings = self.default_settings.copy()

    def save_settings(self):
        """Save settings to files"""
        try:
            # Separate sensitive and regular settings
            regular_settings = {}
            sensitive_settings = {}

            for section, values in self.settings.items():
                regular_settings[section] = {}
                for key, value in values.items():
                    full_key = f"{section}.{key}"
                    if full_key in self.sensitive_keys:
                        if section not in sensitive_settings:
                            sensitive_settings[section] = {}
                        sensitive_settings[section][key] = value
                    else:
                        regular_settings[section][key] = value

            # Save regular settings
            with open(self.settings_file, 'w', encoding='utf-8') as f:
                json.dump(regular_settings, f, indent=2)

            # Save encrypted settings
            if sensitive_settings and self.fernet:
                try:
                    sensitive_json = json.dumps(sensitive_settings).encode()
                    encrypted_data = self.fernet.encrypt(sensitive_json)

                    with open(self.encrypted_settings_file, 'wb') as f:
                        f.write(encrypted_data)
                except (OSError, PermissionError, ValueError) as e:
                    logging.error("Failed to save encrypted settings: %s", e)

            logging.info("Settings saved successfully")
            return True

        except (OSError, PermissionError, ValueError) as e:
            logging.error("Failed to save settings: %s", e)
            return False

    def get_setting(self, key, default=None):
        """Get a setting value using dot notation (e.g.,
        'scanning.auto_scan_network')"""
        try:
            keys = key.split('.')
            value = self.settings

            for k in keys:
                if isinstance(value, dict) and k in value:
                    value = value[k]
                else:
                    return default

            return value

        except (KeyError, AttributeError, TypeError) as e:
            logging.error("Error getting setting '%s': %s", key, e)
            return default

    def set_setting(self, key, value):
        """Set a setting value using dot notation"""
        try:
            keys = key.split('.')
            setting_dict = self.settings

            # Navigate to the parent dictionary
            for k in keys[:-1]:
                if k not in setting_dict:
                    setting_dict[k] = {}
                setting_dict = setting_dict[k]

            # Set the value
            setting_dict[keys[-1]] = value

            logging.info("Setting '%s' updated", key)
            return True

        except (KeyError, AttributeError, TypeError) as e:
            logging.error("Error setting '%s': %s", key, e)
            return False

    def get_section(self, section_name):
        """Get all settings for a section"""
        return self.settings.get(section_name, {})

    def update_section(self, section_name, section_data):
        """Update an entire section"""
        try:
            if section_name in self.settings:
                self.settings[section_name].update(section_data)
            else:
                self.settings[section_name] = section_data

            logging.info("Section '%s' updated", section_name)
            return True

        except (OSError, PermissionError, ValueError, KeyError,
                AttributeError, TypeError) as e:
            logging.error("Error updating section '%s': %s", section_name, e)
            return False

    def reset_to_defaults(self, section=None):
        """Reset settings to defaults"""
        try:
            if section:
                if section in self.default_settings:
                    self.settings[section] = (
                        self.default_settings[section].copy())
                    logging.info("Section '%s' reset to defaults", section)
                else:
                    return False
            else:
                self.settings = self.default_settings.copy()
                logging.info("All settings reset to defaults")

            return True

        except (OSError, PermissionError, ValueError, KeyError,
                AttributeError, TypeError) as e:
            logging.error("Error resetting settings: %s", e)
            return False

    def export_settings(self, file_path, include_sensitive=False):
        """Export settings to file"""
        try:
            export_data = {
                'exported_at': datetime.now().isoformat(),
                'version': self.get_setting('application.version'),
                'settings': {}
            }

            for section, values in self.settings.items():
                export_data['settings'][section] = {}
                for key, value in values.items():
                    full_key = f"{section}.{key}"
                    if (include_sensitive or
                            full_key not in self.sensitive_keys):
                        export_data['settings'][section][key] = value
                    else:
                        export_data['settings'][section][key] = "***HIDDEN***"

            with open(file_path, 'w', encoding='utf-8') as f:
                json.dump(export_data, f, indent=2)

            logging.info("Settings exported to %s", file_path)
            return True

        except (OSError, PermissionError, ValueError, KeyError,
                AttributeError, TypeError) as e:
            logging.error("Error exporting settings: %s", e)
            return False

    def import_settings(self, file_path, overwrite_sensitive=False):
        """Import settings from file"""
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                import_data = json.load(f)

            if 'settings' not in import_data:
                logging.error("Invalid settings file format")
                return False

            imported_settings = import_data['settings']

            for section, values in imported_settings.items():
                if section not in self.settings:
                    self.settings[section] = {}

                for key, value in values.items():
                    full_key = f"{section}.{key}"
                    if (value != "***HIDDEN***" and
                            (overwrite_sensitive or
                             full_key not in self.sensitive_keys)):
                        self.settings[section][key] = value

            logging.info("Settings imported from %s", file_path)
            return True

        except (OSError, PermissionError, ValueError, KeyError,
                AttributeError, TypeError) as e:
            logging.error("Error importing settings: %s", e)
            return False

    def validate_settings(self):
        """Validate current settings"""
        validation_errors = []

        try:
            # Validate scanning intervals
            scan_interval = self.get_setting('scanning.scan_interval_hours',
                                             24)
            if scan_interval < 1 or scan_interval > 168:  # 1 hour to 1 week
                validation_errors.append(
                    "Scan interval must be between 1 and 168 hours"
                )

            # Validate network range
            network_range = self.get_setting(
                'network.scan_range', '192.168.1.0/24'
            )
            if network_range != 'auto':
                try:
                    import ipaddress
                    ipaddress.ip_network(network_range)
                except (ValueError, ipaddress.AddressValueError):
                    validation_errors.append("Invalid network range format")

            # Validate honeypot ports
            honeypot_ports = self.get_setting('security.honeypot_ports', [])
            for port in honeypot_ports:
                if not isinstance(port, int) or port < 1 or port > 65535:
                    validation_errors.append(f"Invalid honeypot port: {port}")

            # Validate performance settings
            max_cpu = self.get_setting('performance.max_cpu_usage_percent', 50)
            if max_cpu < 10 or max_cpu > 100:
                validation_errors.append(
                    "Max CPU usage must be between 10 and 100 percent"
                )

            max_memory = self.get_setting(
                'performance.max_memory_usage_percent', 70
            )
            if max_memory < 10 or max_memory > 100:
                validation_errors.append(
                    "Max memory usage must be between 10 and 100 percent"
                )

            return validation_errors

        except (OSError, PermissionError, ValueError, KeyError,
                AttributeError, TypeError) as e:
            logging.error("Error validating settings: %s", e)
            return [f"Validation error: {str(e)}"]

    def _ensure_default_keys(self):
        """Ensure all default keys exist in settings"""
        def merge_defaults(current, defaults):
            for key, value in defaults.items():
                if key not in current:
                    current[key] = value
                elif (isinstance(value, dict) and
                      isinstance(current[key], dict)):
                    merge_defaults(current[key], value)

        merge_defaults(self.settings, self.default_settings)

    def _merge_sensitive_settings(self, sensitive_settings):
        """Merge sensitive settings into main settings"""
        for section, values in sensitive_settings.items():
            if section not in self.settings:
                self.settings[section] = {}

            for key, value in values.items():
                self.settings[section][key] = value

    def backup_settings(self, backup_dir=None):
        """Create a backup of current settings"""
        try:
            if not backup_dir:
                backup_dir = os.path.join(self.config_dir, 'backups')

            os.makedirs(backup_dir, exist_ok=True)

            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            backup_file = os.path.join(backup_dir,
                                       'settings_backup_%s.json' % timestamp)

            return self.export_settings(backup_file, include_sensitive=False)

        except (OSError, PermissionError, ValueError, KeyError,
                AttributeError, TypeError) as e:
            logging.error("Error backing up settings: %s", e)
            return False

    def get_settings_summary(self):
        """Get a summary of current settings"""
        try:
            summary = {
                'application': {
                    'name': self.get_setting('application.name'),
                    'version': self.get_setting('application.version'),
                    'theme': self.get_setting('application.theme')
                },
                'security_features': {
                    'firewall_enabled': self.get_setting(
                        'security.firewall_enabled'
                    ),
                    'honeypot_enabled': self.get_setting(
                        'security.honeypot_enabled'
                    ),
                    'auto_block_threats': self.get_setting(
                        'security.auto_block_threats'
                    ),
                    'reverse_shell_detection': self.get_setting(
                        'security.reverse_shell_detection'
                    )
                },
                'scanning': {
                    'auto_scan_enabled': self.get_setting(
                        'scanning.auto_scan_network'
                    ),
                    'scan_interval_hours': self.get_setting(
                        'scanning.scan_interval_hours'
                    ),
                    'deep_scan_enabled': self.get_setting(
                        'scanning.deep_scan_enabled'
                    )
                },
                'alerts': {
                    'email_enabled': self.get_setting('alerts.email_enabled'),
                    'teams_enabled': self.get_setting('alerts.teams_enabled'),
                    'whatsapp_enabled': self.get_setting(
                        'alerts.whatsapp_enabled'
                    )
                }
            }

            return summary

        except (OSError, PermissionError, ValueError, KeyError,
                AttributeError, TypeError) as e:
            logging.error("Error getting settings summary: %s", e)
            return {}

    def get_all_settings(self):
        """Get all settings (for API responses)"""
        return self.settings

    def apply_settings_changes(self):
        """Apply settings changes that require restart or reinitialization"""
        try:
            # This method would trigger various system components to reload
            # their settings
            # For now, we'll just save the settings
            return self.save_settings()

        except (OSError, PermissionError, ValueError, KeyError,
                AttributeError, TypeError) as e:
            logging.error("Error applying settings changes: %s", e)
            return False
