import schedule
import time
import threading
import logging
from datetime import datetime
import json
import os


class SchedulerManager:
    def __init__(self, database_manager=None, network_scanner=None,
                 system_scanner=None, firewall_manager=None, honeypot=None,
                 reverse_shell_detector=None, alert_manager=None):
        self.database_manager = database_manager
        self.network_scanner = network_scanner
        self.system_scanner = system_scanner
        self.firewall_manager = firewall_manager
        self.honeypot = honeypot
        self.reverse_shell_detector = reverse_shell_detector
        self.alert_manager = alert_manager

        self.running = False
        self.scheduler_thread = None

        # Default schedule settings
        self.schedule_config = {
            'network_scan': {
                'enabled': True,
                'interval': 'hourly',  # hourly, daily, weekly
                'time': '00:00'  # for daily/weekly
            },
            'system_scan': {
                'enabled': True,
                'interval': 'daily',
                'time': '02:00'
            },
            'malware_scan': {
                'enabled': True,
                'interval': 'daily',
                'time': '03:00'
            },
            'reverse_shell_monitoring': {
                'enabled': True,
                'interval': 'continuous'
            },
            'honeypot_monitoring': {
                'enabled': True,
                'interval': 'continuous'
            },
            'threat_intel_update': {
                'enabled': True,
                'interval': 'daily',
                'time': '01:00'
            },
            'report_generation': {
                'enabled': True,
                'interval': 'weekly',
                'time': '06:00',
                'day': 'monday'
            },
            'cleanup': {
                'enabled': True,
                'interval': 'weekly',
                'time': '04:00',
                'day': 'sunday'
            }
        }

        self.load_schedule_config()

    def load_schedule_config(self):
        """Load schedule configuration from file"""
        try:
            config_path = os.path.join(
                os.path.dirname(__file__), '..', 'config',
                'schedule_config.json'
            )
            if os.path.exists(config_path):
                with open(config_path, 'r', encoding='utf-8') as f:
                    loaded_config = json.load(f)
                    self.schedule_config.update(loaded_config)
                logging.info("Schedule configuration loaded")
        except (FileNotFoundError, json.JSONDecodeError, PermissionError) as e:
            logging.warning("Could not load schedule config: %s", e)

    def save_schedule_config(self):
        """Save schedule configuration to file"""
        try:
            config_dir = os.path.join(
                os.path.dirname(__file__), '..', 'config'
            )
            os.makedirs(config_dir, exist_ok=True)

            config_path = os.path.join(config_dir, 'schedule_config.json')
            with open(config_path, 'w', encoding='utf-8') as f:
                json.dump(self.schedule_config, f, indent=2)
            logging.info("Schedule configuration saved")
        except (OSError, PermissionError, TypeError) as e:
            logging.error("Could not save schedule config: %s", e)

    def start_scheduler(self):
        """Start the scheduler"""
        if self.running:
            return

        self.running = True
        self._setup_schedules()

        self.scheduler_thread = threading.Thread(
            target=self._run_scheduler, daemon=True
        )
        self.scheduler_thread.start()

        # Start continuous monitoring
        self._start_continuous_monitoring()

        logging.info("Scheduler started")

    def stop_scheduler(self):
        """Stop the scheduler"""
        self.running = False

        # Clear all scheduled jobs
        schedule.clear()

        # Stop continuous monitoring
        self._stop_continuous_monitoring()

        if self.scheduler_thread:
            self.scheduler_thread.join(timeout=5)

        logging.info("Scheduler stopped")

    def _setup_schedules(self):
        """Setup all scheduled tasks"""
        schedule.clear()

        # Network scan
        if self.schedule_config['network_scan']['enabled']:
            interval = self.schedule_config['network_scan']['interval']
            if interval == 'hourly':
                schedule.every().hour.do(self._scheduled_network_scan)
            elif interval == 'daily':
                time_str = self.schedule_config['network_scan']['time']
                schedule.every().day.at(time_str).do(
                    self._scheduled_network_scan
                )
            elif interval == 'weekly':
                time_str = self.schedule_config['network_scan']['time']
                schedule.every().week.at(time_str).do(
                    self._scheduled_network_scan
                )

        # System scan
        if self.schedule_config['system_scan']['enabled']:
            interval = self.schedule_config['system_scan']['interval']
            if interval == 'daily':
                time_str = self.schedule_config['system_scan']['time']
                schedule.every().day.at(time_str).do(
                    self._scheduled_system_scan
                )
            elif interval == 'weekly':
                time_str = self.schedule_config['system_scan']['time']
                schedule.every().week.at(time_str).do(
                    self._scheduled_system_scan
                )

        # Malware scan
        if self.schedule_config['malware_scan']['enabled']:
            interval = self.schedule_config['malware_scan']['interval']
            if interval == 'daily':
                time_str = self.schedule_config['malware_scan']['time']
                schedule.every().day.at(time_str).do(
                    self._scheduled_malware_scan
                )
            elif interval == 'weekly':
                time_str = self.schedule_config['malware_scan']['time']
                schedule.every().week.at(time_str).do(
                    self._scheduled_malware_scan
                )

        # Threat intelligence update
        if self.schedule_config['threat_intel_update']['enabled']:
            time_str = self.schedule_config['threat_intel_update']['time']
            schedule.every().day.at(time_str).do(
                self._scheduled_threat_intel_update
            )

        # Report generation
        if self.schedule_config['report_generation']['enabled']:
            time_str = self.schedule_config['report_generation']['time']
            day = self.schedule_config['report_generation'].get(
                'day', 'monday'
            )
            getattr(schedule.every(), day.lower()).at(time_str).do(
                self._scheduled_report_generation
            )

        # Cleanup
        if self.schedule_config['cleanup']['enabled']:
            time_str = self.schedule_config['cleanup']['time']
            day = self.schedule_config['cleanup'].get('day', 'sunday')
            getattr(schedule.every(), day.lower()).at(time_str).do(
                self._scheduled_cleanup
            )

        logging.info("Scheduled tasks configured")

    def _run_scheduler(self):
        """Run the scheduler loop"""
        while self.running:
            try:
                schedule.run_pending()
                time.sleep(60)  # Check every minute
            except (RuntimeError, AttributeError, OSError) as e:
                logging.error("Scheduler error: %s", e)
                time.sleep(60)

    def _start_continuous_monitoring(self):
        """Start continuous monitoring services"""
        try:
            # Start reverse shell monitoring
            if (self.schedule_config['reverse_shell_monitoring']['enabled'] and
                    self.reverse_shell_detector):
                self.reverse_shell_detector.start_monitoring()
                logging.info("Reverse shell monitoring started")

            # Start honeypot monitoring
            if (self.schedule_config['honeypot_monitoring']['enabled'] and
                    self.honeypot):
                honeypot_config = {
                    'ports': [22, 23, 80, 443, 3389, 5900],
                    'max_connections': 100
                }
                self.honeypot.start_honeypot(honeypot_config)
                logging.info("Honeypot monitoring started")

        except (AttributeError, RuntimeError, OSError) as e:
            logging.error("Error starting continuous monitoring: %s", e)

    def _stop_continuous_monitoring(self):
        """Stop continuous monitoring services"""
        try:
            if self.reverse_shell_detector:
                self.reverse_shell_detector.stop_monitoring()

            if self.honeypot:
                self.honeypot.stop_honeypot()

        except (AttributeError, RuntimeError, OSError) as e:
            logging.error("Error stopping continuous monitoring: %s", e)

    def _scheduled_network_scan(self):
        """Scheduled network scan"""
        try:
            logging.info("Starting scheduled network scan")

            if self.network_scanner:
                # Get network range automatically
                results = self.network_scanner.scan_network()

                # Save results to database
                if self.database_manager and results:
                    scan_data = {
                        'scan_type': 'network',
                        'timestamp': datetime.now().isoformat(),
                        'scheduled': True,
                        'results': results
                    }
                    self.database_manager.save_scan_results(scan_data)

                # Send alert if threats found
                if self.alert_manager and results.get('devices'):
                    threat_count = sum(
                        1 for device in results['devices']
                        if device.get('threats')
                    )
                    if threat_count > 0:
                        self.alert_manager.send_alert({
                            'type': 'scheduled_scan',
                            'title': (
                                'Scheduled Network Scan - Threats Detected'
                            ),
                            'message': (
                                f"Network scan found {threat_count} "
                                f"devices with threats"
                            ),
                            'severity': 'medium',
                            'details': results
                        })

            logging.info("Scheduled network scan completed")

        except (AttributeError, OSError, ConnectionError, TimeoutError) as e:
            logging.error("Scheduled network scan error: %s", e)

    def _scheduled_system_scan(self):
        """Scheduled system scan"""
        try:
            logging.info("Starting scheduled system scan")

            if self.system_scanner:
                results = self.system_scanner.deep_scan()

                # Save results to database
                if self.database_manager and results:
                    scan_data = {
                        'scan_type': 'system',
                        'timestamp': datetime.now().isoformat(),
                        'scheduled': True,
                        'results': results
                    }
                    self.database_manager.save_scan_results(scan_data)

                # Send alert if threats found
                if self.alert_manager and results.get('threats'):
                    threat_count = len(results['threats'])
                    if threat_count > 0:
                        self.alert_manager.send_alert({
                            'type': 'scheduled_scan',
                            'title': (
                                'Scheduled System Scan - Threats Detected'
                            ),
                            'message': (
                                f"System scan found {threat_count} threats"
                            ),
                            'severity': 'high',
                            'details': results
                        })

            logging.info("Scheduled system scan completed")

        except (AttributeError, KeyError, TypeError) as e:
            logging.error("Scheduled system scan error: %s", e)

    def _scheduled_malware_scan(self):
        """Scheduled malware scan"""
        try:
            logging.info("Starting scheduled malware scan")

            if self.network_scanner:
                # Scan all connected devices for malware
                network_results = self.network_scanner.scan_network()

                malware_results = []
                if network_results.get('devices'):
                    for device in network_results['devices']:
                        if device.get('ip'):
                            device_scan = self.network_scanner.malware_scan(
                                device['ip']
                            )
                            if device_scan.get('threats'):
                                malware_results.extend(device_scan['threats'])

                # Save results
                if self.database_manager:
                    scan_data = {
                        'scan_type': 'malware',
                        'timestamp': datetime.now().isoformat(),
                        'scheduled': True,
                        'results': {'threats': malware_results}
                    }
                    self.database_manager.save_scan_results(scan_data)

                # Send alert if malware found
                if self.alert_manager and malware_results:
                    self.alert_manager.send_alert({
                        'type': 'scheduled_scan',
                        'title': 'Scheduled Malware Scan - Malware Detected',
                        'message': (
                            f"Malware scan found {len(malware_results)} "
                            f"threats"
                        ),
                        'severity': 'critical',
                        'details': {'threats': malware_results}
                    })

            logging.info("Scheduled malware scan completed")

        except (AttributeError, KeyError, TypeError, OSError) as e:
            logging.error("Scheduled malware scan error: %s", e)

    def _scheduled_threat_intel_update(self):
        """Scheduled threat intelligence update"""
        try:
            logging.info("Starting scheduled threat intelligence update")

            # Update threat intelligence databases
            # This could include updating ClamAV signatures, YARA rules, etc.

            logging.info("Scheduled threat intelligence update completed")

        except (OSError, ConnectionError, TimeoutError) as e:
            logging.error("Scheduled threat intel update error: %s", e)

    def _scheduled_report_generation(self):
        """Scheduled report generation"""
        try:
            logging.info("Starting scheduled report generation")

            # Generate weekly security report
            # This would call the report generator

            logging.info("Scheduled report generation completed")

        except (OSError, MemoryError, PermissionError) as e:
            logging.error("Scheduled report generation error: %s", e)

    def _scheduled_cleanup(self):
        """Scheduled cleanup"""
        try:
            logging.info("Starting scheduled cleanup")

            # Clean old scan results (keep last 30 days)
            if self.database_manager:
                # Future implementation: cleanup based on cutoff date
                # cutoff_date = datetime.now() - timedelta(days=30)
                # This would call a cleanup method on database manager
                pass

            # Clean old log files
            # Clean temporary files

            logging.info("Scheduled cleanup completed")

        except (OSError, PermissionError, FileNotFoundError) as e:
            logging.error("Scheduled cleanup error: %s", e)

    def update_schedule(self, task_name, config):
        """Update schedule configuration for a task"""
        if task_name in self.schedule_config:
            self.schedule_config[task_name].update(config)
            self.save_schedule_config()

            # Restart scheduler to apply changes
            if self.running:
                self.stop_scheduler()
                self.start_scheduler()

            return True
        return False

    def get_schedule_status(self):
        """Get current schedule status"""
        next_runs = []

        for job in schedule.jobs:
            next_runs.append({
                'job': str(job.job_func),
                'next_run': job.next_run.isoformat() if job.next_run else None,
                'interval': str(job.interval),
                'unit': job.unit
            })

        return {
            'running': self.running,
            'next_runs': next_runs,
            'config': self.schedule_config
        }

    def run_task_now(self, task_name):
        """Run a scheduled task immediately"""
        task_methods = {
            'network_scan': self._scheduled_network_scan,
            'system_scan': self._scheduled_system_scan,
            'malware_scan': self._scheduled_malware_scan,
            'threat_intel_update': self._scheduled_threat_intel_update,
            'report_generation': self._scheduled_report_generation,
            'cleanup': self._scheduled_cleanup
        }

        if task_name in task_methods:
            try:
                logging.info("Running %s manually", task_name)
                task_methods[task_name]()
                return True
            except (AttributeError, RuntimeError, OSError, KeyError) as e:
                logging.error("Error running %s: %s", task_name, e)
                return False

        return False
