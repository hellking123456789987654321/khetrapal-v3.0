"""Main Flask application for Khetrapal v3.2 Cyber Defense Protocol."""
# -*- coding: utf-8 -*-

import logging
import os
import sys
import threading
from datetime import datetime

from flask import Flask, request, jsonify, send_file
from flask_cors import CORS

# Import our modules
from modules.alert_manager import AlertManager
from modules.database_manager import DatabaseManager
from modules.firewall_manager import FirewallManager
from modules.honeypot import HoneypotManager
from modules.integration_manager import IntegratedModuleManager
from modules.network_scanner import NetworkScanner
from modules.report_generator import ReportGenerator
from modules.reverse_shell_detector import ReverseShellDetector
from modules.scheduler import SchedulerManager
from modules.settings_manager import SettingsManager
from modules.system_scanner import SystemScanner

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

# Initialize managers
integration_manager = IntegratedModuleManager()
db_manager = DatabaseManager()
settings_manager = SettingsManager()
network_scanner = NetworkScanner()
system_scanner = SystemScanner()
firewall_manager = FirewallManager()
honeypot_manager = HoneypotManager()
reverse_shell_detector = ReverseShellDetector()
report_generator = ReportGenerator(db_manager)
alert_manager = AlertManager()

# Register all modules with the integration manager
integration_manager.register_module('database_manager', db_manager)
integration_manager.register_module('settings_manager', settings_manager)
integration_manager.register_module('network_scanner', network_scanner)
integration_manager.register_module('system_scanner', system_scanner)
integration_manager.register_module('firewall_manager', firewall_manager)
integration_manager.register_module('honeypot_manager', honeypot_manager)
integration_manager.register_module('reverse_shell_detector', reverse_shell_detector)
integration_manager.register_module('report_generator', report_generator)
integration_manager.register_module('alert_manager', alert_manager)

# Set integration manager for modules that support it
network_scanner.set_integration_manager(integration_manager)
firewall_manager.set_integration_manager(integration_manager)
honeypot_manager.set_integration_manager(integration_manager)
reverse_shell_detector.set_integration_manager(integration_manager)

# Set up event listeners for module integration
def on_network_scan_complete(event):
    """Handle network scan completion"""
    scan_data = event['data']
    # Update database with scan results
    if 'results' in scan_data:
        db_manager.save_scan_results('network', scan_data['results'])
    # Log the completion
    log_message(f"Network scan completed - {len(scan_data.get('results', {}).get('devices', []))} devices found")

def on_threat_detected(event):
    """Handle threat detection"""
    threat_data = event['data']
    # Log the threat
    log_message(f"THREAT DETECTED: {threat_data.get('threat_type', 'Unknown')} - {threat_data.get('description', '')}")
    # Save to database
    db_manager.log_security_event(
        event_type='threat_detected',
        severity=threat_data.get('severity', 'medium'),
        details=threat_data
    )

def on_honeypot_interaction(event):
    """Handle honeypot interactions"""
    interaction_data = event['data']
    # Log the interaction
    log_message(f"Honeypot interaction from {interaction_data.get('source_ip', 'unknown')} on port {interaction_data.get('target_port', 'unknown')}")

def on_firewall_block(event):
    """Handle firewall blocks"""
    block_data = event['data']
    # Log the block
    log_message(f"IP blocked by firewall: {block_data.get('ip', 'unknown')} - Reason: {block_data.get('reason', 'unknown')}")

# Register event listeners
integration_manager.register_event_listener('network_scan_complete', on_network_scan_complete)
integration_manager.register_event_listener('threat_detected', on_threat_detected)
integration_manager.register_event_listener('honeypot_interaction', on_honeypot_interaction)
integration_manager.register_event_listener('firewall_block', on_firewall_block)

# Start integrated event processing
integration_manager.start_event_processing()

scan_scheduler = SchedulerManager(
    database_manager=db_manager,
    network_scanner=network_scanner,
    system_scanner=system_scanner,
    firewall_manager=firewall_manager,
    honeypot=honeypot_manager,
    reverse_shell_detector=reverse_shell_detector,
    alert_manager=alert_manager
)

# Global state
app_state = {
    'scanning': False,
    'automatic_scan': False,
    'scan_progress': 0,
    'current_module': '',
    'logs': [],
    'last_scan_results': None
}


def log_message(message):
    """Add a message to the logs"""
    timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    log_entry = f"[{timestamp}] {message}"
    app_state['logs'].append(log_entry)
    if len(app_state['logs']) > 100:  # Keep only last 100 logs
        app_state['logs'] = app_state['logs'][-100:]
    logging.info(message)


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
        # Get network info
        network_info = network_scanner.get_network_info()
        devices = network_scanner.get_connected_devices()

        # Get firewall status
        firewall_status = firewall_manager.get_status()
        blocked_ips = firewall_manager.get_blocked_ips()

        # Get honeypot status
        honeypot_status = honeypot_manager.get_status()

        # Get recent alerts
        recent_alerts = alert_manager.get_alert_history(limit=10)

        # Aggregate system status
        system_status = {
            'timestamp': datetime.now().isoformat(),
            'network': {
                'info': network_info,
                'connectedDevices': len(
                    devices.get('devices', [])
                    if isinstance(devices, dict) else []
                ),
                'devices': (
                    devices.get('devices', [])
                    if isinstance(devices, dict) else []
                )
            },
            'firewall': {
                'active': (
                    firewall_status.get('active', False)
                    if isinstance(firewall_status, dict) else False
                ),
                'blockedCount': len(
                    blocked_ips if isinstance(blocked_ips, list) else []
                ),
                'blockedIPs': (
                    blocked_ips if isinstance(blocked_ips, list) else []
                )
            },
            'honeypot': {
                'active': (
                    honeypot_status.get('active', False)
                    if isinstance(honeypot_status, dict) else False
                ),
                'connections': (
                    honeypot_status.get('connections', 0)
                    if isinstance(honeypot_status, dict) else 0
                )
            },
            'scanning': {
                'active': False,  # SystemScanner doesn't track running state
                'automatic': False,
                'lastScan': None
            },
            'alerts': {
                'recent': (
                    recent_alerts if isinstance(recent_alerts, list) else []
                ),
                'threatCount': len([
                    a for a in (
                        recent_alerts
                        if isinstance(recent_alerts, list) else []
                    )
                    if isinstance(a, dict) and
                    a.get('severity') in ['high', 'critical']
                ])
            },
            'reverseShell': {
                'active': reverse_shell_detector.monitoring,
                'detections': len(reverse_shell_detector.get_alerts())
            }
        }

        return jsonify(system_status)

    except (AttributeError, KeyError, TypeError, OSError) as e:
        logging.error("Error getting system status: %s", str(e))
        return jsonify({
            'error': 'Failed to get system status',
            'message': str(e)
        }), 500


@app.route('/api/status/integrated', methods=['GET'])
def get_integrated_status():
    """Get integrated system status including threat analysis"""
    try:
        integrated_status = integration_manager.get_system_status()
        threat_timeline = integration_manager.get_threat_timeline(hours=24)
        integration_health = integration_manager.get_integration_health()
        
        return jsonify({
            'system_status': integrated_status,
            'threat_timeline': threat_timeline,
            'integration_health': integration_health,
            'timestamp': datetime.now().isoformat()
        })
        
    except Exception as e:
        logging.error("Error getting integrated status: %s", str(e))
        return jsonify({
            'error': 'Failed to get integrated status',
            'message': str(e)
        }), 500


@app.route('/api/integration/force-correlation', methods=['POST'])
def force_correlation():
    """Force correlation analysis of recent events"""
    try:
        integration_manager.force_correlation_analysis()
        return jsonify({
            'status': 'success',
            'message': 'Correlation analysis completed'
        })
    except Exception as e:
        logging.error("Error in correlation analysis: %s", str(e))
        return jsonify({
            'error': 'Correlation analysis failed',
            'message': str(e)
        }), 500


@app.route('/api/integration/cleanup', methods=['POST'])
def cleanup_old_data():
    """Clean up old integration data"""
    try:
        days = request.json.get('days', 7) if request.is_json else 7
        integration_manager.cleanup_old_data(days)
        return jsonify({
            'status': 'success',
            'message': f'Cleaned up data older than {days} days'
        })
    except Exception as e:
        logging.error("Error cleaning up data: %s", str(e))
        return jsonify({
            'error': 'Cleanup failed',
            'message': str(e)
        }), 500


@app.route('/api/threats/active', methods=['GET'])
def get_active_threats():
    """Get currently active threats"""
    try:
        threats = integration_manager.active_threats
        return jsonify({
            'threats': threats,
            'count': len(threats),
            'threat_score': integration_manager.threat_score
        })
    except Exception as e:
        logging.error("Error getting active threats: %s", str(e))
        return jsonify({
            'error': 'Failed to get active threats',
            'message': str(e)
        }), 500


# Network endpoints
@app.route('/api/network/info', methods=['GET'])
def get_network_info():
    """Get network information"""
    try:
        info = network_scanner.get_network_info()
        return jsonify(info)
    except (AttributeError, OSError, ConnectionError) as e:
        logging.error("Error getting network info: %s", e)
        return jsonify({'error': str(e)}), 500


@app.route('/api/network/scan', methods=['POST'])
def scan_network():
    """Scan network for connected devices"""
    try:
        devices = network_scanner.scan_network()
        return jsonify({'devices': devices})
    except (AttributeError, OSError, ConnectionError, TimeoutError) as e:
        logging.error("Error scanning network: %s", e)
        return jsonify({'error': str(e)}), 500


@app.route('/api/network/devices', methods=['GET'])
def get_connected_devices():
    """Get currently connected devices"""
    try:
        devices = network_scanner.get_connected_devices()
        return jsonify({'devices': devices})
    except (AttributeError, OSError, ConnectionError) as e:
        logging.error("Error getting connected devices: %s", e)
        return jsonify({'error': str(e)}), 500


# Scanning endpoints
@app.route('/api/scan/manual', methods=['POST'])
def start_manual_scan():
    """Start a manual scan"""
    if app_state['scanning']:
        return jsonify({'error': 'Scan already in progress'}), 400

    def run_scan():
        try:
            app_state['scanning'] = True
            app_state['scan_progress'] = 0
            log_message("Starting manual security scan")

            # Run all scan modules
            results = {}

            # System scan
            app_state['current_module'] = 'System Deep Scan'
            app_state['scan_progress'] = 20
            log_message("Running system deep scan...")
            results['system'] = system_scanner.deep_scan()

            # Network malware scan
            app_state['current_module'] = 'Network Malware Scan'
            app_state['scan_progress'] = 40
            log_message("Running network malware scan...")
            results['network'] = network_scanner.malware_scan()

            # Storage scan
            app_state['current_module'] = 'Storage Scan'
            app_state['scan_progress'] = 60
            log_message("Running storage scan...")
            results['storage'] = system_scanner.storage_scan()

            # Reverse shell detection
            app_state['current_module'] = 'Reverse Shell Detection'
            app_state['scan_progress'] = 80
            log_message("Running reverse shell detection...")
            results['reverse_shell'] = reverse_shell_detector.detect()

            app_state['scan_progress'] = 100
            app_state['current_module'] = 'Completed'
            app_state['last_scan_results'] = results

            # Save results to database
            scan_id = db_manager.save_scan_results(results)

            # Generate report
            report_generator.generate_scan_report(scan_id, results)

            # Send alerts if threats found
            total_threats = sum(
                len(module_results.get('threats', []))
                for module_results in results.values()
            )
            if total_threats > 0:
                alert_data = {
                    'title': f'Security Threats Detected: {total_threats}',
                    'message': (
                        f'Found {total_threats} security threats during scan'
                    ),
                    'type': 'security_scan',
                    'severity': 'high' if total_threats > 5 else 'medium',
                    'details': {'scan_results': results}
                }
                alert_manager.send_alert(alert_data)

            log_message(
                f"Manual scan completed. Found {total_threats} threats."
            )

        except (AttributeError, OSError, MemoryError, RuntimeError) as e:
            logging.error("Error during manual scan: %s", e)
            log_message(f"Error during scan: {str(e)}")
        finally:
            app_state['scanning'] = False

    threading.Thread(target=run_scan, daemon=True).start()
    return jsonify({'status': 'started'})


@app.route('/api/scan/automatic', methods=['POST'])
def start_automatic_scan():
    """Start automatic scanning"""
    data = request.get_json()
    interval = data.get('interval', 60)  # minutes

    try:
        # Update scan interval configuration
        scan_scheduler.update_schedule('network_scan', {
            'enabled': True,
            'interval': 'hourly' if interval >= 60 else 'hourly'
        })
        scan_scheduler.start_scheduler()
        app_state['automatic_scan'] = True
        log_message(
            f"Automatic scanning enabled with {interval} minute interval"
        )
        return jsonify({'status': 'started', 'interval': interval})
    except (AttributeError, RuntimeError, OSError) as e:
        logging.error("Error starting automatic scan: %s", e)
        return jsonify({'error': str(e)}), 500


@app.route('/api/scan/stop', methods=['POST'])
def stop_automatic_scan():
    """Stop automatic scanning"""
    try:
        scan_scheduler.stop_scheduler()
        app_state['automatic_scan'] = False
        log_message("Automatic scanning disabled")
        return jsonify({'status': 'stopped'})
    except (AttributeError, RuntimeError, OSError) as e:
        logging.error("Error stopping automatic scan: %s", e)
        return jsonify({'error': str(e)}), 500


@app.route('/api/scan/status', methods=['GET'])
def get_scan_status():
    """Get current scan status"""
    return jsonify({
        'scanning': app_state['scanning'],
        'automatic': app_state['automatic_scan'],
        'progress': app_state['scan_progress'],
        'current_module': app_state['current_module'],
        'logs': app_state['logs'][-10:]  # Last 10 logs
    })


# Firewall endpoints
@app.route('/api/firewall/status', methods=['GET'])
def get_firewall_status():
    """Get firewall status"""
    try:
        status = firewall_manager.get_status()
        return jsonify(status)
    except (AttributeError, OSError, PermissionError) as e:
        logging.error("Error getting firewall status: %s", e)
        return jsonify({'error': str(e)}), 500


@app.route('/api/firewall/block', methods=['POST'])
def block_ip():
    """Block an IP address"""
    data = request.get_json()
    ip = data.get('ip')

    if not ip:
        return jsonify({'error': 'IP address required'}), 400

    try:
        firewall_manager.block_ip(ip)
        log_message(f"Blocked IP address: {ip}")
        return jsonify({'status': 'blocked', 'ip': ip})
    except (AttributeError, OSError, PermissionError, ValueError) as e:
        logging.error("Error blocking IP %s: %s", ip, e)
        return jsonify({'error': str(e)}), 500


@app.route('/api/firewall/unblock', methods=['POST'])
def unblock_ip():
    """Unblock an IP address"""
    data = request.get_json()
    ip = data.get('ip')

    if not ip:
        return jsonify({'error': 'IP address required'}), 400

    try:
        firewall_manager.unblock_ip(ip)
        log_message(f"Unblocked IP address: {ip}")
        return jsonify({'status': 'unblocked', 'ip': ip})
    except (AttributeError, OSError, PermissionError, ValueError) as e:
        logging.error("Error unblocking IP %s: %s", ip, e)
        return jsonify({'error': str(e)}), 500


@app.route('/api/firewall/blocked', methods=['GET'])
def get_blocked_ips():
    """Get list of blocked IP addresses"""
    try:
        ips = firewall_manager.get_blocked_ips()
        return jsonify({'ips': ips})
    except (AttributeError, OSError, PermissionError) as e:
        logging.error("Error getting blocked IPs: %s", e)
        return jsonify({'error': str(e)}), 500


# Honeypot endpoints
@app.route('/api/honeypot/status', methods=['GET'])
def get_honeypot_status():
    """Get honeypot status"""
    try:
        status = honeypot_manager.get_status()
        return jsonify(status)
    except (AttributeError, RuntimeError, OSError) as e:
        logging.error("Error getting honeypot status: %s", e)
        return jsonify({'error': str(e)}), 500


@app.route('/api/honeypot/start', methods=['POST'])
def start_honeypot():
    """Start honeypot"""
    data = request.get_json()
    ports = data.get('ports', [21, 22, 80, 443])

    try:
        honeypot_manager.start(ports)
        log_message(f"Honeypot started on ports: {ports}")
        return jsonify({'status': 'started', 'ports': ports})
    except (AttributeError, OSError, PermissionError, RuntimeError) as e:
        logging.error("Error starting honeypot: %s", e)
        return jsonify({'error': str(e)}), 500


@app.route('/api/honeypot/stop', methods=['POST'])
def stop_honeypot():
    """Stop honeypot"""
    try:
        honeypot_manager.stop()
        log_message("Honeypot stopped")
        return jsonify({'status': 'stopped'})
    except (AttributeError, RuntimeError, OSError) as e:
        logging.error("Error stopping honeypot: %s", e)
        return jsonify({'error': str(e)}), 500


@app.route('/api/honeypot/logs', methods=['GET'])
def get_honeypot_logs():
    """Get honeypot logs"""
    try:
        logs = honeypot_manager.get_logs()
        attackers = honeypot_manager.get_attackers()
        return jsonify({'logs': logs, 'attackers': attackers})
    except (AttributeError, RuntimeError, OSError) as e:
        logging.error("Error getting honeypot logs: %s", e)
        return jsonify({'error': str(e)}), 500


# Report endpoints
@app.route('/api/reports/generate', methods=['POST'])
def generate_report():
    """Generate a security report"""
    data = request.get_json()
    report_type = data.get('type', 'security')  # 'security' or 'quick'

    try:
        # Collect current system data for report
        report_data = {
            'network': (
                network_scanner.scan_network() if network_scanner else {}
            ),
            'system': (
                system_scanner.deep_scan() if system_scanner else {}
            ),
            'threats': {'all_threats': []},  # Would be populated from database
            'firewall': {
                'blocked_ips': (
                    firewall_manager.get_blocked_ips()
                    if firewall_manager else []
                )
            },
            'honeypot': {
                'attacks': (
                    honeypot_manager.get_attackers()
                    if honeypot_manager else []
                )
            }
        }

        if report_type == 'quick':
            report_path = report_generator.generate_quick_report(report_data)
        else:
            report_path = (
                report_generator.generate_security_report(report_data)
            )

        if report_path:
            return jsonify({'report_path': report_path, 'status': 'success'})
        else:
            return jsonify({'error': 'Failed to generate report'}), 500
    except (AttributeError, OSError, MemoryError, PermissionError) as e:
        logging.error("Error generating report: %s", e)
        return jsonify({'error': str(e)}), 500


# Test endpoint to verify basic functionality
@app.route('/api/test', methods=['GET'])
def test_endpoint():
    """Simple test endpoint"""
    return jsonify({'status': 'working', 'message': 'Backend is responding'})


@app.route('/api/reports', methods=['GET'])
def get_reports():
    """Get list of available reports"""
    try:
        # Create reports directory if it doesn't exist
        reports_dir = os.path.join(os.getcwd(), 'reports')
        if not os.path.exists(reports_dir):
            os.makedirs(reports_dir)

        # Get all PDF files in reports directory
        reports = []
        for filename in os.listdir(reports_dir):
            if filename.endswith('.pdf'):
                file_path = os.path.join(reports_dir, filename)
                file_stats = os.stat(file_path)
                reports.append({
                    'filename': filename,
                    'name': (
                        filename.replace('.pdf', '').replace('_', ' ').title()
                    ),
                    'size': file_stats.st_size,
                    'created': datetime.fromtimestamp(
                        file_stats.st_ctime
                    ).isoformat(),
                    'modified': datetime.fromtimestamp(
                        file_stats.st_mtime
                    ).isoformat()
                })

        # Sort by creation date (newest first)
        reports.sort(key=lambda x: x['created'], reverse=True)
        return jsonify({'reports': reports})

    except (OSError, PermissionError, FileNotFoundError) as e:
        logging.error("Error getting reports: %s", e)
        return jsonify({'error': str(e)}), 500


@app.route('/api/reports/download/<filename>', methods=['GET'])
def download_report(filename):
    """Download a specific report"""
    try:
        # Ensure filename is safe and exists
        reports_dir = os.path.join(os.getcwd(), 'reports')
        if not os.path.exists(reports_dir):
            os.makedirs(reports_dir)

        file_path = os.path.join(reports_dir, filename)

        # Security check: ensure file is within reports directory
        abs_file_path = os.path.abspath(file_path)
        abs_reports_dir = os.path.abspath(reports_dir)
        if not abs_file_path.startswith(abs_reports_dir):
            return jsonify({'error': 'Invalid file path'}), 400

        if not os.path.exists(file_path):
            return jsonify({'error': 'Report not found'}), 404

        return send_file(
            file_path,
            as_attachment=True,
            download_name=filename,
            mimetype='application/pdf'
        )
    except (OSError, PermissionError, FileNotFoundError) as e:
        logging.error("Error downloading report: %s", e)
        return jsonify({'error': str(e)}), 500


@app.route('/api/reports/view/<filename>', methods=['GET'])
def view_report(filename):
    """View a specific report in browser"""
    try:
        reports_dir = os.path.join(os.getcwd(), 'reports')
        file_path = os.path.join(reports_dir, filename)

        # Security check
        abs_file_path = os.path.abspath(file_path)
        abs_reports_dir = os.path.abspath(reports_dir)
        if not abs_file_path.startswith(abs_reports_dir):
            return jsonify({'error': 'Invalid file path'}), 400

        if not os.path.exists(file_path):
            return jsonify({'error': 'Report not found'}), 404

        return send_file(
            file_path,
            mimetype='application/pdf'
        )
    except (OSError, PermissionError, FileNotFoundError) as e:
        logging.error("Error viewing report: %s", e)
        return jsonify({'error': str(e)}), 500


# Settings endpoints
@app.route('/api/settings', methods=['GET'])
def get_settings():
    """Get application settings"""
    try:
        settings = settings_manager.get_all_settings()
        return jsonify(settings)
    except (AttributeError, OSError, KeyError) as e:
        logging.error("Error getting settings: %s", e)
        return jsonify({'error': str(e)}), 500


@app.route('/api/settings', methods=['PUT'])
def update_settings():
    """Update application settings"""
    data = request.get_json()

    try:
        # Update settings by iterating through sections
        for section_name, section_data in data.items():
            if isinstance(section_data, dict):
                settings_manager.update_section(section_name, section_data)
            else:
                settings_manager.set_setting(section_name, section_data)
        settings_manager.save_settings()
        log_message("Settings updated")
        return jsonify({'status': 'updated'})
    except (AttributeError, OSError, KeyError, TypeError, ValueError) as e:
        logging.error("Error updating settings: %s", e)
        return jsonify({'error': str(e)}), 500


# Alerts endpoints
@app.route('/api/alerts', methods=['GET'])
def get_alerts():
    """Get recent alerts"""
    try:
        alerts = alert_manager.get_alert_history()
        return jsonify({'alerts': alerts})
    except (AttributeError, OSError, RuntimeError) as e:
        logging.error("Error getting alerts: %s", e)
        return jsonify({'error': str(e)}), 500


@app.route('/api/alerts/test', methods=['POST'])
def test_alert():
    """Test alert system"""
    data = request.get_json()
    alert_type = data.get('type', 'email')

    try:
        alert_manager.test_configuration(alert_type)
        return jsonify({'status': 'sent'})
    except (AttributeError, OSError, ConnectionError, TimeoutError) as e:
        logging.error("Error testing alert: %s", e)
        return jsonify({'error': str(e)}), 500


# Logs endpoints
@app.route('/api/logs', methods=['GET'])
def get_logs():
    """Get application logs"""
    limit = request.args.get('limit', 100, type=int)
    return jsonify({'logs': app_state['logs'][-limit:]})


if __name__ == '__main__':
    log_message("Khetrapal v3.2 Cyber Defense Protocol starting...")

    # Initialize database
    db_manager.initialize()

    # Start background services
    reverse_shell_detector.start_monitoring()

    log_message("Backend server ready")
    app.run(host='0.0.0.0', port=5000, debug=False)
