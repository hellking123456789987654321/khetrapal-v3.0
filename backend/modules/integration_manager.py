"""
Integrated Module Manager for Khetrapal v3.2

This module provides centralized coordination and communication between all
cybersecurity modules, ensuring they work together seamlessly.
"""

import logging
import threading
import time
from datetime import datetime, timedelta
from typing import Dict, List, Any, Optional, Callable


class IntegratedModuleManager:
    """
    Central coordinator for all cybersecurity modules.
    Manages inter-module communication, event propagation, and orchestrated responses.
    """

    def __init__(self):
        # Module instances
        self.modules = {}
        self.settings_manager = None
        self.alert_manager = None
        self.database_manager = None
        
        # Event system
        self.event_listeners = {}
        self.event_queue = []
        self.event_processor_running = False
        self.event_thread = None
        
        # Integration state
        self.threat_score = 0
        self.system_status = "normal"
        self.active_threats = []
        self.blocked_ips = set()
        self.honeypot_interactions = []
        
        # Cross-module correlation
        self.correlation_rules = []
        self.incident_timeline = []
        
        # Performance metrics
        self.metrics = {
            'events_processed': 0,
            'threats_detected': 0,
            'alerts_sent': 0,
            'false_positives': 0,
            'response_time_avg': 0
        }
        
        logging.info("Integrated Module Manager initialized")

    def register_module(self, module_name: str, module_instance: Any):
        """Register a module with the integrated manager"""
        self.modules[module_name] = module_instance
        logging.info(f"Module registered: {module_name}")
        
        # Set up special references for core modules
        if module_name == 'settings_manager':
            self.settings_manager = module_instance
        elif module_name == 'alert_manager':
            self.alert_manager = module_instance
        elif module_name == 'database_manager':
            self.database_manager = module_instance

    def register_event_listener(self, event_type: str, callback: Callable):
        """Register a callback for specific event types"""
        if event_type not in self.event_listeners:
            self.event_listeners[event_type] = []
        self.event_listeners[event_type].append(callback)

    def emit_event(self, event_type: str, data: Dict[str, Any], source_module: str = None):
        """Emit an event to be processed by the event system"""
        event = {
            'type': event_type,
            'data': data,
            'source': source_module,
            'timestamp': datetime.now(),
            'id': len(self.event_queue) + 1
        }
        
        self.event_queue.append(event)
        logging.debug(f"Event emitted: {event_type} from {source_module}")

    def start_event_processing(self):
        """Start the event processing thread"""
        if not self.event_processor_running:
            self.event_processor_running = True
            self.event_thread = threading.Thread(target=self._process_events, daemon=True)
            self.event_thread.start()
            logging.info("Event processing started")

    def stop_event_processing(self):
        """Stop the event processing thread"""
        self.event_processor_running = False
        if self.event_thread:
            self.event_thread.join(timeout=5)
        logging.info("Event processing stopped")

    def _process_events(self):
        """Process events from the queue"""
        while self.event_processor_running:
            if self.event_queue:
                event = self.event_queue.pop(0)
                self._handle_event(event)
                self.metrics['events_processed'] += 1
            else:
                time.sleep(0.1)

    def _handle_event(self, event: Dict[str, Any]):
        """Handle a single event"""
        try:
            event_type = event['type']
            
            # Call registered listeners
            if event_type in self.event_listeners:
                for callback in self.event_listeners[event_type]:
                    try:
                        callback(event)
                    except Exception as e:
                        logging.error(f"Error in event callback: {e}")
            
            # Built-in event handlers
            self._handle_built_in_events(event)
            
        except Exception as e:
            logging.error(f"Error processing event: {e}")

    def _handle_built_in_events(self, event: Dict[str, Any]):
        """Handle built-in events for cross-module integration"""
        event_type = event['type']
        data = event['data']
        source = event['source']
        
        if event_type == 'threat_detected':
            self._handle_threat_detection(data, source)
        elif event_type == 'network_scan_complete':
            self._handle_network_scan_complete(data, source)
        elif event_type == 'honeypot_interaction':
            self._handle_honeypot_interaction(data, source)
        elif event_type == 'firewall_block':
            self._handle_firewall_block(data, source)
        elif event_type == 'system_scan_complete':
            self._handle_system_scan_complete(data, source)
        elif event_type == 'reverse_shell_detected':
            self._handle_reverse_shell_detection(data, source)

    def _handle_threat_detection(self, data: Dict[str, Any], source: str):
        """Handle threat detection events"""
        threat = {
            'id': len(self.active_threats) + 1,
            'type': data.get('threat_type', 'unknown'),
            'severity': data.get('severity', 'medium'),
            'source_ip': data.get('source_ip'),
            'target': data.get('target'),
            'description': data.get('description', ''),
            'detected_by': source,
            'timestamp': datetime.now(),
            'status': 'active'
        }
        
        self.active_threats.append(threat)
        self._update_threat_score(threat['severity'])
        
        # Auto-response based on severity and settings
        if self.settings_manager:
            auto_block = self.settings_manager.get_setting('security.auto_block_threats', True)
            if auto_block and threat['severity'] in ['high', 'critical']:
                self._auto_block_threat(threat)
        
        # Send alert
        if self.alert_manager:
            alert_data = {
                'title': f"Threat Detected: {threat['type']}",
                'description': threat['description'],
                'severity': threat['severity'],
                'details': {
                    'Source IP': threat['source_ip'],
                    'Target': threat['target'],
                    'Detected By': source,
                    'Threat ID': threat['id']
                }
            }
            self.alert_manager.send_alert(alert_data)
            self.metrics['alerts_sent'] += 1
        
        self.metrics['threats_detected'] += 1
        logging.warning(f"Threat detected: {threat['type']} from {threat['source_ip']}")

    def _handle_network_scan_complete(self, data: Dict[str, Any], source: str):
        """Handle network scan completion"""
        scan_results = data.get('results', {})
        
        # Analyze results for threats
        suspicious_devices = []
        for device in scan_results.get('devices', []):
            # Check for suspicious ports or services
            open_ports = device.get('open_ports', [])
            suspicious_ports = [22, 23, 135, 139, 445, 1433, 3389, 5900]
            
            if any(port in suspicious_ports for port in open_ports):
                suspicious_devices.append(device)
        
        if suspicious_devices:
            self.emit_event('suspicious_devices_found', {
                'devices': suspicious_devices,
                'scan_id': data.get('scan_id')
            }, 'integrated_manager')
        
        # Update honeypot configuration based on scan
        if 'honeypot_manager' in self.modules:
            honeypot = self.modules['honeypot_manager']
            # Add ports found during scan to honeypot
            all_ports = set()
            for device in scan_results.get('devices', []):
                all_ports.update(device.get('open_ports', []))
            
            # Configure honeypot with commonly found but suspicious ports
            honeypot_ports = list(all_ports.intersection({21, 22, 23, 25, 53, 80, 110, 143}))
            if honeypot_ports:
                try:
                    honeypot.update_ports(honeypot_ports[:5])  # Limit to 5 ports
                except Exception as e:
                    logging.error(f"Error updating honeypot ports: {e}")

    def _handle_honeypot_interaction(self, data: Dict[str, Any], source: str):
        """Handle honeypot interactions"""
        interaction = {
            'timestamp': datetime.now(),
            'source_ip': data.get('source_ip'),
            'target_port': data.get('target_port'),
            'data': data.get('data', ''),
            'connection_type': data.get('connection_type', 'unknown')
        }
        
        self.honeypot_interactions.append(interaction)
        
        # Auto-block the IP if configured
        if self.settings_manager:
            auto_block = self.settings_manager.get_setting('security.auto_block_threats', True)
            if auto_block and 'firewall_manager' in self.modules:
                try:
                    firewall = self.modules['firewall_manager']
                    firewall.block_ip(interaction['source_ip'])
                    self.blocked_ips.add(interaction['source_ip'])
                    
                    self.emit_event('firewall_block', {
                        'ip': interaction['source_ip'],
                        'reason': 'honeypot_interaction',
                        'port': interaction['target_port']
                    }, 'integrated_manager')
                    
                except Exception as e:
                    logging.error(f"Error blocking IP from honeypot: {e}")
        
        # Trigger threat detection
        self.emit_event('threat_detected', {
            'threat_type': 'honeypot_interaction',
            'severity': 'high',
            'source_ip': interaction['source_ip'],
            'target': f"Port {interaction['target_port']}",
            'description': f"Unauthorized access attempt to honeypot port {interaction['target_port']}"
        }, 'integrated_manager')

    def _handle_firewall_block(self, data: Dict[str, Any], source: str):
        """Handle firewall block events"""
        blocked_ip = data.get('ip')
        reason = data.get('reason', 'manual_block')
        
        if blocked_ip:
            self.blocked_ips.add(blocked_ip)
            
            # Log the incident
            incident = {
                'timestamp': datetime.now(),
                'type': 'firewall_block',
                'details': {
                    'blocked_ip': blocked_ip,
                    'reason': reason,
                    'blocked_by': source
                }
            }
            self.incident_timeline.append(incident)
            
            logging.info(f"IP blocked by firewall: {blocked_ip} (reason: {reason})")

    def _handle_system_scan_complete(self, data: Dict[str, Any], source: str):
        """Handle system scan completion"""
        scan_results = data.get('results', {})
        
        # Check for system vulnerabilities
        vulnerabilities = scan_results.get('vulnerabilities', [])
        if vulnerabilities:
            for vuln in vulnerabilities:
                if vuln.get('severity') in ['high', 'critical']:
                    self.emit_event('threat_detected', {
                        'threat_type': 'system_vulnerability',
                        'severity': vuln.get('severity', 'medium'),
                        'source_ip': 'localhost',
                        'target': vuln.get('component', 'system'),
                        'description': vuln.get('description', 'System vulnerability detected')
                    }, 'integrated_manager')

    def _handle_reverse_shell_detection(self, data: Dict[str, Any], source: str):
        """Handle reverse shell detection"""
        connection = data.get('connection', {})
        
        # This is a critical threat - immediate action required
        self.emit_event('threat_detected', {
            'threat_type': 'reverse_shell',
            'severity': 'critical',
            'source_ip': connection.get('remote_ip'),
            'target': connection.get('local_process'),
            'description': f"Reverse shell detected: {connection.get('local_process')} -> {connection.get('remote_ip')}"
        }, 'integrated_manager')
        
        # Immediate firewall block
        if 'firewall_manager' in self.modules and connection.get('remote_ip'):
            try:
                firewall = self.modules['firewall_manager']
                firewall.block_ip(connection.get('remote_ip'))
                logging.critical(f"IMMEDIATE BLOCK: Reverse shell IP {connection.get('remote_ip')}")
            except Exception as e:
                logging.error(f"Error blocking reverse shell IP: {e}")

    def _auto_block_threat(self, threat: Dict[str, Any]):
        """Automatically block a threat source"""
        if threat.get('source_ip') and 'firewall_manager' in self.modules:
            try:
                firewall = self.modules['firewall_manager']
                firewall.block_ip(threat['source_ip'])
                self.blocked_ips.add(threat['source_ip'])
                
                logging.info(f"Auto-blocked threat source: {threat['source_ip']}")
                
                # Emit block event
                self.emit_event('firewall_block', {
                    'ip': threat['source_ip'],
                    'reason': f"auto_block_{threat['type']}",
                    'threat_id': threat.get('id')
                }, 'integrated_manager')
                
            except Exception as e:
                logging.error(f"Error auto-blocking threat: {e}")

    def _update_threat_score(self, severity: str):
        """Update the overall threat score"""
        severity_scores = {
            'low': 1,
            'medium': 3,
            'high': 7,
            'critical': 10
        }
        
        score_increase = severity_scores.get(severity, 1)
        self.threat_score = min(100, self.threat_score + score_increase)
        
        # Update system status based on threat score
        if self.threat_score >= 70:
            self.system_status = "critical"
        elif self.threat_score >= 40:
            self.system_status = "elevated"
        elif self.threat_score >= 20:
            self.system_status = "warning"
        else:
            self.system_status = "normal"

    def get_system_status(self) -> Dict[str, Any]:
        """Get comprehensive system status"""
        return {
            'threat_score': self.threat_score,
            'system_status': self.system_status,
            'active_threats': len(self.active_threats),
            'blocked_ips': len(self.blocked_ips),
            'honeypot_interactions': len(self.honeypot_interactions),
            'modules_registered': len(self.modules),
            'metrics': self.metrics,
            'last_updated': datetime.now().isoformat()
        }

    def get_threat_timeline(self, hours: int = 24) -> List[Dict[str, Any]]:
        """Get threat timeline for the specified hours"""
        cutoff_time = datetime.now() - timedelta(hours=hours)
        
        recent_threats = [
            threat for threat in self.active_threats
            if threat['timestamp'] > cutoff_time
        ]
        
        recent_incidents = [
            incident for incident in self.incident_timeline
            if incident['timestamp'] > cutoff_time
        ]
        
        # Combine and sort by timestamp
        timeline = recent_threats + recent_incidents
        timeline.sort(key=lambda x: x['timestamp'], reverse=True)
        
        return timeline

    def force_correlation_analysis(self):
        """Force a correlation analysis of recent events"""
        try:
            # Analyze patterns in blocked IPs
            if len(self.blocked_ips) > 3:
                # Check if IPs are from same subnet
                ip_groups = {}
                for ip in self.blocked_ips:
                    if '.' in ip:
                        subnet = '.'.join(ip.split('.')[:3])
                        if subnet not in ip_groups:
                            ip_groups[subnet] = []
                        ip_groups[subnet].append(ip)
                
                # Alert on multiple IPs from same subnet
                for subnet, ips in ip_groups.items():
                    if len(ips) >= 3:
                        if self.alert_manager:
                            self.alert_manager.send_alert({
                                'title': 'Coordinated Attack Detected',
                                'description': f'Multiple IPs from subnet {subnet}.x blocked',
                                'severity': 'high',
                                'details': {
                                    'Subnet': f'{subnet}.x',
                                    'Blocked IPs': ', '.join(ips),
                                    'Count': len(ips)
                                }
                            })
            
            # Analyze honeypot interaction patterns
            if len(self.honeypot_interactions) > 5:
                # Check for port scanning patterns
                port_attempts = {}
                for interaction in self.honeypot_interactions[-10:]:
                    port = interaction.get('target_port')
                    if port:
                        port_attempts[port] = port_attempts.get(port, 0) + 1
                
                # Alert on concentrated port scanning
                for port, count in port_attempts.items():
                    if count >= 3:
                        if self.alert_manager:
                            self.alert_manager.send_alert({
                                'title': 'Port Scanning Detected',
                                'description': f'Multiple attempts on port {port}',
                                'severity': 'medium',
                                'details': {
                                    'Target Port': port,
                                    'Attempts': count,
                                    'Time Window': '10 recent interactions'
                                }
                            })
            
            logging.info("Correlation analysis completed")
            
        except Exception as e:
            logging.error(f"Error in correlation analysis: {e}")

    def cleanup_old_data(self, days: int = 7):
        """Clean up old threat and incident data"""
        cutoff_time = datetime.now() - timedelta(days=days)
        
        # Clean old threats
        self.active_threats = [
            threat for threat in self.active_threats
            if threat['timestamp'] > cutoff_time
        ]
        
        # Clean old incidents
        self.incident_timeline = [
            incident for incident in self.incident_timeline
            if incident['timestamp'] > cutoff_time
        ]
        
        # Clean old honeypot interactions
        self.honeypot_interactions = [
            interaction for interaction in self.honeypot_interactions
            if interaction['timestamp'] > cutoff_time
        ]
        
        # Decay threat score over time
        self.threat_score = max(0, self.threat_score - 1)
        
        logging.info(f"Cleaned up data older than {days} days")

    def get_integration_health(self) -> Dict[str, Any]:
        """Get health status of module integration"""
        health = {
            'status': 'healthy',
            'modules_connected': len(self.modules),
            'event_processing': self.event_processor_running,
            'events_in_queue': len(self.event_queue),
            'issues': []
        }
        
        # Check for critical modules
        required_modules = ['settings_manager', 'alert_manager', 'database_manager']
        for module in required_modules:
            if module not in self.modules:
                health['issues'].append(f"Missing critical module: {module}")
                health['status'] = 'degraded'
        
        # Check event processing
        if not self.event_processor_running:
            health['issues'].append("Event processing not running")
            health['status'] = 'degraded'
        
        # Check event queue backlog
        if len(self.event_queue) > 50:
            health['issues'].append("High event queue backlog")
            health['status'] = 'degraded'
        
        return health
