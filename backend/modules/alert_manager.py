"""Alert manager module for handling security alerts and notifications."""

import json
import logging
import os
import smtplib
from datetime import datetime
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText

import requests


class AlertManager:
    """Manages security alerts and notifications across multiple channels."""
    def __init__(self):
        self.alert_history = []
        self.config = {
            'email': {
                'enabled': False,
                'smtp_server': '',
                'smtp_port': 587,
                'username': '',
                'password': '',
                'from_email': '',
                'to_emails': [],
                'use_tls': True
            },
            'teams': {
                'enabled': False,
                'webhook_url': ''
            },
            'whatsapp': {
                'enabled': False,
                'account_sid': '',
                'auth_token': '',
                'from_number': '',
                'to_numbers': []
            }
        }

        self.load_config()

    def load_config(self):
        """Load alert configuration from file"""
        try:
            config_path = os.path.join(
                os.path.dirname(__file__), '..', 'config', 'alert_config.json'
            )
            if os.path.exists(config_path):
                with open(config_path, 'r', encoding='utf-8') as f:
                    loaded_config = json.load(f)
                    self.config.update(loaded_config)
                logging.info("Alert configuration loaded")
        except (FileNotFoundError, json.JSONDecodeError, OSError) as e:
            logging.warning("Could not load alert config: %s", e)

    def save_config(self):
        """Save alert configuration to file"""
        try:
            config_dir = os.path.join(
                os.path.dirname(__file__), '..', 'config'
            )
            os.makedirs(config_dir, exist_ok=True)

            config_path = os.path.join(config_dir, 'alert_config.json')
            with open(config_path, 'w', encoding='utf-8') as f:
                json.dump(self.config, f, indent=2)
            logging.info("Alert configuration saved")
        except (OSError, ValueError) as e:
            logging.error("Could not save alert config: %s", e)

    def update_config(self, service, config_data):
        """Update configuration for a specific service"""
        if service in self.config:
            self.config[service].update(config_data)
            self.save_config()
            return True
        return False

    def send_alert(self, alert_data):
        """Send alert through all enabled channels"""
        try:
            # Add to alert history
            alert_entry = {
                'timestamp': datetime.now().isoformat(),
                'id': len(self.alert_history) + 1,
                **alert_data
            }
            self.alert_history.append(alert_entry)

            # Keep only last 100 alerts
            if len(self.alert_history) > 100:
                self.alert_history = self.alert_history[-100:]

            # Send through enabled channels
            results = {
                'email': False,
                'teams': False,
                'whatsapp': False
            }

            if self.config['email']['enabled']:
                results['email'] = self._send_email_alert(alert_data)

            if self.config['teams']['enabled']:
                results['teams'] = self._send_teams_alert(alert_data)

            if self.config['whatsapp']['enabled']:
                results['whatsapp'] = self._send_whatsapp_alert(alert_data)

            alert_title = alert_data.get('title', 'Unknown')
            logging.info("Alert sent: %s - Results: %s", alert_title, results)
            return results

        except (AttributeError, OSError, ConnectionError, RuntimeError) as e:
            logging.error("Error sending alert: %s", e)
            return {'error': str(e)}

    def _send_email_alert(self, alert_data):
        """Send alert via email"""
        try:
            config = self.config['email']

            # Create message
            msg = MIMEMultipart()
            msg['From'] = config['from_email']
            msg['To'] = ', '.join(config['to_emails'])

            alert_title = alert_data.get('title', 'Security Alert')
            msg['Subject'] = f"[KHETRAPAL SECURITY] {alert_title}"

            # Create email body
            body = self._create_email_body(alert_data)
            msg.attach(MIMEText(body, 'html'))

            # Connect and send
            server = smtplib.SMTP(config['smtp_server'], config['smtp_port'])
            if config['use_tls']:
                server.starttls()

            if config['username'] and config['password']:
                server.login(config['username'], config['password'])

            text = msg.as_string()
            server.sendmail(config['from_email'], config['to_emails'], text)
            server.quit()

            logging.info("Email alert sent successfully")
            return True

        except (smtplib.SMTPException, OSError, ConnectionError) as e:
            logging.error("Email alert failed: %s", e)
            return False

    def _create_email_body(self, alert_data):
        """Create HTML email body"""
        severity_colors = {
            'low': '#28a745',
            'medium': '#ffc107',
            'high': '#fd7e14',
            'critical': '#dc3545'
        }

        severity = alert_data.get('severity', 'medium')
        color = severity_colors.get(severity, '#6c757d')

        # Create HTML template with shorter lines
        html_parts = [
            '<html>',
            '<body style="font-family: Arial, sans-serif; margin: 0;',
            ' padding: 20px; background-color: #f8f9fa;">',

            '<div style="max-width: 600px; margin: 0 auto;',
            ' background-color: white; border-radius: 8px;',
            ' box-shadow: 0 2px 10px rgba(0,0,0,0.1);">',

            '<div style="background: linear-gradient(135deg,',
            ' #667eea 0%, #764ba2 100%); color: white;',
            ' padding: 20px; border-radius: 8px 8px 0 0;">',
            '<h1 style="margin: 0; font-size: 24px;">',
            '🛡️ Khetrapal Security Alert</h1>',
            '</div>',

            '<div style="padding: 20px;">',
            f'<div style="background-color: {color}; color: white;',
            ' padding: 10px; border-radius: 4px; margin-bottom: 20px;">',
            '<h2 style="margin: 0; font-size: 18px;">',
            f'{alert_data.get("title", "Security Alert")}',
            '</h2>',
            '<div style="font-size: 12px; opacity: 0.9; margin-top: 5px;">',
            f'Severity: {severity.upper()} | ',
            f'Type: {alert_data.get("type", "Unknown")}',
            '</div>',
            '</div>',

            '<div style="margin-bottom: 20px;">',
            '<h3 style="color: #333; margin-bottom: 10px;">Alert Details</h3>',
            '<p style="background-color: #f8f9fa; padding: 15px;',
            ' border-radius: 4px; margin: 0; line-height: 1.6;">',
            f'{alert_data.get("message", "No details available")}',
            '</p>',
            '</div>',

            '<div style="margin-bottom: 20px;">',
            '<h3 style="color: #333; margin-bottom: 10px;">Timestamp</h3>',
            '<p style="margin: 0; color: #666;">',
            f'{datetime.now().strftime("%Y-%m-%d %H:%M:%S")}',
            '</p>',
            '</div>',
        ]

        html = ''.join(html_parts)
        html += self._format_alert_details(alert_data.get('details', {}))

        # Add footer
        html += '''
        <div style="background-color: #e9ecef; padding: 15px;
         border-radius: 4px; margin-top: 20px;">
            <h4 style="margin: 0 0 10px 0; color: #495057;">
                Recommended Actions
            </h4>
            <ul style="margin: 0; padding-left: 20px; color: #6c757d;">
                <li>Review the alert details immediately</li>
                <li>Check system logs for additional information</li>
                <li>Take appropriate security measures</li>
                <li>Monitor for related activities</li>
            </ul>
        </div>
        </div>

        <div style="background-color: #f8f9fa; padding: 15px;
         border-radius: 0 0 8px 8px; text-align: center;
         color: #6c757d; font-size: 12px;">
            This alert was generated by Khetrapal v3.2 Cyber Defense Protocol
        </div>
        </div>
        </body>
        </html>
        '''
        return html

    def _format_alert_details(self, details):
        """Format alert details for email"""
        if not details:
            return ""

        html = (
            '<div style="margin-bottom: 20px;">'
            '<h3 style="color: #333; margin-bottom: 10px;">'
            'Additional Details</h3>'
        )
        html += (
            '<div style="background-color: #f8f9fa; padding: 15px;'
            ' border-radius: 4px;">'
        )

        for key, value in details.items():
            if isinstance(value, (dict, list)):
                value = json.dumps(value, indent=2)
            key_formatted = key.replace("_", " ").title()
            html += (
                f'<p style="margin: 5px 0;"><strong>{key_formatted}:'
                f'</strong> {value}</p>'
            )

        html += '</div></div>'
        return html

    def _send_teams_alert(self, alert_data):
        """Send alert via Microsoft Teams webhook"""
        try:
            webhook_url = self.config['teams']['webhook_url']

            severity_colors = {
                'low': '28a745',
                'medium': 'ffc107',
                'high': 'fd7e14',
                'critical': 'dc3545'
            }

            severity = alert_data.get('severity', 'medium')
            color = severity_colors.get(severity, '6c757d')

            # Create Teams message
            alert_title = alert_data.get('title', 'Security Alert')
            message = {
                "@type": "MessageCard",
                "@context": "https://schema.org/extensions",
                "summary": f"Khetrapal Security Alert: {alert_title}",
                "themeColor": color,
                "sections": [{
                    "activityTitle": "🛡️ Khetrapal Security Alert",
                    "activitySubtitle": f"Severity: {severity.upper()}",
                    "activityImage": (
                        "https://raw.githubusercontent.com/microsoft/"
                        "vscode/main/resources/linux/code.png"
                    ),
                    "facts": [
                        {
                            "name": "Alert Type",
                            "value": alert_data.get('type', 'Unknown')
                        },
                        {
                            "name": "Severity",
                            "value": severity.upper()
                        },
                        {
                            "name": "Timestamp",
                            "value": datetime.now().strftime(
                                '%Y-%m-%d %H:%M:%S'
                            )
                        }
                    ],
                    "markdown": True,
                    "text": alert_data.get('message', 'No details available')
                }],
                "potentialAction": [{
                    "@type": "OpenUri",
                    "name": "View Dashboard",
                    "targets": [{
                        "os": "default",
                        "uri": "http://localhost:3000"
                    }]
                }]
            }

            # Send to Teams
            headers = {'Content-Type': 'application/json'}
            response = requests.post(
                webhook_url,
                data=json.dumps(message),
                headers=headers,
                timeout=10
            )

            if response.status_code == 200:
                logging.info("Teams alert sent successfully")
                return True
            else:
                error_msg = f"{response.status_code} - {response.text}"
                logging.error("Teams alert failed: %s", error_msg)
                return False

        except (requests.RequestException, OSError, ConnectionError) as e:
            logging.error("Teams alert failed: %s", e)
            return False

    def _send_whatsapp_alert(self, alert_data):
        """Send alert via WhatsApp using Twilio"""
        try:
            from twilio.rest import Client

            config = self.config['whatsapp']
            client = Client(config['account_sid'], config['auth_token'])

            # Create message text
            message_text = f"""
🛡️ *Khetrapal Security Alert*

*{alert_data.get('title', 'Security Alert')}*

*Severity:* {alert_data.get('severity', 'medium').upper()}
*Type:* {alert_data.get('type', 'Unknown')}
*Time:* {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}

*Details:*
{alert_data.get('message', 'No details available')}

Please check the security dashboard for more information.
            """.strip()

            # Send to all configured numbers
            results = []
            for to_number in config['to_numbers']:
                try:
                    message = client.messages.create(
                        body=message_text,
                        from_=f"whatsapp:{config['from_number']}",
                        to=f"whatsapp:{to_number}"
                    )
                    results.append(True)
                    logging.info(
                        "WhatsApp alert sent to %s: %s", to_number, message.sid
                    )
                except (OSError, ConnectionError, RuntimeError) as e:
                    logging.error(
                        "WhatsApp alert failed for %s: %s", to_number, e
                    )
                    results.append(False)

            return all(results) if results else False

        except (ImportError, AttributeError, OSError, ConnectionError) as e:
            logging.error("WhatsApp alert failed: %s", e)
            return False

    def test_configuration(self, service):
        """Test alert configuration for a service"""
        test_alert = {
            'title': 'Test Alert - Configuration Check',
            'message': (
                'This is a test alert to verify your notification '
                'configuration.'
            ),
            'type': 'test',
            'severity': 'low',
            'details': {
                'test_timestamp': datetime.now().isoformat(),
                'service': service
            }
        }

        if service == 'email' and self.config['email']['enabled']:
            return self._send_email_alert(test_alert)
        elif service == 'teams' and self.config['teams']['enabled']:
            return self._send_teams_alert(test_alert)
        elif service == 'whatsapp' and self.config['whatsapp']['enabled']:
            return self._send_whatsapp_alert(test_alert)
        else:
            return False

    def get_alert_history(self, limit=50):
        """Get recent alert history"""
        return self.alert_history[-limit:] if limit else self.alert_history

    def get_alert_stats(self):
        """Get alert statistics"""
        if not self.alert_history:
            return {
                'total': 0,
                'by_severity': {},
                'by_type': {},
                'recent_count': 0
            }

        # Count by severity
        severity_counts = {}
        type_counts = {}

        for alert in self.alert_history:
            severity = alert.get('severity', 'unknown')
            alert_type = alert.get('type', 'unknown')

            severity_counts[severity] = severity_counts.get(severity, 0) + 1
            type_counts[alert_type] = type_counts.get(alert_type, 0) + 1

        # Count recent alerts (last 24 hours)
        from datetime import timedelta
        recent_time = datetime.now() - timedelta(hours=24)
        recent_count = sum(
            1 for alert in self.alert_history
            if datetime.fromisoformat(alert['timestamp']) > recent_time
        )

        return {
            'total': len(self.alert_history),
            'by_severity': severity_counts,
            'by_type': type_counts,
            'recent_count': recent_count
        }

    def clear_alert_history(self):
        """Clear alert history"""
        self.alert_history = []
        logging.info("Alert history cleared")

    def get_config(self):
        """Get current alert configuration (without sensitive data)"""
        safe_config = {}
        for service, config in self.config.items():
            safe_config[service] = {}
            for key, value in config.items():
                # Hide sensitive information
                if key in ['password', 'auth_token', 'webhook_url']:
                    safe_config[service][key] = '***' if value else ''
                else:
                    safe_config[service][key] = value

        return safe_config
