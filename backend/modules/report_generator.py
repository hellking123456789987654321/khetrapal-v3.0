"""Report generator module for creating security scan reports."""

from reportlab.lib.pagesizes import A4
from reportlab.platypus import (SimpleDocTemplate, Paragraph, Spacer, Table,
                                TableStyle, PageBreak)
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
import os
import logging
from datetime import datetime


class ReportGenerator:
    def __init__(self, database_manager=None):
        self.database_manager = database_manager
        self.styles = getSampleStyleSheet()
        self._setup_custom_styles()

    def _setup_custom_styles(self):
        """Setup custom styles for the report"""
        # Title style
        self.styles.add(ParagraphStyle(
            name='CustomTitle',
            parent=self.styles['Heading1'],
            fontSize=24,
            spaceAfter=30,
            textColor=colors.darkblue,
            alignment=TA_CENTER
        ))

        # Subtitle style
        self.styles.add(ParagraphStyle(
            name='CustomSubtitle',
            parent=self.styles['Heading2'],
            fontSize=16,
            spaceAfter=20,
            textColor=colors.darkblue,
            alignment=TA_CENTER
        ))

        # Section header style
        self.styles.add(ParagraphStyle(
            name='SectionHeader',
            parent=self.styles['Heading2'],
            fontSize=14,
            spaceAfter=12,
            textColor=colors.darkred,
            borderWidth=1,
            borderColor=colors.darkred,
            borderPadding=5
        ))

        # Alert style for critical findings
        self.styles.add(ParagraphStyle(
            name='AlertText',
            parent=self.styles['Normal'],
            textColor=colors.red,
            fontSize=12,
            spaceBefore=6,
            spaceAfter=6
        ))

        # Success style for good findings
        self.styles.add(ParagraphStyle(
            name='SuccessText',
            parent=self.styles['Normal'],
            textColor=colors.green,
            fontSize=12,
            spaceBefore=6,
            spaceAfter=6
        ))

        # Warning style
        self.styles.add(ParagraphStyle(
            name='WarningText',
            parent=self.styles['Normal'],
            textColor=colors.orange,
            fontSize=12,
            spaceBefore=6,
            spaceAfter=6
        ))

    def generate_security_report(self, report_data, output_path=None):
        """Generate comprehensive security report"""
        try:
            if not output_path:
                timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
                output_path = f"security_report_{timestamp}.pdf"

            # Create document
            doc = SimpleDocTemplate(
                output_path,
                pagesize=A4,
                rightMargin=72,
                leftMargin=72,
                topMargin=72,
                bottomMargin=18
            )

            # Build story
            story = []
            story.extend(self._create_header())
            story.extend(self._create_executive_summary(report_data))
            story.append(PageBreak())
            story.extend(self._create_network_analysis(
                report_data.get('network', {})
            ))
            story.append(PageBreak())
            story.extend(self._create_system_analysis(
                report_data.get('system', {})
            ))
            story.append(PageBreak())
            story.extend(self._create_threat_analysis(
                report_data.get('threats', {})
            ))
            story.append(PageBreak())
            story.extend(self._create_firewall_logs(
                report_data.get('firewall', {})
            ))
            story.append(PageBreak())
            story.extend(self._create_honeypot_logs(
                report_data.get('honeypot', {})
            ))
            story.append(PageBreak())
            story.extend(self._create_recommendations(report_data))
            story.extend(self._create_footer())

            # Build PDF
            doc.build(story)

            logging.info("Security report generated: %s", output_path)
            return output_path

        except (OSError, PermissionError, IOError) as e:
            logging.error("Error generating security report: %s", e)
            return None

    def _create_header(self):
        """Create report header"""
        story = []

        # Title
        title = Paragraph("🛡️ KHETRAPAL v3.2", self.styles['CustomTitle'])
        story.append(title)

        subtitle = Paragraph(
            "Cyber Defense Protocol - Security Report",
            self.styles['CustomSubtitle']
        )
        story.append(subtitle)

        # Report metadata
        timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        report_info = [
            ['Report Generated:', timestamp],
            ['Report Type:', 'Comprehensive Security Analysis'],
            ['System:', 'Khetrapal Cyber Defense Platform'],
            ['Version:', 'v3.2']
        ]

        info_table = Table(report_info, colWidths=[2*inch, 4*inch])
        info_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, -1), colors.lightgrey),
            ('TEXTCOLOR', (0, 0), (-1, -1), colors.black),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('FONTNAME', (0, 0), (-1, -1), 'Helvetica'),
            ('FONTSIZE', (0, 0), (-1, -1), 10),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 12),
            ('GRID', (0, 0), (-1, -1), 1, colors.black)
        ]))
        story.append(info_table)
        story.append(Spacer(1, 20))

        return story

    def _create_executive_summary(self, report_data):
        """Create executive summary section"""
        story = []

        story.append(Paragraph(
            "Executive Summary", self.styles['SectionHeader']
        ))

        # Calculate summary statistics
        total_devices = len(
            report_data.get('network', {}).get('devices', [])
        )
        total_threats = len(
            report_data.get('threats', {}).get('all_threats', [])
        )
        critical_threats = len([
            t for t in report_data.get('threats', {}).get('all_threats', [])
            if t.get('severity') == 'critical'
        ])

        firewall_blocks = len(
            report_data.get('firewall', {}).get('blocked_ips', [])
        )
        honeypot_attacks = len(
            report_data.get('honeypot', {}).get('attacks', [])
        )

        # Risk level calculation
        risk_level = self._calculate_risk_level(
            critical_threats, total_threats, honeypot_attacks
        )

        summary_data = [
            ['Network Devices Scanned', str(total_devices)],
            ['Total Threats Detected', str(total_threats)],
            ['Critical Threats', str(critical_threats)],
            ['IPs Blocked by Firewall', str(firewall_blocks)],
            ['Honeypot Attack Attempts', str(honeypot_attacks)],
            ['Overall Risk Level', risk_level]
        ]

        summary_table = Table(summary_data, colWidths=[3*inch, 2*inch])
        summary_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (0, -1), colors.lightblue),
            ('BACKGROUND', (1, 0), (1, -1), colors.white),
            ('TEXTCOLOR', (0, 0), (-1, -1), colors.black),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('FONTNAME', (0, 0), (-1, -1), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, -1), 12),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 12),
            ('GRID', (0, 0), (-1, -1), 1, colors.black)
        ]))

        story.append(summary_table)
        story.append(Spacer(1, 20))

        # Risk assessment text
        if risk_level == 'HIGH':
            risk_text = Paragraph(
                "⚠️ <b>HIGH RISK:</b> Immediate attention required. "
                "Critical threats detected.",
                self.styles['AlertText']
            )
        elif risk_level == 'MEDIUM':
            risk_text = Paragraph(
                "⚠️ <b>MEDIUM RISK:</b> Some security issues require "
                "attention.",
                self.styles['WarningText']
            )
        else:
            risk_text = Paragraph(
                "✅ <b>LOW RISK:</b> Security posture is good.",
                self.styles['SuccessText']
            )

        story.append(risk_text)
        story.append(Spacer(1, 12))

        return story

    def _create_network_analysis(self, network_data):
        """Create network analysis section"""
        story = []

        story.append(
            Paragraph("Network Analysis", self.styles['SectionHeader'])
        )

        devices = network_data.get('devices', [])
        if not devices:
            story.append(Paragraph(
                "No network devices found.", self.styles['Normal']
            ))
            return story

        # Network devices table
        device_data = [
            ['IP Address', 'MAC Address', 'Hostname', 'Status', 'Threats']
        ]

        for device in devices:
            threat_count = len(device.get('threats', []))
            threat_text = (f"{threat_count} threats" if threat_count > 0
                           else "Clean")

            device_data.append([
                device.get('ip', 'Unknown'),
                device.get('mac', 'Unknown'),
                device.get('hostname', 'Unknown'),
                device.get('status', 'Unknown'),
                threat_text
            ])

        device_table = Table(
            device_data,
            colWidths=[1.2*inch, 1.5*inch, 1.5*inch, 1*inch, 1*inch]
        )
        device_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.darkblue),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTNAME', (0, 1), (-1, -1), 'Helvetica'),
            ('FONTSIZE', (0, 0), (-1, -1), 10),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 12),
            ('GRID', (0, 0), (-1, -1), 1, colors.black)
        ]))

        story.append(device_table)
        story.append(Spacer(1, 20))

        # Network summary
        total_devices = len(devices)
        infected_devices = len([d for d in devices if d.get('threats')])
        clean_devices = total_devices - infected_devices

        summary_text = f"""
        <b>Network Summary:</b><br/>
        • Total devices discovered: {total_devices}<br/>
        • Clean devices: {clean_devices}<br/>
        • Devices with threats: {infected_devices}<br/>
        """

        story.append(Paragraph(summary_text, self.styles['Normal']))
        story.append(Spacer(1, 12))

        return story

    def _create_system_analysis(self, system_data):
        """Create system analysis section"""
        story = []

        story.append(Paragraph(
            "System Analysis", self.styles['SectionHeader']
        ))

        # System info
        system_info = system_data.get('system_info', {})
        if system_info:
            info_data = [
                ['Operating System', system_info.get('os', 'Unknown')],
                ['CPU Usage', f"{system_info.get('cpu_percent', 0):.1f}%"],
                ['Memory Usage',
                 f"{system_info.get('memory_percent', 0):.1f}%"],
                ['Disk Usage', f"{system_info.get('disk_percent', 0):.1f}%"],
                ['Boot Time', system_info.get('boot_time', 'Unknown')]
            ]

            info_table = Table(info_data, colWidths=[2*inch, 3*inch])
            info_table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (0, -1), colors.lightgrey),
                ('TEXTCOLOR', (0, 0), (-1, -1), colors.black),
                ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
                ('FONTNAME', (0, 0), (-1, -1), 'Helvetica'),
                ('FONTSIZE', (0, 0), (-1, -1), 10),
                ('BOTTOMPADDING', (0, 0), (-1, -1), 12),
                ('GRID', (0, 0), (-1, -1), 1, colors.black)
            ]))

            story.append(info_table)
            story.append(Spacer(1, 20))

        # Process analysis
        processes = system_data.get('processes', [])
        if processes:
            story.append(
                Paragraph("Suspicious Processes", self.styles['Heading3'])
            )

            suspicious_processes = [
                p for p in processes if p.get('suspicious', False)
            ]
            if suspicious_processes:
                proc_data = [
                    ['Process Name', 'PID', 'CPU %', 'Memory %', 'Risk Level']
                ]

                for proc in suspicious_processes[:10]:  # Top 10
                    proc_data.append([
                        proc.get('name', 'Unknown'),
                        str(proc.get('pid', 'Unknown')),
                        f"{proc.get('cpu_percent', 0):.1f}%",
                        f"{proc.get('memory_percent', 0):.1f}%",
                        proc.get('risk_level', 'Unknown')
                    ])

                proc_table = Table(
                    proc_data,
                    colWidths=[1.5*inch, 0.8*inch, 0.8*inch, 0.8*inch, 1*inch]
                )
                proc_table.setStyle(TableStyle([
                    ('BACKGROUND', (0, 0), (-1, 0), colors.darkred),
                    ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                    ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
                    ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                    ('FONTNAME', (0, 1), (-1, -1), 'Helvetica'),
                    ('FONTSIZE', (0, 0), (-1, -1), 9),
                    ('BOTTOMPADDING', (0, 0), (-1, -1), 8),
                    ('GRID', (0, 0), (-1, -1), 1, colors.black)
                ]))

                story.append(proc_table)
            else:
                story.append(
                    Paragraph(
                        "✅ No suspicious processes detected.",
                        self.styles['SuccessText']
                    )
                )

            story.append(Spacer(1, 12))

        return story

    def _create_threat_analysis(self, threat_data):
        """Create threat analysis section"""
        story = []

        story.append(
            Paragraph("Threat Analysis", self.styles['SectionHeader'])
        )

        all_threats = threat_data.get('all_threats', [])
        if not all_threats:
            story.append(
                Paragraph("✅ No threats detected.", self.styles['SuccessText'])
            )
            return story

        # Threat summary by severity
        severity_counts = {}
        for threat in all_threats:
            severity = threat.get('severity', 'unknown')
            severity_counts[severity] = severity_counts.get(severity, 0) + 1

        severity_data = [['Severity', 'Count']]
        for severity, count in sorted(severity_counts.items()):
            severity_data.append([severity.title(), str(count)])

        severity_table = Table(severity_data, colWidths=[2*inch, 1*inch])
        severity_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.orange),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTNAME', (0, 1), (-1, -1), 'Helvetica'),
            ('FONTSIZE', (0, 0), (-1, -1), 12),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 12),
            ('GRID', (0, 0), (-1, -1), 1, colors.black)
        ]))

        story.append(severity_table)
        story.append(Spacer(1, 20))

        # Detailed threat list
        story.append(
            Paragraph("Detailed Threat List", self.styles['Heading3'])
        )

        threat_data = [['Type', 'Description', 'Severity', 'Source']]

        for threat in all_threats[:20]:  # Top 20 threats
            description = threat.get('description', 'No description')
            if len(description) > 50:
                description = description[:50] + '...'
            threat_data.append([
                threat.get('type', 'Unknown'),
                description,
                threat.get('severity', 'Unknown'),
                threat.get('source', 'Unknown')
            ])

        threat_table = Table(
            threat_data,
            colWidths=[1.2*inch, 2.5*inch, 1*inch, 1.3*inch]
        )
        threat_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.darkred),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTNAME', (0, 1), (-1, -1), 'Helvetica'),
            ('FONTSIZE', (0, 0), (-1, -1), 9),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 8),
            ('GRID', (0, 0), (-1, -1), 1, colors.black)
        ]))

        story.append(threat_table)
        story.append(Spacer(1, 12))

        return story

    def _create_firewall_logs(self, firewall_data):
        """Create firewall logs section"""
        story = []

        story.append(
            Paragraph("Firewall Activity", self.styles['SectionHeader'])
        )

        blocked_ips = firewall_data.get('blocked_ips', [])
        if not blocked_ips:
            story.append(
                Paragraph(
                    "No IPs have been blocked by the firewall.",
                    self.styles['Normal']
                )
            )
            return story

        # Blocked IPs table
        ip_data = [['IP Address', 'Block Reason', 'Block Time', 'Status']]

        for ip_info in blocked_ips:
            ip_data.append([
                ip_info.get('ip', 'Unknown'),
                ip_info.get('reason', 'Unknown'),
                ip_info.get('timestamp', 'Unknown'),
                ip_info.get('status', 'Blocked')
            ])

        ip_table = Table(
            ip_data,
            colWidths=[1.5*inch, 2*inch, 1.5*inch, 1*inch]
        )
        ip_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.darkblue),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTNAME', (0, 1), (-1, -1), 'Helvetica'),
            ('FONTSIZE', (0, 0), (-1, -1), 10),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 12),
            ('GRID', (0, 0), (-1, -1), 1, colors.black)
        ]))

        story.append(ip_table)
        story.append(Spacer(1, 20))

        summary_text = (
            f"<b>Firewall Summary:</b> {len(blocked_ips)} IP addresses "
            f"have been blocked for security reasons."
        )
        story.append(Paragraph(summary_text, self.styles['Normal']))
        story.append(Spacer(1, 12))

        return story

    def _create_honeypot_logs(self, honeypot_data):
        """Create honeypot logs section"""
        story = []

        story.append(
            Paragraph("Honeypot Activity", self.styles['SectionHeader'])
        )

        attacks = honeypot_data.get('attacks', [])
        if not attacks:
            story.append(
                Paragraph(
                    "No honeypot attacks detected.",
                    self.styles['SuccessText']
                )
            )
            return story

        # Attack summary
        attack_data = [
            ['Attacker IP', 'Target Port', 'Attack Count',
             'First Seen', 'Last Seen']
        ]

        for attack in attacks[:15]:  # Top 15 attacks
            attack_data.append([
                attack.get('ip', 'Unknown'),
                str(attack.get('port', 'Unknown')),
                str(attack.get('count', 0)),
                attack.get('first_seen', 'Unknown'),
                attack.get('last_seen', 'Unknown')
            ])

        attack_table = Table(
            attack_data,
            colWidths=[1.3*inch, 1*inch, 1*inch, 1.3*inch, 1.3*inch]
        )
        attack_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.red),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTNAME', (0, 1), (-1, -1), 'Helvetica'),
            ('FONTSIZE', (0, 0), (-1, -1), 9),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 8),
            ('GRID', (0, 0), (-1, -1), 1, colors.black)
        ]))

        story.append(attack_table)
        story.append(Spacer(1, 20))

        # Honeypot summary
        total_attacks = len(attacks)
        unique_ips = len(set(attack.get('ip') for attack in attacks))

        summary_text = f"""
        <b>Honeypot Summary:</b><br/>
        • Total attack attempts: {total_attacks}<br/>
        • Unique attacker IPs: {unique_ips}<br/>
        • Most targeted ports: {', '.join(str(p) for p in [22, 23, 80, 443])}
        """

        story.append(Paragraph(summary_text, self.styles['Normal']))
        story.append(Spacer(1, 12))

        return story

    def _create_recommendations(self, report_data):
        """Create security recommendations section"""
        story = []

        story.append(
            Paragraph(
                "Security Recommendations",
                self.styles['SectionHeader']
            )
        )

        recommendations = self._generate_recommendations(report_data)

        for i, rec in enumerate(recommendations, 1):
            rec_text = f"{i}. <b>{rec['title']}</b><br/>{rec['description']}"
            story.append(Paragraph(rec_text, self.styles['Normal']))
            story.append(Spacer(1, 8))

        return story

    def _generate_recommendations(self, report_data):
        """Generate security recommendations based on findings"""
        recommendations = []

        # Check for threats
        threat_count = len(
            report_data.get('threats', {}).get('all_threats', [])
        )
        if threat_count > 0:
            recommendations.append({
                'title': 'Address Detected Threats',
                'description': (
                    f'Immediately investigate and remediate {threat_count} '
                    f'detected threats. Review detailed threat analysis '
                    f'section for specific actions.'
                )
            })

        # Check honeypot attacks
        honeypot_attacks = len(
            report_data.get('honeypot', {}).get('attacks', [])
        )
        if honeypot_attacks > 10:
            recommendations.append({
                'title': 'High Attack Activity Detected',
                'description': (
                    f'The honeypot detected {honeypot_attacks} attack '
                    f'attempts. Consider implementing additional network '
                    f'security measures and monitoring.'
                )
            })

        # Check network security
        infected_devices = len([
            d for d in report_data.get('network', {}).get('devices', [])
            if d.get('threats')
        ])
        if infected_devices > 0:
            recommendations.append({
                'title': 'Isolate Infected Network Devices',
                'description': (
                    f'{infected_devices} network devices show signs of '
                    f'compromise. Isolate these devices and perform '
                    f'thorough malware removal.'
                )
            })

        # General recommendations
        recommendations.extend([
            {
                'title': 'Regular Security Scans',
                'description': (
                    'Schedule automated security scans to run daily for '
                    'continuous monitoring of your network and systems.'
                )
            },
            {
                'title': 'Keep Security Signatures Updated',
                'description': (
                    'Ensure antivirus signatures and threat intelligence '
                    'databases are updated regularly for latest threat '
                    'detection.'
                )
            },
            {
                'title': 'Monitor Firewall Logs',
                'description': (
                    'Regularly review firewall logs and blocked IP '
                    'addresses to identify attack patterns and trends.'
                )
            },
            {
                'title': 'Employee Security Training',
                'description': (
                    'Conduct regular security awareness training to help '
                    'employees identify and report potential security '
                    'threats.'
                )
            }
        ])

        return recommendations

    def _create_footer(self):
        """Create report footer"""
        story = []

        story.append(Spacer(1, 30))

        footer_text = """
        <br/><br/>
        <i>This report was generated by Khetrapal v3.2 Cyber Defense
Protocol.<br/>
        For questions or support, please contact your security
administrator.<br/>
        Report generated on: """ + datetime.now().strftime(
            '%Y-%m-%d %H:%M:%S') + """</i>
        """

        story.append(Paragraph(footer_text, self.styles['Normal']))

        return story

    def _calculate_risk_level(self, critical_threats, total_threats,
                              honeypot_attacks):
        """Calculate overall risk level"""
        if critical_threats > 0 or honeypot_attacks > 50:
            return 'HIGH'
        elif total_threats > 5 or honeypot_attacks > 10:
            return 'MEDIUM'
        else:
            return 'LOW'

    def generate_quick_report(self, scan_results, output_path=None):
        """Generate a quick scan report"""
        try:
            if not output_path:
                timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
                output_path = f"quick_scan_report_{timestamp}.pdf"

            # Simplified report structure
            doc = SimpleDocTemplate(output_path, pagesize=A4)
            story = []

            # Header
            story.append(
                Paragraph(
                    "🛡️ Khetrapal Quick Scan Report",
                    self.styles['CustomTitle']
                )
            )
            timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
            story.append(
                Paragraph(
                    f"Generated: {timestamp}",
                    self.styles['Normal']
                )
            )
            story.append(Spacer(1, 20))

            # Quick summary
            threat_count = len(scan_results.get('threats', []))
            device_count = len(scan_results.get('devices', []))

            summary = f"""
            <b>Quick Scan Summary:</b><br/>
            • Devices scanned: {device_count}<br/>
            • Threats detected: {threat_count}<br/>
            • Scan duration: {scan_results.get('duration', 'Unknown')}<br/>
            """

            story.append(Paragraph(summary, self.styles['Normal']))
            story.append(Spacer(1, 20))

            # Threat details if any
            if threat_count > 0:
                story.append(
                    Paragraph("Detected Threats:", self.styles['Heading2'])
                )
                for threat in scan_results.get('threats', []):
                    description = threat.get('description', 'Unknown threat')
                    severity = threat.get('severity', 'Unknown')
                    threat_text = f"• {description} ({severity} severity)"
                    story.append(Paragraph(threat_text, self.styles['Normal']))
                    story.append(Spacer(1, 6))
            else:
                story.append(
                    Paragraph(
                        "✅ No threats detected in this scan.",
                        self.styles['SuccessText']
                    )
                )

            doc.build(story)
            logging.info("Quick scan report generated: %s", output_path)
            return output_path

        except (OSError, PermissionError, IOError) as e:
            logging.error("Error generating quick report: %s", e)
            return None

    def get_reports(self):
        """Get list of available reports"""
        try:
            reports_dir = os.path.join(os.getcwd(), 'reports')
            if not os.path.exists(reports_dir):
                os.makedirs(reports_dir)
                return []

            reports = []
            for filename in os.listdir(reports_dir):
                if filename.endswith('.pdf'):
                    file_path = os.path.join(reports_dir, filename)
                    file_stats = os.stat(file_path)
                    reports.append({
                        'filename': filename,
                        'name': filename.replace('.pdf', '').replace(
                            '_', ' ').title(),
                        'size': file_stats.st_size,
                        'created': datetime.fromtimestamp(
                            file_stats.st_ctime).isoformat(),
                        'modified': datetime.fromtimestamp(
                            file_stats.st_mtime).isoformat()
                    })

            # Sort by creation date (newest first)
            reports.sort(key=lambda x: x['created'], reverse=True)
            return reports

        except (OSError, PermissionError) as e:
            logging.error("Error getting reports list: %s", e)
            return []

    def generate_scan_report(self, scan_id, scan_results, output_path=None):
        """Generate a report for a specific scan"""
        try:
            if not output_path:
                reports_dir = os.path.join(os.getcwd(), 'reports')
                os.makedirs(reports_dir, exist_ok=True)
                timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
                output_path = os.path.join(
                    reports_dir, f"scan_report_{scan_id}_{timestamp}.pdf"
                )

            # Use the quick report format for scan reports
            return self.generate_quick_report(scan_results, output_path)

        except (OSError, PermissionError, IOError) as e:
            logging.error("Error generating scan report: %s", e)
            return None
