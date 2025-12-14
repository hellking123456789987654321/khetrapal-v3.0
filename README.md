# Khetrapal v3.5 - Cyber Defense Protocol

🔐 **Advanced Cybersecurity Desktop Tool with Broadcast Discovery**

A comprehensive cybersecurity solution with automatic network detection, real-time threat scanning, advanced defense mechanisms, and multi-protocol broadcast discovery system.

## Features

### 🛡️ Core Security Modules
- **System Deep Scan** - File and process analysis
- **Network Malware Scan** - Connected device security assessment
- **Shared Storage Scan** - NAS, USB, and network folder scanning
- **Reverse Shell Detection** - Suspicious connection monitoring
- **Firewall Management** - IP blocking and unblocking
- **Honeypot Deployment** - Automated attacker detection and blocking

### 📊 Monitoring & Reporting
- **Real-time Dashboard** - Live security status and alerts
- **Automated PDF Reports** - Comprehensive scan results
- **Multi-channel Alerts** - WhatsApp, Teams, and Email notifications
- **Encrypted Logging** - Secure audit trail storage

### ⚙️ Operational Modes
- **Manual Scan** - On-demand security assessment
- **Automatic Scan** - Scheduled background monitoring (15-360 min intervals)
- **Auto Network Detection** - Zero-configuration network discovery

## Technology Stack

### Frontend
- **React** - Modern UI framework
- **TailwindCSS** - Utility-first styling
- **Electron** - Cross-platform desktop packaging

### Backend
- **Python** - Core security engine
- **Flask/FastAPI** - API framework
- **SQLite** - Encrypted database storage

### Security Libraries
- **ClamAV** - Antivirus scanning
- **Scapy** - Network packet analysis
- **psutil** - System monitoring
- **netifaces** - Network interface detection

## Installation

1. Download the installer from releases
2. Run as Administrator (required for firewall and network operations)
3. Follow the installation wizard
4. Launch "Khetrapal v3.2" from desktop or start menu

## Usage

### Quick Start
1. Launch the application
2. Click "Manual Scan" for immediate security assessment
3. Or enable "Automatic Scan" with your preferred interval
4. Monitor real-time results in the dashboard

### Configuration
- **Scan Intervals**: 15-360 minutes for automatic scans
- **Alert Settings**: Configure WhatsApp, Teams, and Email notifications
- **Firewall Rules**: Manage blocked/allowed IP addresses
- **Honeypot Ports**: Customize monitored ports (default: 21, 22, 80, 443)

## Security Features

### Automated Network Discovery
- Active network interface detection
- Local IP and subnet identification
- Gateway and DNS server discovery
- Connected device enumeration

### Threat Detection
- Real-time malware scanning
- Suspicious process monitoring
- Network intrusion detection
- Reverse shell identification

### Defense Mechanisms
- Automatic IP blocking
- Honeypot trap deployment
- Firewall rule management
- Threat isolation protocols

## Reports & Alerts

### PDF Reports
- Comprehensive scan summaries
- Network topology maps
- Threat analysis details
- Remediation recommendations

### Alert Channels
- **WhatsApp** - Instant mobile notifications
- **Microsoft Teams** - Team collaboration alerts
- **Email** - Detailed threat reports

## Development

### Prerequisites
- Node.js 18+
- Python 3.9+
- Windows 10/11 (for full functionality)

### Setup
```bash
# Install dependencies
npm install
cd frontend && npm install
cd ../backend && pip install -r requirements.txt

# Development mode
npm run dev

# Build for production
npm run build
npm run dist
```

## License

© 2025 Khetrapal Cyber Defense Protocol. All rights reserved.

## Support

For technical support or security inquiries, please contact the development team.

---

**⚠️ Security Notice**: This tool requires administrator privileges for full functionality. Always run from trusted sources and maintain updated threat definitions.
