# Khetrapal v3.5 - Quick API Reference

## 🎯 New API Endpoints

### 1. Threat Intelligence

#### Get Threat Summary
```http
GET /api/threat-intelligence/summary
```
**Response:**
```json
{
  "total_malicious_ips": 5,
  "total_suspicious_ips": 12,
  "active_monitoring": 45,
  "high_threat_ips": 3
}
```

#### Analyze IP Address
```http
POST /api/threat-intelligence/analyze-ip
Content-Type: application/json

{
  "ip": "192.168.1.100"
}
```
**Response:**
```json
{
  "ip": "192.168.1.100",
  "threat_score": 35,
  "threat_level": "medium",
  "indicators": ["port_scanning"],
  "activity": {
    "first_seen": "2025-11-17T10:00:00",
    "last_seen": "2025-11-17T12:30:00",
    "connection_attempts": 15,
    "ports_targeted": [22, 80, 443],
    "threat_level": "medium"
  }
}
```

---

### 2. Device Tracking

#### Get Device History
```http
GET /api/devices/history/<mac_address>
Example: GET /api/devices/history/A4:B1:C2:D3:E4:F5
```
**Response:**
```json
{
  "device_info": [1, "A4:B1:C2:D3:E4:F5", "192.168.1.100", "Samsung-Phone", "Samsung", "smartphone", "2025-11-10T08:00:00", "2025-11-17T14:30:00", 47, "active"],
  "changes": [
    ["ip_change", "192.168.1.105", "192.168.1.100", "2025-11-17T12:00:00"],
    ["hostname_change", "Unknown", "Samsung-Phone", "2025-11-15T09:30:00"]
  ]
}
```

#### Get All Device History
```http
GET /api/devices/all-history
```
**Response:**
```json
{
  "devices": [
    {
      "mac": "A4:B1:C2:D3:E4:F5",
      "ip": "192.168.1.100",
      "hostname": "Samsung-Phone",
      "vendor": "Samsung",
      "device_type": "smartphone",
      "first_seen": "2025-11-10T08:00:00",
      "last_seen": "2025-11-17T14:30:00",
      "appearances": 47,
      "status": "active"
    }
  ]
}
```

#### Get Device Statistics
```http
GET /api/devices/statistics
```
**Response:**
```json
{
  "device_types": {
    "smartphone": 5,
    "laptop": 3,
    "router": 1,
    "desktop": 2
  },
  "top_vendors": {
    "Apple": 4,
    "Samsung": 3,
    "TP-Link": 2
  },
  "recent_changes": {
    "new_device": 2,
    "ip_change": 5,
    "went_offline": 1
  }
}
```

---

### 3. Network Topology

#### Get Network Topology
```http
GET /api/network/topology
```
**Response:**
```json
{
  "topology": {
    "gateway": {
      "ip": "192.168.1.1",
      "interface": "Wi-Fi",
      "type": "router"
    },
    "subnets": [
      {
        "subnet": "192.168.1.0/24",
        "netmask": "255.255.255.0",
        "device_count": 12
      }
    ],
    "devices": {
      "smartphone": [/* device objects */],
      "laptop": [/* device objects */],
      "router": [/* device objects */]
    }
  },
  "summary": {
    "gateway": {"ip": "192.168.1.1", "interface": "Wi-Fi", "type": "router"},
    "total_subnets": 1,
    "device_counts": {
      "smartphone": 5,
      "laptop": 3,
      "router": 1
    },
    "total_devices": 9
  }
}
```

---

### 4. Enhanced Scanning

#### Perform Enhanced Scan
```http
POST /api/scan/enhanced
```
**Response:**
```json
{
  "success": true,
  "devices": [
    {
      "ip": "192.168.1.100",
      "mac": "A4:B1:C2:D3:E4:F5",
      "hostname": "Samsung-Phone",
      "vendor": "Samsung",
      "device_type": "smartphone",
      "device_icon": "📱",
      "type_confidence": 85,
      "os_hint": "Android",
      "friendly_name": "Samsung-Phone",
      "risk_score": 15,
      "services": [
        {"service": "HTTP", "port": 80, "type": "web", "risk": "low"}
      ],
      "high_risk_services": 0,
      "open_ports": [80, 443],
      "threat_analysis": {
        "threat_score": 10,
        "threat_level": "low",
        "indicators": []
      },
      "last_seen": "2025-11-17T14:30:00"
    }
  ],
  "device_count": 12,
  "threat_intelligence": {
    "total_malicious_ips": 0,
    "total_suspicious_ips": 2,
    "active_monitoring": 12,
    "high_threat_ips": 0
  },
  "topology": {
    "gateway": {"ip": "192.168.1.1"},
    "total_subnets": 1,
    "device_counts": {"smartphone": 5, "laptop": 3},
    "total_devices": 12
  },
  "timestamp": "2025-11-17T14:30:00"
}
```

---

### 5. Security Insights

#### Get Security Insights
```http
GET /api/security/insights
```
**Response:**
```json
{
  "insights": [
    {
      "type": "warning",
      "category": "high_risk_devices",
      "message": "2 device(s) with high risk scores detected",
      "count": 2,
      "severity": "high"
    },
    {
      "type": "warning",
      "category": "risky_services",
      "message": "3 device(s) running high-risk services",
      "count": 3,
      "severity": "medium"
    },
    {
      "type": "info",
      "category": "new_devices",
      "message": "1 new device(s) joined in last 24 hours",
      "count": 1,
      "severity": "low"
    }
  ],
  "total": 3
}
```

---

## 📊 Existing Endpoints (Enhanced)

### System Status
```http
GET /api/status
```
**Now includes:**
- `threat_intelligence`: Threat summary
- `network_topology`: Topology summary

### Network Scan
```http
POST /api/scan/network
```
**Now includes:**
- Device tracking integration
- Threat analysis per device
- Topology mapping

---

## 🔧 Usage Examples

### Python
```python
import requests

# Analyze IP for threats
response = requests.post('http://localhost:5000/api/threat-intelligence/analyze-ip',
                        json={'ip': '192.168.1.100'})
threat_data = response.json()
print(f"Threat Level: {threat_data['threat_level']}")

# Get device history
response = requests.get('http://localhost:5000/api/devices/history/A4:B1:C2:D3:E4:F5')
history = response.json()

# Perform enhanced scan
response = requests.post('http://localhost:5000/api/scan/enhanced')
scan_results = response.json()
print(f"Found {scan_results['device_count']} devices")

# Get security insights
response = requests.get('http://localhost:5000/api/security/insights')
insights = response.json()
for insight in insights['insights']:
    print(f"[{insight['severity']}] {insight['message']}")
```

### JavaScript/Fetch
```javascript
// Analyze IP
fetch('http://localhost:5000/api/threat-intelligence/analyze-ip', {
  method: 'POST',
  headers: {'Content-Type': 'application/json'},
  body: JSON.stringify({ip: '192.168.1.100'})
})
.then(res => res.json())
.then(data => console.log('Threat:', data.threat_level));

// Get topology
fetch('http://localhost:5000/api/network/topology')
.then(res => res.json())
.then(data => console.log('Devices:', data.summary.total_devices));

// Enhanced scan
fetch('http://localhost:5000/api/scan/enhanced', {method: 'POST'})
.then(res => res.json())
.then(data => console.log('Scan complete:', data.device_count, 'devices'));

// Security insights
fetch('http://localhost:5000/api/security/insights')
.then(res => res.json())
.then(data => data.insights.forEach(i => console.log(i.message)));
```

### cURL
```bash
# Threat analysis
curl -X POST http://localhost:5000/api/threat-intelligence/analyze-ip \
  -H "Content-Type: application/json" \
  -d '{"ip":"192.168.1.100"}'

# Device statistics
curl http://localhost:5000/api/devices/statistics

# Network topology
curl http://localhost:5000/api/network/topology

# Enhanced scan
curl -X POST http://localhost:5000/api/scan/enhanced

# Security insights
curl http://localhost:5000/api/security/insights
```

---

## 🎯 Integration Tips

### Frontend Integration
```javascript
// Create a security dashboard
async function updateSecurityDashboard() {
  const [insights, topology, stats] = await Promise.all([
    fetch('/api/security/insights').then(r => r.json()),
    fetch('/api/network/topology').then(r => r.json()),
    fetch('/api/devices/statistics').then(r => r.json())
  ]);
  
  displayInsights(insights.insights);
  renderTopology(topology.topology);
  showStatistics(stats);
}

// Real-time threat monitoring
setInterval(async () => {
  const threats = await fetch('/api/threat-intelligence/summary')
    .then(r => r.json());
  
  if (threats.high_threat_ips > 0) {
    showAlert(`⚠️ ${threats.high_threat_ips} high-threat IPs detected!`);
  }
}, 30000); // Check every 30 seconds
```

---

## 📈 Response Codes

- `200 OK`: Success
- `400 Bad Request`: Invalid parameters
- `404 Not Found`: Device/resource not found
- `500 Internal Server Error`: Server error

---

## 🔐 Security Notes

- All endpoints require network access to backend
- Sensitive data should be accessed over HTTPS in production
- Rate limiting recommended for public-facing deployments
- IP analysis should be used with caution on external IPs

---

**Version:** 3.5.0  
**Last Updated:** November 17, 2025  
**Backend URL:** http://localhost:5000
