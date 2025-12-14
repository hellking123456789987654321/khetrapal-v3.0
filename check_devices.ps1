# Device Discovery Diagnostic Tool
# This will help identify if devices are actually on the network

Write-Host "`n═══════════════════════════════════════════════════" -ForegroundColor Cyan
Write-Host "   NETWORK DEVICE DISCOVERY DIAGNOSTIC" -ForegroundColor Yellow
Write-Host "═══════════════════════════════════════════════════`n" -ForegroundColor Cyan

# 1. Check Windows ARP Cache
Write-Host "1️⃣ WINDOWS ARP CACHE (Devices Windows knows about):" -ForegroundColor Green
Write-Host "─────────────────────────────────────────────────────" -ForegroundColor DarkGray
arp -a | Select-String "192.168.0\.\d+" | ForEach-Object {
    if ($_ -match "(\d+\.\d+\.\d+\.\d+)\s+([\da-f\-]+)\s+(\w+)") {
        $ip = $matches[1]
        $mac = $matches[2]
        $type = $matches[3]
        Write-Host "   • IP: $ip   MAC: $mac   ($type)" -ForegroundColor White
    }
}

# 2. Check DHCP Leases (Router's assigned IPs)
Write-Host "`n2️⃣ CHECKING YOUR ROUTER:" -ForegroundColor Green
Write-Host "─────────────────────────────────────────────────────" -ForegroundColor DarkGray
Write-Host "   Router IP: 192.168.0.1" -ForegroundColor White
Write-Host "   Open http://192.168.0.1 in browser to see:" -ForegroundColor Yellow
Write-Host "   • All connected devices (phones, tablets, etc.)" -ForegroundColor Cyan
Write-Host "   • Device names and MAC addresses" -ForegroundColor Cyan
Write-Host "   • DHCP lease table" -ForegroundColor Cyan

# 3. Quick Ping Common Device IPs
Write-Host "`n3️⃣ QUICK PING TEST (Common device IPs):" -ForegroundColor Green
Write-Host "─────────────────────────────────────────────────────" -ForegroundColor DarkGray
$commonIPs = @(2, 3, 4, 5, 10, 11, 12, 20, 50, 100, 101, 102, 103)
$found = 0
foreach ($lastOctet in $commonIPs) {
    $ip = "192.168.0.$lastOctet"
    $ping = Test-Connection -ComputerName $ip -Count 1 -Quiet -TimeoutSeconds 1
    if ($ping) {
        $found++
        Write-Host "   ✅ $ip is ONLINE" -ForegroundColor Green
    }
}
if ($found -eq 0) {
    Write-Host "   ❌ No devices responded on common IPs" -ForegroundColor Red
}

# 4. Check WiFi Network Info
Write-Host "`n4️⃣ YOUR WIFI CONNECTION:" -ForegroundColor Green
Write-Host "─────────────────────────────────────────────────────" -ForegroundColor DarkGray
try {
    $wifi = netsh wlan show interfaces | Select-String "SSID|State|Radio"
    $wifi | ForEach-Object { Write-Host "   $_" -ForegroundColor White }
} catch {
    Write-Host "   ⚠️ Could not get WiFi info (might be using Ethernet)" -ForegroundColor Yellow
}

# 5. Recommendations
Write-Host "`n5️⃣ TROUBLESHOOTING TIPS:" -ForegroundColor Green
Write-Host "─────────────────────────────────────────────────────" -ForegroundColor DarkGray
Write-Host "   If 3 devices are missing:" -ForegroundColor Yellow
Write-Host "   • Open router admin (http://192.168.0.1)" -ForegroundColor Cyan
Write-Host "   • Check 'Connected Devices' or 'DHCP Clients' section" -ForegroundColor Cyan
Write-Host "   • Verify devices show there with IP addresses" -ForegroundColor Cyan
Write-Host "   • Make sure devices aren't on guest WiFi" -ForegroundColor Cyan
Write-Host "   • Confirm devices are on 192.168.0.x subnet" -ForegroundColor Cyan
Write-Host "   • Some phones/tablets enable MAC randomization" -ForegroundColor Cyan
Write-Host "   • Try disabling firewall temporarily on those devices" -ForegroundColor Cyan

Write-Host "`n═══════════════════════════════════════════════════`n" -ForegroundColor Cyan
