"""
Khetrapal v3.5 Cyber Defense Protocol - Integrated Application
All-in-one cybersecurity platform with integrated modules
Enhanced with Broadcast Discovery System
"""
# -*- coding: utf-8 -*-

import logging
import os
import sys
import threading
import time
import json
import socket
import subprocess
import smtplib
import ipaddress
import netifaces
import sqlite3
import psutil
from datetime import datetime
from collections import defaultdict
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText

from flask import Flask, request, jsonify
from flask_cors import CORS

try:
    from scapy.all import ARP, Ether, srp
except ImportError:
    ARP = None
    Ether = None
    srp = None

try:
    from cryptography.fernet import Fernet
except ImportError:
    Fernet = None

try:
    import requests
except ImportError:
    requests = None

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

# ============================================================================
# DEVICE IDENTIFICATION SYSTEM
# ============================================================================
class DeviceIdentifier:
    """Advanced device identification and fingerprinting system"""
    
    def __init__(self):
        # MAC vendor database (OUI - first 3 bytes of MAC)
        self.mac_vendors = {
            # Major manufacturers
            '00:50:56': 'VMware',
            '00:0C:29': 'VMware',
            '00:05:69': 'VMware',
            '00:1C:14': 'VMware',
            '08:00:27': 'Oracle VirtualBox',
            '52:54:00': 'QEMU/KVM',
            '00:16:3E': 'Xen',
            
            # Apple
            '00:03:93': 'Apple',
            '00:0A:27': 'Apple',
            '00:0A:95': 'Apple',
            '00:0D:93': 'Apple',
            '00:16:CB': 'Apple',
            '00:17:F2': 'Apple',
            '00:19:E3': 'Apple',
            '00:1B:63': 'Apple',
            '00:1C:B3': 'Apple',
            '00:1D:4F': 'Apple',
            '00:1E:52': 'Apple',
            '00:1F:5B': 'Apple',
            '00:1F:F3': 'Apple',
            '00:21:E9': 'Apple',
            '00:22:41': 'Apple',
            '00:23:12': 'Apple',
            '00:23:32': 'Apple',
            '00:23:6C': 'Apple',
            '00:23:DF': 'Apple',
            '00:24:36': 'Apple',
            '00:25:00': 'Apple',
            '00:25:4B': 'Apple',
            '00:25:BC': 'Apple',
            '00:26:08': 'Apple',
            '00:26:4A': 'Apple',
            '00:26:B0': 'Apple',
            '00:26:BB': 'Apple',
            '3C:06:30': 'Apple',
            '40:6C:8F': 'Apple',
            '44:2A:60': 'Apple',
            '48:60:BC': 'Apple',
            '4C:57:CA': 'Apple',
            '50:EA:D6': 'Apple',
            '54:26:96': 'Apple',
            '58:55:CA': 'Apple',
            '5C:95:AE': 'Apple',
            '60:33:4B': 'Apple',
            '60:69:44': 'Apple',
            '60:C5:47': 'Apple',
            '64:20:0C': 'Apple',
            '64:9A:BE': 'Apple',
            '68:5B:35': 'Apple',
            '68:96:7B': 'Apple',
            '68:AE:20': 'Apple',
            '6C:3E:6D': 'Apple',
            '6C:40:08': 'Apple',
            '6C:94:66': 'Apple',
            '70:11:24': 'Apple',
            '70:48:0F': 'Apple',
            '70:73:CB': 'Apple',
            '70:CD:60': 'Apple',
            '74:E1:B6': 'Apple',
            '78:31:C1': 'Apple',
            '78:A3:E4': 'Apple',
            '7C:01:91': 'Apple',
            '7C:11:BE': 'Apple',
            '7C:6D:62': 'Apple',
            '7C:C3:A1': 'Apple',
            '80:49:71': 'Apple',
            '80:BE:05': 'Apple',
            '80:E6:50': 'Apple',
            '84:38:35': 'Apple',
            '84:85:06': 'Apple',
            '88:53:95': 'Apple',
            '88:63:DF': 'Apple',
            '88:66:5A': 'Apple',
            '8C:29:37': 'Apple',
            '8C:58:77': 'Apple',
            '8C:7C:92': 'Apple',
            '8C:85:90': 'Apple',
            '90:27:E4': 'Apple',
            '90:72:40': 'Apple',
            '90:84:0D': 'Apple',
            '94:E9:6A': 'Apple',
            '98:01:A7': 'Apple',
            '98:FE:94': 'Apple',
            '9C:20:7B': 'Apple',
            '9C:35:5B': 'Apple',
            '9C:F4:8E': 'Apple',
            'A0:99:9B': 'Apple',
            'A4:5E:60': 'Apple',
            'A4:B1:97': 'Apple',
            'A4:D1:8C': 'Apple',
            'A8:20:66': 'Apple',
            'A8:66:7F': 'Apple',
            'A8:88:08': 'Apple',
            'AC:87:A3': 'Apple',
            'AC:BC:32': 'Apple',
            'AC:CF:5C': 'Apple',
            'B0:65:BD': 'Apple',
            'B4:18:D1': 'Apple',
            'B8:09:8A': 'Apple',
            'B8:41:A4': 'Apple',
            'B8:78:2E': 'Apple',
            'B8:C7:5D': 'Apple',
            'B8:E8:56': 'Apple',
            'BC:3B:AF': 'Apple',
            'BC:92:6B': 'Apple',
            'C0:1A:DA': 'Apple',
            'C0:84:7D': 'Apple',
            'C4:2C:03': 'Apple',
            'C8:2A:14': 'Apple',
            'C8:69:CD': 'Apple',
            'C8:B5:B7': 'Apple',
            'CC:08:FB': 'Apple',
            'CC:25:EF': 'Apple',
            'D0:03:4B': 'Apple',
            'D0:23:DB': 'Apple',
            'D0:A6:37': 'Apple',
            'D4:9A:20': 'Apple',
            'D8:30:62': 'Apple',
            'D8:A2:5E': 'Apple',
            'DC:2B:2A': 'Apple',
            'DC:2B:61': 'Apple',
            'DC:86:D8': 'Apple',
            'DC:9B:9C': 'Apple',
            'E0:AC:CB': 'Apple',
            'E4:25:E7': 'Apple',
            'E4:98:D6': 'Apple',
            'E4:CE:8F': 'Apple',
            'E8:04:0B': 'Apple',
            'E8:80:2E': 'Apple',
            'EC:35:86': 'Apple',
            'F0:18:98': 'Apple',
            'F0:98:9D': 'Apple',
            'F0:B4:79': 'Apple',
            'F0:DB:E2': 'Apple',
            'F4:0F:24': 'Apple',
            'F4:1B:A1': 'Apple',
            'F4:5C:89': 'Apple',
            'F8:1E:DF': 'Apple',
            'F8:27:93': 'Apple',
            'FC:25:3F': 'Apple',
            'FC:E9:98': 'Apple',
            
            # Samsung
            '00:12:FB': 'Samsung',
            '00:15:B9': 'Samsung',
            '00:16:32': 'Samsung',
            '00:16:6B': 'Samsung',
            '00:16:6C': 'Samsung',
            '00:17:C9': 'Samsung',
            '00:17:D5': 'Samsung',
            '00:18:AF': 'Samsung',
            '00:1A:8A': 'Samsung',
            '00:1B:98': 'Samsung',
            '00:1C:43': 'Samsung',
            '00:1D:25': 'Samsung',
            '00:1E:7D': 'Samsung',
            '00:1E:E1': 'Samsung',
            '00:1E:E2': 'Samsung',
            '00:21:19': 'Samsung',
            '00:21:4C': 'Samsung',
            '00:21:D1': 'Samsung',
            '00:21:D2': 'Samsung',
            '00:23:39': 'Samsung',
            '00:23:99': 'Samsung',
            '00:23:D6': 'Samsung',
            '00:23:D7': 'Samsung',
            '00:24:54': 'Samsung',
            '00:24:90': 'Samsung',
            '00:24:91': 'Samsung',
            '00:24:E9': 'Samsung',
            '00:25:38': 'Samsung',
            '00:25:66': 'Samsung',
            '00:25:67': 'Samsung',
            '00:26:37': 'Samsung',
            '00:26:5D': 'Samsung',
            '00:26:5F': 'Samsung',
            '04:18:0F': 'Samsung',
            '08:08:C2': 'Samsung',
            '08:37:3D': 'Samsung',
            '08:D4:2B': 'Samsung',
            '10:30:47': 'Samsung',
            '18:3F:47': 'Samsung',
            '1C:5A:3E': 'Samsung',
            '20:64:32': 'Samsung',
            '28:39:5E': 'Samsung',
            '28:BA:B5': 'Samsung',
            '2C:44:01': 'Samsung',
            '30:19:66': 'Samsung',
            '34:23:BA': 'Samsung',
            '34:AA:8B': 'Samsung',
            '38:0A:94': 'Samsung',
            '38:AA:3C': 'Samsung',
            '3C:5A:37': 'Samsung',
            '3C:8B:FE': 'Samsung',
            '40:0E:85': 'Samsung',
            '40:B0:FA': 'Samsung',
            '44:4E:1A': 'Samsung',
            '44:A7:CF': 'Samsung',
            '48:5A:3F': 'Samsung',
            '4C:BC:A5': 'Samsung',
            '50:01:BB': 'Samsung',
            '50:32:37': 'Samsung',
            '50:B7:C3': 'Samsung',
            '50:CC:F8': 'Samsung',
            '54:88:0E': 'Samsung',
            '54:92:BE': 'Samsung',
            '58:21:00': 'Samsung',
            '58:67:1A': 'Samsung',
            '58:C3:8B': 'Samsung',
            '5C:0A:5B': 'Samsung',
            '60:6B:BD': 'Samsung',
            '60:AF:6D': 'Samsung',
            '64:B3:10': 'Samsung',
            '68:EB:AE': 'Samsung',
            '6C:2F:2C': 'Samsung',
            '70:5A:0F': 'Samsung',
            '74:45:8A': 'Samsung',
            '78:1F:DB': 'Samsung',
            '78:47:1D': 'Samsung',
            '78:59:5E': 'Samsung',
            '7C:11:CB': 'Samsung',
            '7C:61:66': 'Samsung',
            '7C:B0:C2': 'Samsung',
            '80:18:A7': 'Samsung',
            '84:11:9E': 'Samsung',
            '84:25:DB': 'Samsung',
            '88:32:9B': 'Samsung',
            '88:9B:39': 'Samsung',
            '88:BD:45': 'Samsung',
            '8C:71:F8': 'Samsung',
            '8C:77:12': 'Samsung',
            '90:18:7C': 'Samsung',
            '94:35:0A': 'Samsung',
            '98:0C:A5': 'Samsung',
            '9C:02:98': 'Samsung',
            '9C:3A:AF': 'Samsung',
            'A0:07:98': 'Samsung',
            'A0:0B:BA': 'Samsung',
            'A0:21:95': 'Samsung',
            'A0:75:91': 'Samsung',
            'A4:EB:D3': 'Samsung',
            'AC:36:13': 'Samsung',
            'AC:5F:3E': 'Samsung',
            'B4:07:F9': 'Samsung',
            'B4:EF:39': 'Samsung',
            'BC:20:BA': 'Samsung',
            'BC:44:86': 'Samsung',
            'BC:72:B1': 'Samsung',
            'BC:79:AD': 'Samsung',
            'BC:8C:CD': 'Samsung',
            'C0:65:99': 'Samsung',
            'C4:57:6E': 'Samsung',
            'C8:14:79': 'Samsung',
            'C8:19:F7': 'Samsung',
            'C8:BA:94': 'Samsung',
            'CC:07:AB': 'Samsung',
            'CC:3A:61': 'Samsung',
            'CC:FE:3C': 'Samsung',
            'D0:17:6A': 'Samsung',
            'D0:22:BE': 'Samsung',
            'D0:59:E4': 'Samsung',
            'D0:66:7B': 'Samsung',
            'D0:DF:C7': 'Samsung',
            'D4:87:D8': 'Samsung',
            'D4:E8:B2': 'Samsung',
            'D8:31:CF': 'Samsung',
            'D8:57:EF': 'Samsung',
            'DC:71:44': 'Samsung',
            'E0:99:71': 'Samsung',
            'E4:12:1D': 'Samsung',
            'E4:40:E2': 'Samsung',
            'E4:92:FB': 'Samsung',
            'E8:03:9A': 'Samsung',
            'E8:11:32': 'Samsung',
            'E8:50:8B': 'Samsung',
            'EC:1F:72': 'Samsung',
            'EC:9B:F3': 'Samsung',
            'F0:08:D1': 'Samsung',
            'F0:25:B7': 'Samsung',
            'F4:09:D8': 'Samsung',
            'F4:7B:5E': 'Samsung',
            'F8:04:2E': 'Samsung',
            'F8:D0:BD': 'Samsung',
            'FC:00:12': 'Samsung',
            'FC:A1:3E': 'Samsung',
            
            # Xiaomi / OPPO / OnePlus
            '00:9E:C8': 'Xiaomi',
            '04:CF:4B': 'Xiaomi',
            '10:2A:B3': 'Xiaomi',
            '14:F6:5A': 'Xiaomi',
            '18:59:36': 'Xiaomi',
            '28:6C:07': 'Xiaomi',
            '34:80:B3': 'Xiaomi',
            '34:CE:00': 'Xiaomi',
            '3C:BD:3E': 'Xiaomi',
            '40:31:3C': 'Xiaomi',
            '50:8F:4C': 'Xiaomi',
            '58:44:98': 'Xiaomi',
            '5C:C3:07': 'Xiaomi',
            '64:09:80': 'Xiaomi',
            '64:90:C1': 'Xiaomi',
            '68:DF:DD': 'Xiaomi',
            '74:23:44': 'Xiaomi',
            '78:02:F8': 'Xiaomi',
            '78:11:DC': 'Xiaomi',
            '7C:1D:D9': 'Xiaomi',
            '7C:49:EB': 'Xiaomi',
            '8C:BE:BE': 'Xiaomi',
            '98:FA:E3': 'Xiaomi',
            '9C:99:A0': 'Xiaomi',
            'A0:86:C6': 'Xiaomi',
            'A4:50:46': 'Xiaomi',
            'AC:23:3F': 'Xiaomi',
            'AC:C1:EE': 'Xiaomi',
            'B0:E2:35': 'Xiaomi',
            'C4:0B:CB': 'Xiaomi',
            'D0:03:DF': 'Xiaomi',
            'D4:61:9D': 'Xiaomi',
            'D4:97:0B': 'Xiaomi',
            'DC:0B:1A': 'Xiaomi',
            'F0:B4:29': 'Xiaomi',
            'F4:8E:92': 'Xiaomi',
            'F8:28:19': 'Xiaomi',
            'FC:64:BA': 'Xiaomi',
            '38:A4:ED': 'OPPO',
            '4C:4E:03': 'OPPO',
            '8C:C8:CD': 'OPPO',
            'AC:E6:95': 'OPPO',
            'F0:79:59': 'OPPO',
            '6C:4A:85': 'OnePlus',
            'A4:56:02': 'OnePlus',
            'E8:B2:FE': 'OnePlus',
            
            # Huawei / Honor
            '00:1E:10': 'Huawei',
            '00:25:9E': 'Huawei',
            '00:46:4B': 'Huawei',
            '08:7A:4C': 'Huawei',
            '0C:96:BF': 'Huawei',
            '10:C6:1F': 'Huawei',
            '18:0F:76': 'Huawei',
            '20:08:ED': 'Huawei',
            '24:09:95': 'Huawei',
            '28:6E:D4': 'Huawei',
            '2C:AB:A4': 'Huawei',
            '34:6B:D3': 'Huawei',
            '40:4D:8E': 'Huawei',
            '44:6E:E5': 'Huawei',
            '48:46:FB': 'Huawei',
            '48:7B:6B': 'Huawei',
            '4C:54:99': 'Huawei',
            '58:2A:F7': 'Huawei',
            '5C:63:BF': 'Huawei',
            '64:3E:8C': 'Huawei',
            '6C:4B:90': 'Huawei',
            '70:72:3C': 'Huawei',
            '74:A5:28': 'Huawei',
            '78:F5:FD': 'Huawei',
            '7C:60:97': 'Huawei',
            '84:A8:E4': 'Huawei',
            '88:CF:98': 'Huawei',
            '8C:34:FD': 'Huawei',
            '90:17:AC': 'Huawei',
            '94:D9:B3': 'Huawei',
            '9C:28:EF': 'Huawei',
            'A0:F4:79': 'Huawei',
            'AC:E2:15': 'Huawei',
            'B0:91:34': 'Huawei',
            'BC:25:E0': 'Huawei',
            'C0:18:85': 'Huawei',
            'C8:14:42': 'Huawei',
            'C8:1F:66': 'Huawei',
            'CC:B1:1A': 'Huawei',
            'D0:7A:B5': 'Huawei',
            'D4:6A:A8': 'Huawei',
            'D8:49:0B': 'Huawei',
            'DC:D9:16': 'Huawei',
            'E0:19:1D': 'Huawei',
            'E4:D3:32': 'Huawei',
            'E8:CD:2D': 'Huawei',
            'F4:C7:14': 'Huawei',
            'F8:E7:1E': 'Huawei',
            
            # Google
            '00:1A:11': 'Google',
            '3C:5A:B4': 'Google',
            '54:60:09': 'Google',
            '68:C4:4D': 'Google',
            '6C:AD:F8': 'Google',
            '94:EB:2C': 'Google',
            'A4:77:33': 'Google',
            'AC:63:BE': 'Google',
            'B4:F0:AB': 'Google',
            'CC:3D:82': 'Google',
            'D4:F5:13': 'Google',
            'DC:A9:04': 'Google',
            'F4:F5:D8': 'Google',
            
            # TP-Link
            '00:27:19': 'TP-Link',
            '14:CC:20': 'TP-Link',
            '18:A6:F7': 'TP-Link',
            '1C:3B:F3': 'TP-Link',
            '30:B5:C2': 'TP-Link',
            '50:C7:BF': 'TP-Link',
            '54:A7:03': 'TP-Link',
            '60:32:B1': 'TP-Link',
            '84:16:F9': 'TP-Link',
            '90:F6:52': 'TP-Link',
            '98:DA:C4': 'TP-Link',
            'A4:2B:B0': 'TP-Link',
            'B0:4E:26': 'TP-Link',
            'C0:25:E9': 'TP-Link',
            'D8:07:B6': 'TP-Link',
            'E8:48:B8': 'TP-Link',
            'F4:EC:38': 'TP-Link',
            
            # D-Link
            '00:05:5D': 'D-Link',
            '00:0D:88': 'D-Link',
            '00:11:95': 'D-Link',
            '00:13:46': 'D-Link',
            '00:15:E9': 'D-Link',
            '00:17:9A': 'D-Link',
            '00:19:5B': 'D-Link',
            '00:1B:11': 'D-Link',
            '00:1C:F0': 'D-Link',
            '00:1E:58': 'D-Link',
            '00:21:91': 'D-Link',
            '00:22:B0': 'D-Link',
            '00:24:01': 'D-Link',
            '00:26:5A': 'D-Link',
            '14:D6:4D': 'D-Link',
            '1C:7E:E5': 'D-Link',
            '28:10:7B': 'D-Link',
            '34:08:04': 'D-Link',
            '5C:F4:AB': 'D-Link',
            '74:90:50': 'D-Link',
            '78:54:2E': 'D-Link',
            '84:C9:B2': 'D-Link',
            '90:94:E4': 'D-Link',
            'B8:A3:86': 'D-Link',
            'C0:A0:BB': 'D-Link',
            'CC:B0:DA': 'D-Link',
            'E4:6F:13': 'D-Link',
            'E8:CC:18': 'D-Link',
            'F0:7D:68': 'D-Link',
            
            # Netgear
            '00:09:5B': 'Netgear',
            '00:0F:B5': 'Netgear',
            '00:14:6C': 'Netgear',
            '00:18:4D': 'Netgear',
            '00:1B:2F': 'Netgear',
            '00:1E:2A': 'Netgear',
            '00:1F:33': 'Netgear',
            '00:22:3F': 'Netgear',
            '00:24:B2': 'Netgear',
            '00:26:F2': 'Netgear',
            '20:0C:C8': 'Netgear',
            '28:C6:8E': 'Netgear',
            '2C:30:33': 'Netgear',
            '30:46:9A': 'Netgear',
            '44:94:FC': 'Netgear',
            '84:1B:5E': 'Netgear',
            '9C:D3:6D': 'Netgear',
            'A0:04:60': 'Netgear',
            'A0:21:B7': 'Netgear',
            'A4:2B:8C': 'Netgear',
            'C0:3F:0E': 'Netgear',
            'C4:04:15': 'Netgear',
            'E0:46:9A': 'Netgear',
            
            # Raspberry Pi
            'B8:27:EB': 'Raspberry Pi',
            'DC:A6:32': 'Raspberry Pi',
            'E4:5F:01': 'Raspberry Pi',
            
            # Intel
            '00:02:B3': 'Intel',
            '00:03:47': 'Intel',
            '00:04:23': 'Intel',
            '00:07:E9': 'Intel',
            '00:0C:F1': 'Intel',
            '00:0E:0C': 'Intel',
            '00:11:11': 'Intel',
            '00:12:F0': 'Intel',
            '00:13:02': 'Intel',
            '00:13:20': 'Intel',
            '00:13:CE': 'Intel',
            '00:13:E8': 'Intel',
            '00:15:00': 'Intel',
            '00:15:17': 'Intel',
            '00:16:6F': 'Intel',
            '00:16:76': 'Intel',
            '00:16:EA': 'Intel',
            '00:16:EB': 'Intel',
            '00:18:DE': 'Intel',
            '00:19:D1': 'Intel',
            '00:19:D2': 'Intel',
            '00:1B:21': 'Intel',
            '00:1B:77': 'Intel',
            '00:1C:BF': 'Intel',
            '00:1D:E0': 'Intel',
            '00:1D:E1': 'Intel',
            '00:1E:64': 'Intel',
            '00:1E:65': 'Intel',
            '00:1E:67': 'Intel',
            '00:1F:3A': 'Intel',
            '00:1F:3B': 'Intel',
            '00:1F:3C': 'Intel',
            '00:21:5C': 'Intel',
            '00:21:5D': 'Intel',
            '00:21:6A': 'Intel',
            '00:21:6B': 'Intel',
            '00:22:FA': 'Intel',
            '00:22:FB': 'Intel',
            '00:23:14': 'Intel',
            '00:23:15': 'Intel',
            '00:24:D6': 'Intel',
            '00:24:D7': 'Intel',
            '00:25:64': 'Intel',
            '00:26:C6': 'Intel',
            '00:26:C7': 'Intel',
            '08:11:96': 'Intel',
            '0C:8B:FD': 'Intel',
            '34:02:86': 'Intel',
            '3C:A9:F4': 'Intel',
            '48:45:20': 'Intel',
            '4C:34:88': 'Intel',
            '68:05:CA': 'Intel',
            '74:E5:43': 'Intel',
            '7C:7A:91': 'Intel',
            '84:3A:4B': 'Intel',
            '94:65:9C': 'Intel',
            'A4:34:D9': 'Intel',
            'B0:C0:90': 'Intel',
            'C4:85:08': 'Intel',
            'D0:50:99': 'Intel',
            'E4:A7:A0': 'Intel',
            
            # Microsoft
            '00:0D:3A': 'Microsoft',
            '00:12:5A': 'Microsoft',
            '00:15:5D': 'Microsoft',
            '00:17:FA': 'Microsoft',
            '00:1D:D8': 'Microsoft',
            '00:50:F2': 'Microsoft',
            '18:60:24': 'Microsoft',
            '28:18:78': 'Microsoft',
            '40:9C:28': 'Microsoft',
            '50:1A:C5': 'Microsoft',
            '7C:ED:8D': 'Microsoft',
            '98:5F:D3': 'Microsoft',
            'A0:CE:C8': 'Microsoft',
            'C8:9C:DC': 'Microsoft',
            'E0:0E:DA': 'Microsoft',
            'E8:B2:AC': 'Microsoft',
            'F4:A7:39': 'Microsoft',
        }
        
        # Port-based service identification
        self.port_services = {
            21: {'service': 'FTP', 'type': 'file_transfer', 'risk': 'medium'},
            22: {'service': 'SSH', 'type': 'remote_access', 'risk': 'low'},
            23: {'service': 'Telnet', 'type': 'remote_access', 'risk': 'high'},
            25: {'service': 'SMTP', 'type': 'email', 'risk': 'low'},
            53: {'service': 'DNS', 'type': 'network', 'risk': 'low'},
            80: {'service': 'HTTP', 'type': 'web', 'risk': 'low'},
            110: {'service': 'POP3', 'type': 'email', 'risk': 'medium'},
            135: {'service': 'RPC', 'type': 'windows', 'risk': 'high'},
            139: {'service': 'NetBIOS', 'type': 'windows', 'risk': 'high'},
            143: {'service': 'IMAP', 'type': 'email', 'risk': 'medium'},
            443: {'service': 'HTTPS', 'type': 'web', 'risk': 'low'},
            445: {'service': 'SMB', 'type': 'file_sharing', 'risk': 'high'},
            993: {'service': 'IMAPS', 'type': 'email', 'risk': 'low'},
            995: {'service': 'POP3S', 'type': 'email', 'risk': 'low'},
            1433: {'service': 'MSSQL', 'type': 'database', 'risk': 'high'},
            3306: {'service': 'MySQL', 'type': 'database', 'risk': 'high'},
            3389: {'service': 'RDP', 'type': 'remote_access', 'risk': 'high'},
            5432: {'service': 'PostgreSQL', 'type': 'database', 'risk': 'high'},
            5900: {'service': 'VNC', 'type': 'remote_access', 'risk': 'medium'},
            8080: {'service': 'HTTP-Proxy', 'type': 'web', 'risk': 'low'},
        }
        
        # Device type patterns based on hostname and ports
        self.device_patterns = {
            'router': {
                'hostname': ['router', 'gateway', 'modem', 'dlink', 'netgear', 'tplink', 'asus'],
                'ports': [80, 443, 53],
                'icon': '🌐'
            },
            'smartphone': {
                'hostname': ['android', 'iphone', 'phone', 'mobile', 'samsung', 'xiaomi', 'oppo', 'oneplus'],
                'vendors': ['Apple', 'Samsung', 'Xiaomi', 'OPPO', 'OnePlus', 'Huawei', 'Google'],
                'icon': '📱'
            },
            'laptop': {
                'hostname': ['laptop', 'macbook', 'notebook', 'thinkpad'],
                'vendors': ['Apple', 'Dell', 'HP', 'Lenovo', 'Intel'],
                'icon': '💻'
            },
            'desktop': {
                'hostname': ['desktop', 'pc', 'workstation', 'imac'],
                'ports': [135, 139, 445, 3389],
                'icon': '🖥️'
            },
            'iot': {
                'hostname': ['esp', 'arduino', 'sensor', 'camera', 'smart', 'alexa', 'nest'],
                'vendors': ['Raspberry Pi'],
                'icon': '🔌'
            },
            'server': {
                'hostname': ['server', 'nas', 'storage'],
                'ports': [22, 80, 443, 3306, 5432, 1433],
                'icon': '🖧'
            },
            'printer': {
                'hostname': ['printer', 'hp', 'canon', 'epson', 'brother'],
                'ports': [631, 9100],
                'icon': '🖨️'
            },
            'tv': {
                'hostname': ['tv', 'smarttv', 'roku', 'firetv', 'chromecast'],
                'icon': '📺'
            },
            'vm': {
                'vendors': ['VMware', 'Oracle VirtualBox', 'QEMU/KVM', 'Xen', 'Microsoft'],
                'icon': '🔲'
            }
        }
    
    def get_vendor_from_mac(self, mac_address):
        """Get vendor from MAC address OUI"""
        if not mac_address or mac_address == 'Unknown':
            return 'Unknown'
        
        # Extract OUI (first 3 octets)
        try:
            oui = ':'.join(mac_address.upper().split(':')[:3])
            return self.mac_vendors.get(oui, 'Unknown')
        except (ValueError, IndexError):
            return 'Unknown'
    
    def identify_device_type(self, device):
        """Identify device type based on multiple factors"""
        hostname = device.get('hostname', '').lower()
        vendor = device.get('vendor', '')
        open_ports = device.get('open_ports', [])
        
        scores = {}
        
        for device_type, patterns in self.device_patterns.items():
            score = 0
            
            # Check hostname patterns
            if 'hostname' in patterns:
                for pattern in patterns['hostname']:
                    if pattern in hostname:
                        score += 3
            
            # Check vendor patterns
            if 'vendors' in patterns:
                if vendor in patterns['vendors']:
                    score += 2
            
            # Check port patterns
            if 'ports' in patterns:
                matching_ports = set(open_ports) & set(patterns['ports'])
                score += len(matching_ports)
            
            if score > 0:
                scores[device_type] = score
        
        # Return the device type with highest score
        if scores:
            best_type = max(scores, key=scores.get)
            return {
                'type': best_type,
                'icon': self.device_patterns[best_type]['icon'],
                'confidence': min(100, scores[best_type] * 20)
            }
        
        return {
            'type': 'unknown',
            'icon': '❓',
            'confidence': 0
        }
    
    def get_services_info(self, open_ports):
        """Get detailed service information for open ports"""
        services = []
        total_risk_score = 0
        
        for port in open_ports:
            if port in self.port_services:
                service_info = self.port_services[port].copy()
                service_info['port'] = port
                services.append(service_info)
                
                # Calculate risk score
                risk_values = {'low': 1, 'medium': 3, 'high': 5}
                total_risk_score += risk_values.get(service_info['risk'], 1)
        
        return {
            'services': services,
            'risk_score': min(100, total_risk_score * 5),
            'high_risk_count': len([s for s in services if s['risk'] == 'high'])
        }
    
    def get_os_hint(self, device):
        """Guess operating system from available information"""
        vendor = device.get('vendor', '')
        hostname = device.get('hostname', '').lower()
        open_ports = device.get('open_ports', [])
        
        # Apple devices
        if vendor == 'Apple':
            if any(x in hostname for x in ['iphone', 'ipad']):
                return 'iOS'
            return 'macOS'
        
        # Android manufacturers
        if vendor in ['Samsung', 'Xiaomi', 'OPPO', 'OnePlus', 'Huawei', 'Google']:
            return 'Android'
        
        # Windows indicators
        if any(port in open_ports for port in [135, 139, 445, 3389]):
            return 'Windows'
        
        # Linux/Unix indicators
        if 22 in open_ports and 445 not in open_ports:
            if vendor == 'Raspberry Pi':
                return 'Linux (Raspberry Pi OS)'
            return 'Linux/Unix'
        
        return 'Unknown'
    
    def analyze_device(self, device):
        """Perform comprehensive device analysis"""
        # Get vendor from MAC
        if 'vendor' not in device or device['vendor'] == 'Unknown':
            device['vendor'] = self.get_vendor_from_mac(device.get('mac', ''))
        
        # Identify device type
        device_type_info = self.identify_device_type(device)
        device['device_type'] = device_type_info['type']
        device['device_icon'] = device_type_info['icon']
        device['type_confidence'] = device_type_info['confidence']
        
        # Get services information
        if 'open_ports' in device:
            services_info = self.get_services_info(device['open_ports'])
            device['services'] = services_info['services']
            device['risk_score'] = services_info['risk_score']
            device['high_risk_services'] = services_info['high_risk_count']
        
        # Guess OS
        device['os_hint'] = self.get_os_hint(device)
        
        # Generate a friendly name if hostname is unknown
        if device.get('hostname') == 'Unknown' or not device.get('hostname'):
            device['friendly_name'] = f"{device['device_icon']} {device['vendor']} {device['device_type'].title()}"
        else:
            device['friendly_name'] = device['hostname']
        
        return device

# ============================================================================
# THREAT INTELLIGENCE SYSTEM
# ============================================================================
class ThreatIntelligence:
    """Advanced threat intelligence and IP reputation system"""
    
    def __init__(self):
        # Known malicious IP patterns and threat indicators
        self.threat_database = {
            'malicious_ips': set(),
            'suspicious_ips': set(),
            'blocked_countries': set(),
            'threat_scores': defaultdict(int)
        }
        
        # Common attack patterns
        self.attack_patterns = {
            'port_scan': {'threshold': 5, 'timeframe': 60},  # 5 ports in 60s
            'brute_force': {'threshold': 10, 'timeframe': 300},  # 10 attempts in 5m
            'ddos': {'threshold': 100, 'timeframe': 60}  # 100 requests in 60s
        }
        
        # IP activity tracking
        self.ip_activity = defaultdict(lambda: {
            'first_seen': None,
            'last_seen': None,
            'connection_attempts': 0,
            'ports_targeted': set(),
            'threat_level': 'low'
        })
    
    def analyze_ip(self, ip_address, activity_type='connection'):
        """Analyze IP address for threat indicators"""
        threat_score = 0
        indicators = []
        
        # Check if IP is in known threat databases
        if ip_address in self.threat_database['malicious_ips']:
            threat_score += 50
            indicators.append('known_malicious')
        
        if ip_address in self.threat_database['suspicious_ips']:
            threat_score += 25
            indicators.append('suspicious_activity')
        
        # Analyze activity patterns
        activity = self.ip_activity[ip_address]
        activity['last_seen'] = datetime.now().isoformat()
        if not activity['first_seen']:
            activity['first_seen'] = activity['last_seen']
        
        activity['connection_attempts'] += 1
        
        # Port scanning detection
        if len(activity['ports_targeted']) >= self.attack_patterns['port_scan']['threshold']:
            threat_score += 30
            indicators.append('port_scanning')
        
        # Brute force detection
        if activity['connection_attempts'] >= self.attack_patterns['brute_force']['threshold']:
            threat_score += 40
            indicators.append('brute_force_attempt')
        
        # Determine threat level
        if threat_score >= 70:
            activity['threat_level'] = 'critical'
        elif threat_score >= 40:
            activity['threat_level'] = 'high'
        elif threat_score >= 20:
            activity['threat_level'] = 'medium'
        else:
            activity['threat_level'] = 'low'
        
        return {
            'ip': ip_address,
            'threat_score': min(100, threat_score),
            'threat_level': activity['threat_level'],
            'indicators': indicators,
            'activity': activity
        }
    
    def add_threat_ip(self, ip_address, threat_type='malicious'):
        """Add IP to threat database"""
        if threat_type == 'malicious':
            self.threat_database['malicious_ips'].add(ip_address)
        else:
            self.threat_database['suspicious_ips'].add(ip_address)
    
    def get_threat_summary(self):
        """Get overall threat intelligence summary"""
        return {
            'total_malicious_ips': len(self.threat_database['malicious_ips']),
            'total_suspicious_ips': len(self.threat_database['suspicious_ips']),
            'active_monitoring': len(self.ip_activity),
            'high_threat_ips': len([ip for ip, data in self.ip_activity.items() 
                                    if data['threat_level'] in ['high', 'critical']])
        }

# ============================================================================
# DEVICE TRACKING AND HISTORY
# ============================================================================
class DeviceTracker:
    """Track device history and changes over time"""
    
    def __init__(self, db_path):
        self.db_path = db_path
        self.init_device_history_db()
        self.device_cache = {}
    
    def init_device_history_db(self):
        """Initialize device history database"""
        try:
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()
                
                # Device history table
                cursor.execute('''
                    CREATE TABLE IF NOT EXISTS device_history (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        mac_address TEXT NOT NULL,
                        ip_address TEXT,
                        hostname TEXT,
                        vendor TEXT,
                        device_type TEXT,
                        first_seen TEXT NOT NULL,
                        last_seen TEXT NOT NULL,
                        total_appearances INTEGER DEFAULT 1,
                        status TEXT DEFAULT 'active'
                    )
                ''')
                
                # Device changes table
                cursor.execute('''
                    CREATE TABLE IF NOT EXISTS device_changes (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        mac_address TEXT NOT NULL,
                        change_type TEXT NOT NULL,
                        old_value TEXT,
                        new_value TEXT,
                        timestamp TEXT NOT NULL
                    )
                ''')
                
                conn.commit()
        except Exception as e:
            logging.error(f"Device history DB initialization failed: {e}")
    
    def track_device(self, device):
        """Track device appearance and changes"""
        try:
            mac = device.get('mac', 'Unknown')
            if mac == 'Unknown':
                return
            
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()
                
                # Check if device exists
                cursor.execute(
                    'SELECT * FROM device_history WHERE mac_address = ?',
                    (mac,)
                )
                existing = cursor.fetchone()
                
                current_time = datetime.now().isoformat()
                
                if existing:
                    # Update existing device
                    device_id = existing[0]
                    old_ip = existing[2]
                    old_hostname = existing[3]
                    
                    # Check for IP change
                    if device.get('ip') != old_ip:
                        self._log_device_change(
                            mac, 'ip_change', old_ip, device.get('ip')
                        )
                    
                    # Check for hostname change
                    if device.get('hostname') != old_hostname:
                        self._log_device_change(
                            mac, 'hostname_change', old_hostname, 
                            device.get('hostname')
                        )
                    
                    # Update last seen and appearance count
                    cursor.execute('''
                        UPDATE device_history 
                        SET ip_address = ?, hostname = ?, last_seen = ?,
                            total_appearances = total_appearances + 1,
                            status = 'active'
                        WHERE mac_address = ?
                    ''', (device.get('ip'), device.get('hostname'), 
                          current_time, mac))
                else:
                    # New device
                    cursor.execute('''
                        INSERT INTO device_history 
                        (mac_address, ip_address, hostname, vendor, 
                         device_type, first_seen, last_seen)
                        VALUES (?, ?, ?, ?, ?, ?, ?)
                    ''', (mac, device.get('ip'), device.get('hostname'),
                          device.get('vendor'), device.get('device_type'),
                          current_time, current_time))
                    
                    self._log_device_change(
                        mac, 'new_device', None, 
                        f"{device.get('friendly_name', 'Unknown')}"
                    )
                
                conn.commit()
                
        except Exception as e:
            logging.error(f"Error tracking device: {e}")
    
    def _log_device_change(self, mac, change_type, old_value, new_value):
        """Log device change to database"""
        try:
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()
                cursor.execute('''
                    INSERT INTO device_changes 
                    (mac_address, change_type, old_value, new_value, timestamp)
                    VALUES (?, ?, ?, ?, ?)
                ''', (mac, change_type, old_value, new_value,
                      datetime.now().isoformat()))
                conn.commit()
        except Exception as e:
            logging.error(f"Error logging device change: {e}")
    
    def mark_offline_devices(self, active_macs):
        """Mark devices that haven't been seen as offline"""
        try:
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()
                
                # Get all active devices
                cursor.execute(
                    'SELECT mac_address FROM device_history WHERE status = "active"'
                )
                all_active = [row[0] for row in cursor.fetchall()]
                
                # Mark missing devices as offline
                for mac in all_active:
                    if mac not in active_macs:
                        cursor.execute(
                            'UPDATE device_history SET status = "offline" '
                            'WHERE mac_address = ?',
                            (mac,)
                        )
                        self._log_device_change(
                            mac, 'went_offline', 'active', 'offline'
                        )
                
                conn.commit()
        except Exception as e:
            logging.error(f"Error marking offline devices: {e}")
    
    def get_device_history(self, mac_address):
        """Get history for specific device"""
        try:
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()
                
                # Get device info
                cursor.execute(
                    'SELECT * FROM device_history WHERE mac_address = ?',
                    (mac_address,)
                )
                device_info = cursor.fetchone()
                
                # Get change history
                cursor.execute('''
                    SELECT change_type, old_value, new_value, timestamp
                    FROM device_changes
                    WHERE mac_address = ?
                    ORDER BY timestamp DESC
                    LIMIT 50
                ''', (mac_address,))
                changes = cursor.fetchall()
                
                return {
                    'device_info': device_info,
                    'changes': changes
                }
        except Exception as e:
            logging.error(f"Error getting device history: {e}")
            return None

# ============================================================================
# NETWORK TOPOLOGY MAPPER
# ============================================================================
class NetworkTopology:
    """Map and visualize network topology"""
    
    def __init__(self):
        self.topology = {
            'gateway': None,
            'subnets': [],
            'devices': [],
            'connections': []
        }
    
    def build_topology(self, network_info, devices):
        """Build network topology map"""
        self.topology['gateway'] = {
            'ip': network_info.get('gateway'),
            'interface': network_info.get('interface'),
            'type': 'router'
        }
        
        self.topology['subnets'].append({
            'subnet': network_info.get('subnet'),
            'netmask': network_info.get('netmask'),
            'device_count': len(devices)
        })
        
        # Categorize devices by type
        device_categories = defaultdict(list)
        for device in devices:
            device_type = device.get('device_type', 'unknown')
            device_categories[device_type].append(device)
        
        self.topology['devices'] = dict(device_categories)
        
        return self.topology
    
    def get_topology_summary(self):
        """Get topology summary"""
        device_counts = {}
        for device_type, devices in self.topology.get('devices', {}).items():
            device_counts[device_type] = len(devices)
        
        return {
            'gateway': self.topology.get('gateway'),
            'total_subnets': len(self.topology.get('subnets', [])),
            'device_counts': device_counts,
            'total_devices': sum(device_counts.values())
        }

# ============================================================================
# INTEGRATED MODULE CLASSES
# ============================================================================
class IntegratedCyberDefenseSystem:
    """
    All-in-one cybersecurity system with integrated modules
    """
    
    def __init__(self):
        # Core system state
        self.system_status = "initializing"
        self.threat_score = 0
        self.active_threats = []
        self.blocked_ips = set()
        self.event_queue = []
        self.metrics = {
            'threats_detected': 0,
            'alerts_sent': 0,
            'scans_completed': 0,
            'ips_blocked': 0
        }
        
        # Device identification database
        self.device_identifier = DeviceIdentifier()
        
        # Database
        self.db_path = os.path.join(
            os.path.dirname(__file__), 'database', 'khetrapal.db'
        )
        self.init_database()
        
        # Advanced systems
        self.threat_intelligence = ThreatIntelligence()
        self.device_tracker = DeviceTracker(self.db_path)
        self.network_topology = NetworkTopology()
        
        # Settings
        self.settings = self.load_default_settings()
        self.load_settings()
        
        # Network scanning
        self.network_info = {}
        self.connected_devices = []
        self.scanning = False
        
        # Firewall
        self.firewall_rules = []
        self.is_windows = os.name == 'nt'
        
        # Honeypot
        self.honeypot_active = False
        self.honeypot_ports = []
        self.honeypot_listeners = []
        self.honeypot_logs = []
        self.attackers = defaultdict(dict)
        
        # Reverse shell detection
        self.reverse_shell_monitoring = False
        self.reverse_shell_alerts = []
        self.monitoring_thread = None
        
        # Alert system
        self.alert_history = []
        self.alert_config = self.load_alert_config()
        
        # Report generation
        self.reports = []
        
        # Event processing
        self.event_processor_running = False
        self.event_thread = None
        
        logging.info("Khetrapal v3.5 Cyber Defense Protocol initialized")
        self.system_status = "ready"

    # ========================================================================
    # DATABASE METHODS
    # ========================================================================
    
    def init_database(self):
        """Initialize SQLite database"""
        try:
            os.makedirs(os.path.dirname(self.db_path), exist_ok=True)
            
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()
                
                # Security events table
                cursor.execute('''
                    CREATE TABLE IF NOT EXISTS security_events (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        timestamp TEXT NOT NULL,
                        event_type TEXT NOT NULL,
                        severity TEXT NOT NULL,
                        source_ip TEXT,
                        target TEXT,
                        description TEXT,
                        details TEXT
                    )
                ''')
                
                # Scan results table
                cursor.execute('''
                    CREATE TABLE IF NOT EXISTS scan_results (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        timestamp TEXT NOT NULL,
                        scan_type TEXT NOT NULL,
                        results TEXT,
                        device_count INTEGER
                    )
                ''')
                
                # Blocked IPs table
                cursor.execute('''
                    CREATE TABLE IF NOT EXISTS blocked_ips (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        ip_address TEXT UNIQUE NOT NULL,
                        reason TEXT,
                        timestamp TEXT NOT NULL,
                        status TEXT DEFAULT 'active'
                    )
                ''')
                
                conn.commit()
                logging.info("Database initialized successfully")
                
        except Exception as e:
            logging.error(f"Database initialization failed: {e}")

    def log_security_event(self, event_type, severity, source_ip=None,
                           target=None, description="", details=None):
        """Log a security event to database"""
        try:
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()
                cursor.execute('''
                    INSERT INTO security_events
                    (timestamp, event_type, severity, source_ip, target,
                     description, details)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                ''', (
                    datetime.now().isoformat(),
                    event_type,
                    severity,
                    source_ip,
                    target,
                    description,
                    json.dumps(details) if details else None
                ))
                conn.commit()
        except Exception as e:
            logging.error(f"Error logging security event: {e}")

    def save_scan_results(self, scan_type, results):
        """Save scan results to database"""
        try:
            device_count = (
                len(results.get('devices', []))
                if isinstance(results, dict) else 0
            )
            
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()
                cursor.execute('''
                    INSERT INTO scan_results (timestamp, scan_type,
                                             results, device_count)
                    VALUES (?, ?, ?, ?)
                ''', (
                    datetime.now().isoformat(),
                    scan_type,
                    json.dumps(results),
                    device_count
                ))
                conn.commit()
                self.metrics['scans_completed'] += 1
        except Exception as e:
            logging.error(f"Error saving scan results: {e}")

    # ========================================================================
    # SETTINGS METHODS
    # ========================================================================
    
    def load_default_settings(self):
        """Load default settings"""
        return {
            'application': {
                'name': 'Khetrapal v3.5',
                'version': '3.5.0',
                'theme': 'dark',
                'auto_start': False
            },
            'security': {
                'firewall_enabled': True,
                'auto_block_threats': True,
                'honeypot_enabled': True,
                'honeypot_ports': [22, 80, 443, 3389],
                'reverse_shell_detection': True,
                'block_threshold_attempts': 3
            },
            'scanning': {
                'auto_scan_network': True,
                'scan_interval_hours': 24,
                'deep_scan_enabled': True
            },
            'alerts': {
                'email_enabled': False,
                'real_time_alerts': True,
                'alert_severity_threshold': 'medium'
            }
        }

    def load_settings(self):
        """Load settings from file"""
        settings_file = os.path.join(
            os.path.dirname(__file__), 'config', 'settings.json'
        )
        try:
            if os.path.exists(settings_file):
                with open(settings_file, 'r') as f:
                    saved_settings = json.load(f)
                    # Merge with defaults
                    for section, values in saved_settings.items():
                        if section in self.settings:
                            self.settings[section].update(values)
        except Exception as e:
            logging.warning(f"Could not load settings: {e}")

    def save_settings(self):
        """Save settings to file"""
        settings_file = os.path.join(
            os.path.dirname(__file__), 'config', 'settings.json'
        )
        try:
            os.makedirs(os.path.dirname(settings_file), exist_ok=True)
            with open(settings_file, 'w') as f:
                json.dump(self.settings, f, indent=2)
        except Exception as e:
            logging.error(f"Could not save settings: {e}")

    def get_setting(self, key, default=None):
        """Get a setting value using dot notation"""
        keys = key.split('.')
        value = self.settings
        for k in keys:
            if isinstance(value, dict) and k in value:
                value = value[k]
            else:
                return default
        return value

    def set_setting(self, key, value):
        """Set a setting value using dot notation"""
        keys = key.split('.')
        settings = self.settings
        for k in keys[:-1]:
            if k not in settings:
                settings[k] = {}
            settings = settings[k]
        settings[keys[-1]] = value
        self.save_settings()

    # ========================================================================
    # NETWORK SCANNING METHODS
    # ========================================================================
    
    def get_network_info(self):
        """Get comprehensive network information"""
        try:
            gateways = netifaces.gateways()
            default_gateway = gateways.get('default', {}).get(
                netifaces.AF_INET)

            if default_gateway:
                gateway_ip, interface = default_gateway
            else:
                gateway_ip, interface = None, None

            if interface:
                addresses = netifaces.ifaddresses(interface)
                inet_info = addresses.get(netifaces.AF_INET, [{}])[0]
                local_ip = inet_info.get('addr')
                netmask = inet_info.get('netmask')

                if local_ip and netmask:
                    network = ipaddress.IPv4Network(
                        f"{local_ip}/{netmask}", strict=False)
                    subnet = str(network)
                else:
                    subnet = None
            else:
                local_ip, subnet = None, None

            self.network_info = {
                'local_ip': local_ip,
                'gateway': gateway_ip,
                'interface': interface,
                'subnet': subnet,
                'netmask': netmask
            }

            return self.network_info

        except Exception as e:
            logging.error(f"Error getting network info: {e}")
            return {}

    def scan_network(self):
        """Scan network for connected devices"""
        if self.scanning:
            return self.connected_devices

        self.scanning = True
        devices = []

        try:
            network_info = self.get_network_info()
            subnet = network_info.get('subnet')

            if not subnet:
                logging.warning("Could not determine subnet for scanning")
                return devices

            logging.info(f"Scanning network: {subnet}")
            devices = self._arp_scan(subnet)

            # Port scan and identify detected devices
            logging.info(f"Discovered {len(devices)} devices, starting identification...")
            active_macs = []
            
            for idx, device in enumerate(devices):
                try:
                    # Port scanning with enhanced detection
                    device['open_ports'] = self._quick_port_scan(device['ip'])
                    device['last_seen'] = datetime.now().isoformat()
                    
                    # Comprehensive device identification
                    device = self.device_identifier.analyze_device(device)
                    
                    # Track device in history
                    if device.get('mac') != 'Unknown':
                        self.device_tracker.track_device(device)
                        active_macs.append(device['mac'])
                    
                    # Analyze IP for threats
                    threat_analysis = self.threat_intelligence.analyze_ip(
                        device['ip'], 'scan'
                    )
                    device['threat_analysis'] = threat_analysis
                    
                    # Update device in list
                    devices[idx] = device
                    
                    logging.info(
                        f"  [{idx+1}/{len(devices)}] {device['ip']} -> "
                        f"{device.get('device_icon', '❓')} "
                        f"{device.get('friendly_name', 'Unknown')} "
                        f"[{device.get('device_type', 'unknown')}] "
                        f"Risk: {device.get('risk_score', 0)} | "
                        f"Threat: {threat_analysis['threat_level']}"
                    )
                except Exception as e:
                    logging.error(f"Error identifying device {device.get('ip', 'unknown')}: {e}")
                    # Ensure device has minimum required fields
                    device.setdefault('device_type', 'unknown')
                    device.setdefault('device_icon', '❓')
                    device.setdefault('friendly_name', device.get('hostname', 'Unknown Device'))
                    device.setdefault('risk_score', 0)
                    device.setdefault('services', [])
            
            # Mark devices that went offline
            self.device_tracker.mark_offline_devices(active_macs)
            
            # Build network topology
            topology = self.network_topology.build_topology(
                network_info, devices
            )

            self.connected_devices = devices
            logging.info(f"Network scan complete: {len(devices)} devices identified")
            logging.info(f"Topology: {topology.get('gateway', {}).get('ip')} gateway, "
                        f"{len(topology.get('devices', {}))} device types")
            
            # Emit network scan completion event
            self.emit_event('network_scan_complete', {
                'results': {
                    'devices': devices,
                    'scan_time': datetime.now().isoformat(),
                    'device_count': len(devices)
                }
            })

        except Exception as e:
            logging.error(f"Error during network scan: {e}")
        finally:
            self.scanning = False

        return devices

    def _arp_scan(self, subnet):
        """Perform ARP scan to discover devices"""
        devices = []

        try:
            if ARP is None or Ether is None or srp is None:
                return self._ping_scan(subnet)

            arp_request = ARP(pdst=subnet)
            broadcast = Ether(dst="ff:ff:ff:ff:ff:ff")
            arp_request_broadcast = broadcast / arp_request

            answered_list = srp(arp_request_broadcast, timeout=2,
                                verbose=False)[0]

            for element in answered_list:
                device = {
                    'ip': element[1].psrc,
                    'mac': element[1].hwsrc,
                    'hostname': self._get_hostname(element[1].psrc),
                    'vendor': 'Unknown'
                }
                devices.append(device)

        except Exception as e:
            logging.error(f"ARP scan failed: {e}")
            return self._ping_scan(subnet)

        return devices

    def _ping_scan(self, subnet):
        """Fallback ping scan for device discovery"""
        devices = []
        try:
            network = ipaddress.IPv4Network(subnet, strict=False)
            for ip in list(network.hosts())[:50]:  # Limit to first 50 IPs
                if self._ping_host(str(ip)):
                    device = {
                        'ip': str(ip),
                        'mac': 'Unknown',
                        'hostname': self._get_hostname(str(ip)),
                        'vendor': 'Unknown'
                    }
                    devices.append(device)
        except Exception as e:
            logging.error(f"Ping scan failed: {e}")
        return devices

    def _ping_host(self, ip):
        """Ping a single host"""
        try:
            if os.name == 'nt':
                result = subprocess.run(
                    ['ping', '-n', '1', '-w', '1000', ip],
                    capture_output=True, text=True
                )
            else:
                result = subprocess.run(
                    ['ping', '-c', '1', '-W', '1', ip],
                    capture_output=True, text=True
                )
            return result.returncode == 0
        except (subprocess.SubprocessError, OSError):
            return False

    def _get_hostname(self, ip):
        """Get hostname for IP address"""
        try:
            return socket.gethostbyaddr(ip)[0]
        except (socket.herror, socket.gaierror, OSError):
            return 'Unknown'

    def _quick_port_scan(self, ip):
        """Enhanced port scan with banner grabbing and service detection"""
        common_ports = [
            21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443,
            993, 995, 1433, 3306, 3389, 5432, 5900, 8080
        ]
        open_ports = []
        
        for port in common_ports:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(0.5)
                result = sock.connect_ex((ip, port))
                if result == 0:
                    open_ports.append(port)
                    
                    # Try to grab banner for additional service info
                    try:
                        sock.settimeout(1.0)
                        if port in [21, 22, 23, 25, 110, 143]:
                            banner = sock.recv(1024).decode(
                                'utf-8', errors='ignore').strip()
                            if banner:
                                banner_preview = banner[:100]
                                logging.debug(
                                    f"Banner from {ip}:{port} - {banner_preview}"
                                )
                    except Exception:
                        pass
                sock.close()
            except (socket.error, OSError):
                pass
        
        return open_ports

    # ========================================================================
    # FIREWALL METHODS
    # ========================================================================
    
    def get_firewall_status(self):
        """Get current firewall status"""
        try:
            if self.is_windows:
                return self._get_windows_firewall_status()
            else:
                return self._get_linux_firewall_status()
        except Exception as e:
            logging.error(f"Error getting firewall status: {e}")
            return {
                'active': False,
                'blocked_count': len(self.blocked_ips),
                'error': str(e)
            }

    def _get_windows_firewall_status(self):
        """Get Windows firewall status"""
        try:
            result = subprocess.run(
                ['netsh', 'advfirewall', 'show', 'allprofiles', 'state'],
                capture_output=True, text=True, check=False)
            active = 'ON' in result.stdout
            
            return {
                'active': active,
                'blocked_count': len(self.blocked_ips),
                'rules': self.firewall_rules,
                'blocked_ips': list(self.blocked_ips)
            }
        except Exception as e:
            return {'active': False, 'error': str(e)}

    def _get_linux_firewall_status(self):
        """Get Linux firewall status"""
        try:
            result = subprocess.run(
                ['ufw', 'status'], capture_output=True, text=True, check=False)
            active = 'Status: active' in result.stdout
            
            return {
                'active': active,
                'blocked_count': len(self.blocked_ips),
                'rules': self.firewall_rules,
                'blocked_ips': list(self.blocked_ips)
            }
        except Exception as e:
            return {'active': False, 'error': str(e)}

    def block_ip(self, ip_address, reason="Manual block"):
        """Block an IP address"""
        try:
            if ip_address in self.blocked_ips:
                logging.warning(f"IP {ip_address} is already blocked")
                return True

            if self.is_windows:
                success = self._block_ip_windows(ip_address)
            else:
                success = self._block_ip_linux(ip_address)

            if success:
                self.blocked_ips.add(ip_address)
                self.metrics['ips_blocked'] += 1
                
                # Save to database
                try:
                    with sqlite3.connect(self.db_path) as conn:
                        cursor = conn.cursor()
                        cursor.execute('''
                            INSERT OR REPLACE INTO blocked_ips
                            (ip_address, reason, timestamp)
                            VALUES (?, ?, ?)
                        ''', (ip_address, reason, datetime.now().isoformat()))
                        conn.commit()
                except Exception as e:
                    logging.error(f"Error saving blocked IP to database: {e}")
                
                # Emit firewall block event
                self.emit_event('firewall_block', {
                    'ip': ip_address,
                    'reason': reason,
                    'timestamp': datetime.now().isoformat()
                })
                
                logging.info(
                    f"Successfully blocked IP: {ip_address} "
                    f"(reason: {reason})")
                return True
            else:
                logging.error(f"Failed to block IP: {ip_address}")
                return False

        except Exception as e:
            logging.error(f"Error blocking IP {ip_address}: {e}")
            return False

    def _block_ip_windows(self, ip_address):
        """Block IP address on Windows"""
        try:
            # Create inbound rule
            cmd_in = [
                'netsh', 'advfirewall', 'firewall', 'add', 'rule',
                f'name=Khetrapal_Block_{ip_address}_IN',
                'dir=in', 'action=block', f'remoteip={ip_address}'
            ]
            
            # Create outbound rule
            cmd_out = [
                'netsh', 'advfirewall', 'firewall', 'add', 'rule',
                f'name=Khetrapal_Block_{ip_address}_OUT',
                'dir=out', 'action=block', f'remoteip={ip_address}'
            ]

            result_in = subprocess.run(cmd_in, capture_output=True, text=True)
            result_out = subprocess.run(
                cmd_out, capture_output=True, text=True)

            return result_in.returncode == 0 and result_out.returncode == 0

        except Exception as e:
            logging.error(f"Windows firewall block error: {e}")
            return False

    def _block_ip_linux(self, ip_address):
        """Block IP address on Linux"""
        try:
            cmd = ['sudo', 'ufw', 'deny', 'from', ip_address]
            result = subprocess.run(cmd, capture_output=True, text=True)
            return result.returncode == 0
        except Exception as e:
            logging.error(f"Linux firewall block error: {e}")
            return False

    def unblock_ip(self, ip_address):
        """Unblock an IP address"""
        try:
            if ip_address not in self.blocked_ips:
                return True

            if self.is_windows:
                success = self._unblock_ip_windows(ip_address)
            else:
                success = self._unblock_ip_linux(ip_address)

            if success:
                self.blocked_ips.discard(ip_address)
                logging.info(f"Successfully unblocked IP: {ip_address}")
                return True

        except Exception as e:
            logging.error(f"Error unblocking IP {ip_address}: {e}")
            return False

    def _unblock_ip_windows(self, ip_address):
        """Unblock IP address on Windows"""
        try:
            cmd_in = [
                'netsh', 'advfirewall', 'firewall', 'delete', 'rule',
                f'name=Khetrapal_Block_{ip_address}_IN'
            ]
            cmd_out = [
                'netsh', 'advfirewall', 'firewall', 'delete', 'rule',
                f'name=Khetrapal_Block_{ip_address}_OUT'
            ]

            result_in = subprocess.run(cmd_in, capture_output=True, text=True)
            result_out = subprocess.run(
                cmd_out, capture_output=True, text=True)

            return result_in.returncode == 0 and result_out.returncode == 0
        except Exception as e:
            logging.error(f"Windows firewall unblock error: {e}")
            return False

    def _unblock_ip_linux(self, ip_address):
        """Unblock IP address on Linux"""
        try:
            cmd = ['sudo', 'ufw', 'delete', 'deny', 'from', ip_address]
            result = subprocess.run(cmd, capture_output=True, text=True)
            return result.returncode == 0
        except Exception as e:
            logging.error(f"Linux firewall unblock error: {e}")
            return False

    # ========================================================================
    # HONEYPOT METHODS
    # ========================================================================
    
    def start_honeypot(self, ports):
        """Start honeypot on specified ports"""
        if self.honeypot_active:
            self.stop_honeypot()

        self.honeypot_ports = ports
        self.honeypot_active = True
        self.honeypot_listeners = []

        for port in ports:
            listener_thread = threading.Thread(
                target=self._start_honeypot_listener,
                args=(port,),
                daemon=True
            )
            listener_thread.start()
            self.honeypot_listeners.append(listener_thread)

        logging.info(f"Honeypot started on ports: {ports}")

    def stop_honeypot(self):
        """Stop honeypot"""
        self.honeypot_active = False
        logging.info("Honeypot stopped")

    def _start_honeypot_listener(self, port):
        """Start listener for a specific port"""
        try:
            server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            server_socket.bind(('0.0.0.0', port))
            server_socket.listen(5)
            server_socket.settimeout(1.0)

            logging.info(f"Honeypot listening on port {port}")

            while self.honeypot_active:
                try:
                    client_socket, address = server_socket.accept()
                    attacker_ip = address[0]
                    
                    # Handle connection in separate thread
                    threading.Thread(
                        target=self._handle_honeypot_connection,
                        args=(attacker_ip, port, client_socket),
                        daemon=True
                    ).start()

                except socket.timeout:
                    continue
                except Exception as e:
                    if self.honeypot_active:
                        logging.error(
                            f"Error in honeypot listener for port {port}: {e}")

        except Exception as e:
            logging.error(
                f"Error starting honeypot listener for port {port}: {e}")

    def _handle_honeypot_connection(self, attacker_ip, port, client_socket):
        """Handle incoming connection to honeypot"""
        try:
            timestamp = datetime.now().isoformat()

            # Log the attack attempt
            log_entry = (
                f"Honeypot interaction from {attacker_ip} on port {port}")
            self.honeypot_logs.append({
                'timestamp': timestamp,
                'message': log_entry
            })
            logging.warning(log_entry)

            # Track attacker
            if attacker_ip not in self.attackers:
                self.attackers[attacker_ip] = {
                    'ip': attacker_ip,
                    'firstSeen': timestamp,
                    'attempts': 0,
                    'targetPorts': set()
                }

            attacker = self.attackers[attacker_ip]
            attacker['attempts'] += 1
            attacker['lastSeen'] = timestamp
            attacker['targetPorts'].add(port)

            # Emit honeypot interaction event
            self.emit_event('honeypot_interaction', {
                'source_ip': attacker_ip,
                'target_port': port,
                'timestamp': timestamp,
                'connection_type': 'tcp'
            })

            # Auto-block attacker after multiple attempts
            threshold = self.get_setting(
                'security.block_threshold_attempts', 3)
            if attacker['attempts'] >= threshold:
                if self.get_setting('security.auto_block_threats', True):
                    self.block_ip(attacker_ip, "honeypot_interaction")

            client_socket.close()

        except Exception as e:
            logging.error(f"Error handling honeypot connection: {e}")

    def get_honeypot_status(self):
        """Get honeypot status"""
        return {
            'active': self.honeypot_active,
            'ports': self.honeypot_ports,
            'attackers_detected': len(self.attackers),
            'logs_count': len(self.honeypot_logs),
            'connections': sum(
                attacker.get('attempts', 0)
                for attacker in self.attackers.values()
            )
        }

    # ========================================================================
    # REVERSE SHELL DETECTION METHODS
    # ========================================================================
    
    def start_reverse_shell_detection(self):
        """Start reverse shell detection"""
        if self.reverse_shell_monitoring:
            return True

        self.reverse_shell_monitoring = True
        self.monitoring_thread = threading.Thread(
            target=self._monitor_reverse_shells,
            daemon=True
        )
        self.monitoring_thread.start()
        logging.info("Reverse shell detection started")
        return True

    def stop_reverse_shell_detection(self):
        """Stop reverse shell detection"""
        self.reverse_shell_monitoring = False
        if self.monitoring_thread:
            self.monitoring_thread.join(timeout=5)
        logging.info("Reverse shell detection stopped")
        return True

    def _monitor_reverse_shells(self):
        """Monitor for reverse shell connections"""
        while self.reverse_shell_monitoring:
            try:
                self._check_suspicious_connections()
                time.sleep(5)  # Check every 5 seconds
            except Exception as e:
                logging.error(f"Error in reverse shell monitoring: {e}")

    def _check_suspicious_connections(self):
        """Check for suspicious network connections"""
        try:
            connections = psutil.net_connections(kind='inet')
            
            for conn in connections:
                if conn.status == 'ESTABLISHED' and conn.raddr:
                    # Check for suspicious patterns
                    if self._is_suspicious_connection(conn):
                        self._handle_suspicious_connection(conn)

        except Exception as e:
            logging.error(f"Error checking connections: {e}")

    def _is_suspicious_connection(self, conn):
        """Determine if a connection is suspicious"""
        try:
            # Get process info
            if conn.pid:
                try:
                    process = psutil.Process(conn.pid)
                    process_name = process.name().lower()
                    
                    # Suspicious process names
                    suspicious_processes = [
                        'cmd.exe', 'powershell.exe', 'bash', 'sh',
                        'nc.exe', 'netcat', 'socat'
                    ]
                    
                    # Check if it's a shell process with external connection
                    is_suspicious = any(
                        susp in process_name for susp in suspicious_processes)
                    if is_suspicious:
                        remote_ip = conn.raddr.ip
                        
                        # Check if connecting to external IP
                        if not self._is_local_ip(remote_ip):
                            return True
                            
                except psutil.NoSuchProcess:
                    pass
                    
        except Exception:
            pass
            
        return False

    def _is_local_ip(self, ip):
        """Check if IP is local/private"""
        try:
            ip_obj = ipaddress.ip_address(ip)
            return ip_obj.is_private or ip_obj.is_loopback
        except (ipaddress.AddressValueError, ValueError):
            return False

    def _handle_suspicious_connection(self, conn):
        """Handle a suspicious connection"""
        try:
            process = psutil.Process(conn.pid)
            alert = {
                'timestamp': datetime.now().isoformat(),
                'process': process.name(),
                'pid': conn.pid,
                'local_addr': f"{conn.laddr.ip}:{conn.laddr.port}",
                'remote_addr': f"{conn.raddr.ip}:{conn.raddr.port}",
                'status': conn.status
            }
            
            self.reverse_shell_alerts.append(alert)
            
            # Emit reverse shell detection event
            self.emit_event('reverse_shell_detected', {
                'connection': alert
            })
            
            # Auto-block if enabled
            if self.get_setting('security.auto_block_threats', True):
                self.block_ip(conn.raddr.ip, "reverse_shell_detected")
            
            logging.critical(
                f"POTENTIAL REVERSE SHELL: {process.name()} -> "
                f"{conn.raddr.ip}:{conn.raddr.port}")

        except Exception as e:
            logging.error(f"Error handling suspicious connection: {e}")

    def get_reverse_shell_alerts(self):
        """Get reverse shell alerts"""
        return self.reverse_shell_alerts[-50:]  # Return last 50 alerts

    # ========================================================================
    # ALERT SYSTEM METHODS
    # ========================================================================
    
    def load_alert_config(self):
        """Load alert configuration"""
        return {
            'email': {
                'enabled': False,
                'smtp_server': '',
                'smtp_port': 587,
                'username': '',
                'password': '',
                'from_email': '',
                'to_emails': []
            }
        }

    def send_alert(self, alert_data):
        """Send alert through configured channels"""
        try:
            alert_entry = {
                'timestamp': datetime.now().isoformat(),
                'id': len(self.alert_history) + 1,
                **alert_data
            }
            self.alert_history.append(alert_entry)
            
            # Keep only last 100 alerts
            if len(self.alert_history) > 100:
                self.alert_history = self.alert_history[-100:]
            
            self.metrics['alerts_sent'] += 1
            
            # Send email if configured
            if self.alert_config['email']['enabled']:
                self._send_email_alert(alert_data)
            
            logging.info(f"Alert sent: {alert_data.get('title', 'Unknown')}")
            return True

        except Exception as e:
            logging.error(f"Error sending alert: {e}")
            return False

    def _send_email_alert(self, alert_data):
        """Send alert via email"""
        try:
            config = self.alert_config['email']
            
            msg = MIMEMultipart()
            msg['From'] = config['from_email']
            msg['To'] = ', '.join(config['to_emails'])
            alert_title = alert_data.get('title', 'Security Alert')
            msg['Subject'] = f"Khetrapal Alert: {alert_title}"
            
            body = f"""
            Security Alert from Khetrapal v3.5
            
            Title: {alert_data.get('title', 'Unknown')}
            Severity: {alert_data.get('severity', 'Unknown')}
            Description: {alert_data.get('description', 'No description')}
            Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
            
            Details:
            {json.dumps(alert_data.get('details', {}), indent=2)}
            """
            
            msg.attach(MIMEText(body, 'plain'))
            
            server = smtplib.SMTP(config['smtp_server'], config['smtp_port'])
            if config.get('use_tls', True):
                server.starttls()
            
            server.login(config['username'], config['password'])
            server.sendmail(
                config['from_email'], config['to_emails'], msg.as_string())
            server.quit()
            
            return True

        except Exception as e:
            logging.error(f"Email alert failed: {e}")
            return False

    def get_alert_history(self, limit=50):
        """Get recent alert history"""
        return self.alert_history[-limit:]

    # ========================================================================
    # EVENT SYSTEM METHODS
    # ========================================================================
    
    def emit_event(self, event_type, data):
        """Emit an event for processing"""
        event = {
            'type': event_type,
            'data': data,
            'timestamp': datetime.now(),
            'id': len(self.event_queue) + 1
        }
        
        self.event_queue.append(event)
        self._process_event_immediately(event)

    def _process_event_immediately(self, event):
        """Process an event immediately"""
        try:
            event_type = event['type']
            data = event['data']
            
            if event_type == 'threat_detected':
                self._handle_threat_detection(data)
            elif event_type == 'network_scan_complete':
                self._handle_network_scan_complete(data)
            elif event_type == 'honeypot_interaction':
                self._handle_honeypot_interaction(data)
            elif event_type == 'firewall_block':
                self._handle_firewall_block(data)
            elif event_type == 'reverse_shell_detected':
                self._handle_reverse_shell_detection(data)

        except Exception as e:
            logging.error(f"Error processing event: {e}")

    def _handle_threat_detection(self, data):
        """Handle threat detection events"""
        threat = {
            'id': len(self.active_threats) + 1,
            'type': data.get('threat_type', 'unknown'),
            'severity': data.get('severity', 'medium'),
            'source_ip': data.get('source_ip'),
            'target': data.get('target'),
            'description': data.get('description', ''),
            'timestamp': datetime.now(),
            'status': 'active'
        }
        
        self.active_threats.append(threat)
        self._update_threat_score(threat['severity'])
        self.metrics['threats_detected'] += 1
        
        # Log to database
        self.log_security_event(
            event_type='threat_detected',
            severity=threat['severity'],
            source_ip=threat['source_ip'],
            target=threat['target'],
            description=threat['description'],
            details=data
        )
        
        # Send alert
        alert_data = {
            'title': f"Threat Detected: {threat['type']}",
            'description': threat['description'],
            'severity': threat['severity'],
            'details': {
                'Source IP': threat['source_ip'],
                'Target': threat['target'],
                'Threat ID': threat['id']
            }
        }
        self.send_alert(alert_data)
        
        logging.warning(
            f"Threat detected: {threat['type']} from {threat['source_ip']}")

    def _handle_network_scan_complete(self, data):
        """Handle network scan completion"""
        scan_results = data.get('results', {})
        self.save_scan_results('network', scan_results)
        
        # Check for suspicious devices
        devices = scan_results.get('devices', [])
        for device in devices:
            open_ports = device.get('open_ports', [])
            suspicious_ports = [22, 23, 135, 139, 445, 1433, 3389, 5900]
            
            if any(port in suspicious_ports for port in open_ports):
                self.emit_event('threat_detected', {
                    'threat_type': 'suspicious_device',
                    'severity': 'medium',
                    'source_ip': device.get('ip'),
                    'target': 'network',
                    'description': (
                        f"Device with suspicious open ports: {open_ports}")
                })

    def _handle_honeypot_interaction(self, data):
        """Handle honeypot interactions"""
        # Already handled in honeypot methods
        pass

    def _handle_firewall_block(self, data):
        """Handle firewall block events"""
        # Already handled in firewall methods
        pass

    def _handle_reverse_shell_detection(self, data):
        """Handle reverse shell detection"""
        connection = data.get('connection', {})
        
        self.emit_event('threat_detected', {
            'threat_type': 'reverse_shell',
            'severity': 'critical',
            'source_ip': connection.get('remote_addr', '').split(':')[0],
            'target': connection.get('process'),
            'description': (
                f"Reverse shell detected: {connection.get('process')} -> "
                f"{connection.get('remote_addr')}")
        })

    def _update_threat_score(self, severity):
        """Update the overall threat score"""
        severity_scores = {'low': 1, 'medium': 3, 'high': 7, 'critical': 10}
        score_increase = severity_scores.get(severity, 1)
        self.threat_score = min(100, self.threat_score + score_increase)
        
        # Update system status
        if self.threat_score >= 70:
            self.system_status = "critical"
        elif self.threat_score >= 40:
            self.system_status = "elevated"
        elif self.threat_score >= 20:
            self.system_status = "warning"
        else:
            self.system_status = "normal"


    # ========================================================================
    # SYSTEM STATUS METHODS
    # ========================================================================
    
    def get_comprehensive_status(self):
        """Get comprehensive system status"""
        # Get real-time system metrics
        try:
            cpu_percent = psutil.cpu_percent(interval=1)
            memory = psutil.virtual_memory()
            network_io = psutil.net_io_counters()
            
            system_health = {
                'cpu': cpu_percent,
                'memory': memory.percent,
                'network': min(100, (network_io.bytes_sent + 
                                   network_io.bytes_recv) / 
                              (1024 * 1024 * 1024) * 10),  # Simplified metric
                'disk': (psutil.disk_usage('/').percent if os.name != 'nt' 
                        else psutil.disk_usage('C:\\').percent)
            }
        except Exception as e:
            logging.error(f"Error getting system metrics: {e}")
            system_health = {
                'cpu': 0,
                'memory': 0,
                'network': 0,
                'disk': 0
            }
        
        return {
            'timestamp': datetime.now().isoformat(),
            'system_status': self.system_status,
            'threat_score': self.threat_score,
            'system_health': system_health,
            'network': {
                'info': self.network_info,
                'connected_devices': len(self.connected_devices),
                'devices': self.connected_devices
            },
            'firewall': {
                'active': self.get_firewall_status().get('active', False),
                'blocked_count': len(self.blocked_ips),
                'blocked_ips': list(self.blocked_ips)
            },
            'honeypot': self.get_honeypot_status(),
            'reverse_shell': {
                'monitoring': self.reverse_shell_monitoring,
                'alerts': len(self.reverse_shell_alerts)
            },
            'threat_intelligence': self.threat_intelligence.get_threat_summary(),
            'network_topology': self.network_topology.get_topology_summary(),
            'alerts': {
                'recent': self.get_alert_history(10),
                'total_sent': self.metrics['alerts_sent']
            },
            'threats': {
                'active': len(self.active_threats),
                'total_detected': self.metrics['threats_detected']
            },
            'metrics': self.metrics
        }

# ============================================================================
# INITIALIZE INTEGRATED SYSTEM
# ============================================================================

# Global state for Flask app
app_state = {
    'scanning': False,
    'logs': []
}

# Initialize the integrated cyber defense system
cyber_defense = IntegratedCyberDefenseSystem()

# Global state for Flask app
def log_message(message):
    """Add a message to the logs"""
    timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    log_entry = f"[{timestamp}] {message}"
    app_state['logs'].append(log_entry)
    if len(app_state['logs']) > 100:
        app_state['logs'] = app_state['logs'][-100:]
    logging.info(message)

# ============================================================================
# FLASK API ENDPOINTS
# ============================================================================

@app.route('/health', methods=['GET'])
def health_check():
    """Health check endpoint"""
    return jsonify({
        'status': 'healthy',
        'timestamp': datetime.now().isoformat(),
        'version': '3.5.0'
    })

    # Global state for Flask app
@app.route('/api/status', methods=['GET'])
def get_system_status():
    """Get comprehensive system status"""
    try:
        return jsonify(cyber_defense.get_comprehensive_status())
    except Exception as e:
        logging.error(f"Error getting system status: {e}")
        return jsonify({'error': str(e)}), 500

# Network endpoints
@app.route('/api/network/info', methods=['GET'])
def api_get_network_info():
    """Get network information"""
    try:
        return jsonify(cyber_defense.get_network_info())
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/network/scan', methods=['POST'])
def api_scan_network():
    """Scan network for connected devices"""
    try:
        devices = cyber_defense.scan_network()
        return jsonify({'devices': devices, 'status': 'completed'})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/network/devices', methods=['GET'])
def api_get_connected_devices():
    """Get connected devices"""
    try:
        return jsonify({'devices': cyber_defense.connected_devices})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# Firewall endpoints
@app.route('/api/firewall/status', methods=['GET'])
def api_get_firewall_status():
    """Get firewall status"""
    try:
        return jsonify(cyber_defense.get_firewall_status())
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/firewall/block', methods=['POST'])
def api_block_ip():
    """Block an IP address"""
    try:
        data = request.get_json()
        ip = data.get('ip')
        reason = data.get('reason', 'Manual block')
        
        if not ip:
            return jsonify({'error': 'IP address required'}), 400
        
        success = cyber_defense.block_ip(ip, reason)
        return jsonify({'success': success, 'ip': ip})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/firewall/unblock', methods=['POST'])
def api_unblock_ip():
    """Unblock an IP address"""
    try:
        data = request.get_json()
        ip = data.get('ip')
        
        if not ip:
            return jsonify({'error': 'IP address required'}), 400
        
        success = cyber_defense.unblock_ip(ip)
        return jsonify({'success': success, 'ip': ip})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/firewall/blocked', methods=['GET'])
def api_get_blocked_ips():
    """Get blocked IP addresses"""
    try:
        return jsonify({'blocked_ips': list(cyber_defense.blocked_ips)})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# Honeypot endpoints
@app.route('/api/honeypot/status', methods=['GET'])
def api_get_honeypot_status():
    """Get honeypot status"""
    try:
        return jsonify(cyber_defense.get_honeypot_status())
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/honeypot/start', methods=['POST'])
def api_start_honeypot():
    """Start honeypot"""
    try:
        data = request.get_json()
        ports = data.get('ports', [22, 80, 443])
        
        cyber_defense.start_honeypot(ports)
        return jsonify({'status': 'started', 'ports': ports})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/honeypot/stop', methods=['POST'])
def api_stop_honeypot():
    """Stop honeypot"""
    try:
        cyber_defense.stop_honeypot()
        return jsonify({'status': 'stopped'})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/honeypot/logs', methods=['GET'])
def api_get_honeypot_logs():
    """Get honeypot logs"""
    try:
        return jsonify({'logs': cyber_defense.honeypot_logs[-50:]})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# Reverse shell detection endpoints
@app.route('/api/security/reverse-shell/start', methods=['POST'])
def api_start_reverse_shell_detection():
    """Start reverse shell detection"""
    try:
        success = cyber_defense.start_reverse_shell_detection()
        return jsonify({'status': 'started' if success else 'failed'})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/security/reverse-shell/stop', methods=['POST'])
def api_stop_reverse_shell_detection():
    """Stop reverse shell detection"""
    try:
        success = cyber_defense.stop_reverse_shell_detection()
        return jsonify({'status': 'stopped' if success else 'failed'})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/security/reverse-shell/alerts', methods=['GET'])
def api_get_reverse_shell_alerts():
    """Get reverse shell alerts"""
    try:
        return jsonify({'alerts': cyber_defense.get_reverse_shell_alerts()})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# Alert endpoints
@app.route('/api/alerts', methods=['GET'])
def api_get_alerts():
    """Get alerts"""
    try:
        limit = request.args.get('limit', 50, type=int)
        return jsonify({'alerts': cyber_defense.get_alert_history(limit)})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/alerts/test', methods=['POST'])
def api_test_alert():
    """Test alert system"""
    try:
        alert_data = {
            'title': 'Test Alert',
            'description': 'This is a test alert from Khetrapal',
            'severity': 'low',
            'details': {'test': True}
        }
        success = cyber_defense.send_alert(alert_data)
        return jsonify({'success': success})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# Settings endpoints
@app.route('/api/settings', methods=['GET'])
def api_get_settings():
    """Get settings"""
    try:
        return jsonify(cyber_defense.settings)
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/settings', methods=['PUT'])
def api_update_settings():
    """Update settings"""
    try:
        data = request.get_json()
        for key, value in data.items():
            cyber_defense.set_setting(key, value)
        return jsonify({'success': True})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# Threat endpoints
@app.route('/api/threats/active', methods=['GET'])
def api_get_active_threats():
    """Get active threats"""
    try:
        return jsonify({
            'threats': cyber_defense.active_threats,
            'count': len(cyber_defense.active_threats),
            'threat_score': cyber_defense.threat_score
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# Logs endpoint
@app.route('/api/logs', methods=['GET'])
def api_get_logs():
    """Get application logs"""
    try:
        limit = request.args.get('limit', 100, type=int)
        return jsonify({'logs': app_state['logs'][-limit:]})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# ============================================================================
# ENHANCED API ENDPOINTS
# ============================================================================

# Threat Intelligence endpoints
@app.route('/api/threat-intelligence/summary', methods=['GET'])
def api_threat_intelligence_summary():
    """Get threat intelligence summary"""
    try:
        summary = cyber_defense.threat_intelligence.get_threat_summary()
        return jsonify(summary)
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/threat-intelligence/analyze-ip', methods=['POST'])
def api_analyze_ip():
    """Analyze specific IP for threats"""
    try:
        data = request.get_json()
        ip_address = data.get('ip')
        if not ip_address:
            return jsonify({'error': 'IP address required'}), 400
        
        analysis = cyber_defense.threat_intelligence.analyze_ip(ip_address)
        return jsonify(analysis)
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# Device tracking endpoints
@app.route('/api/devices/history/<mac_address>', methods=['GET'])
def api_device_history(mac_address):
    """Get device history"""
    try:
        history = cyber_defense.device_tracker.get_device_history(mac_address)
        if history:
            return jsonify(history)
        return jsonify({'error': 'Device not found'}), 404
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/devices/all-history', methods=['GET'])
def api_all_devices_history():
    """Get all devices from history"""
    try:
        with sqlite3.connect(cyber_defense.db_path) as conn:
            cursor = conn.cursor()
            cursor.execute('''
                SELECT mac_address, ip_address, hostname, vendor, 
                       device_type, first_seen, last_seen, 
                       total_appearances, status
                FROM device_history
                ORDER BY last_seen DESC
                LIMIT 100
            ''')
            devices = cursor.fetchall()
            
            device_list = []
            for device in devices:
                device_list.append({
                    'mac': device[0],
                    'ip': device[1],
                    'hostname': device[2],
                    'vendor': device[3],
                    'device_type': device[4],
                    'first_seen': device[5],
                    'last_seen': device[6],
                    'appearances': device[7],
                    'status': device[8]
                })
            
            return jsonify({'devices': device_list})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# Network topology endpoint
@app.route('/api/network/topology', methods=['GET'])
def api_network_topology():
    """Get network topology"""
    try:
        topology = cyber_defense.network_topology.topology
        summary = cyber_defense.network_topology.get_topology_summary()
        return jsonify({
            'topology': topology,
            'summary': summary
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# Enhanced scan endpoint with more details
@app.route('/api/scan/enhanced', methods=['POST'])
def api_enhanced_scan():
    """Perform enhanced network scan"""
    try:
        log_message("Starting enhanced network scan...")
        devices = cyber_defense.scan_network()
        
        # Get additional intelligence
        threat_summary = cyber_defense.threat_intelligence.get_threat_summary()
        topology_summary = cyber_defense.network_topology.get_topology_summary()
        
        return jsonify({
            'success': True,
            'devices': devices,
            'device_count': len(devices),
            'threat_intelligence': threat_summary,
            'topology': topology_summary,
            'timestamp': datetime.now().isoformat()
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# Device statistics endpoint
@app.route('/api/devices/statistics', methods=['GET'])
def api_device_statistics():
    """Get device statistics"""
    try:
        with sqlite3.connect(cyber_defense.db_path) as conn:
            cursor = conn.cursor()
            
            # Get device type distribution
            cursor.execute('''
                SELECT device_type, COUNT(*) as count
                FROM device_history
                WHERE status = 'active'
                GROUP BY device_type
            ''')
            device_types = {row[0]: row[1] for row in cursor.fetchall()}
            
            # Get vendor distribution
            cursor.execute('''
                SELECT vendor, COUNT(*) as count
                FROM device_history
                WHERE status = 'active'
                GROUP BY vendor
                ORDER BY count DESC
                LIMIT 10
            ''')
            vendors = {row[0]: row[1] for row in cursor.fetchall()}
            
            # Get recent changes
            cursor.execute('''
                SELECT change_type, COUNT(*) as count
                FROM device_changes
                WHERE timestamp > datetime('now', '-7 days')
                GROUP BY change_type
            ''')
            recent_changes = {row[0]: row[1] for row in cursor.fetchall()}
            
            return jsonify({
                'device_types': device_types,
                'top_vendors': vendors,
                'recent_changes': recent_changes
            })
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# Security insights endpoint
@app.route('/api/security/insights', methods=['GET'])
def api_security_insights():
    """Get security insights and recommendations"""
    try:
        insights = []
        
        # Check for high-risk devices
        high_risk = [d for d in cyber_defense.connected_devices 
                     if d.get('risk_score', 0) > 50]
        if high_risk:
            insights.append({
                'type': 'warning',
                'category': 'high_risk_devices',
                'message': f"{len(high_risk)} device(s) with high risk scores detected",
                'count': len(high_risk),
                'severity': 'high'
            })
        
        # Check for devices with high-risk services
        high_risk_services = [d for d in cyber_defense.connected_devices 
                              if d.get('high_risk_services', 0) > 0]
        if high_risk_services:
            insights.append({
                'type': 'warning',
                'category': 'risky_services',
                'message': f"{len(high_risk_services)} device(s) running high-risk services",
                'count': len(high_risk_services),
                'severity': 'medium'
            })
        
        # Check threat intelligence
        threat_summary = cyber_defense.threat_intelligence.get_threat_summary()
        if threat_summary['high_threat_ips'] > 0:
            insights.append({
                'type': 'alert',
                'category': 'threat_detected',
                'message': f"{threat_summary['high_threat_ips']} high-threat IP(s) detected",
                'count': threat_summary['high_threat_ips'],
                'severity': 'critical'
            })
        
        # Check for new devices
        with sqlite3.connect(cyber_defense.db_path) as conn:
            cursor = conn.cursor()
            cursor.execute('''
                SELECT COUNT(*) FROM device_changes
                WHERE change_type = 'new_device'
                AND timestamp > datetime('now', '-24 hours')
            ''')
            new_devices_count = cursor.fetchone()[0]
            
            if new_devices_count > 0:
                insights.append({
                    'type': 'info',
                    'category': 'new_devices',
                    'message': f"{new_devices_count} new device(s) joined in last 24 hours",
                    'count': new_devices_count,
                    'severity': 'low'
                })
        
        return jsonify({
            'insights': insights,
            'total': len(insights)
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# ============================================================================
# APPLICATION STARTUP
# ============================================================================

if __name__ == '__main__':
    try:
        # Start reverse shell detection if enabled
        if cyber_defense.get_setting('security.reverse_shell_detection', True):
            cyber_defense.start_reverse_shell_detection()
        
        # Start honeypot if enabled
        if cyber_defense.get_setting('security.honeypot_enabled', True):
            honeypot_ports = cyber_defense.get_setting('security.honeypot_ports', [22, 80, 443])
            cyber_defense.start_honeypot(honeypot_ports)
        
        log_message("Khetrapal v3.5 Cyber Defense Protocol starting...")
        log_message("Database initialized successfully")
        log_message("Reverse shell detection started")
        log_message("Backend server ready")
        
        # Run Flask app
        app.run(host='0.0.0.0', port=5000, debug=False)
        
    except KeyboardInterrupt:
        logging.info("Shutting down Khetrapal...")
        cyber_defense.stop_reverse_shell_detection()
        cyber_defense.stop_honeypot()
    except Exception as e:
        logging.error(f"Application startup failed: {e}")
        sys.exit(1)
