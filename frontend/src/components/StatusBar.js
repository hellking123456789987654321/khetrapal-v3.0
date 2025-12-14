import React from 'react';
import { Activity, Shield, Lock, Eye, Wifi, AlertTriangle } from 'lucide-react';

const StatusBar = ({ systemStatus }) => {
  const statusItems = [
    {
      icon: Activity,
      label: 'System',
      value: 'ACTIVE',
      color: 'text-green-400'
    },
    {
      icon: Shield,
      label: 'Scanning',
      value: systemStatus.scanning ? 'RUNNING' : systemStatus.automaticScan ? 'AUTO' : 'IDLE',
      color: systemStatus.scanning ? 'text-blue-400' : systemStatus.automaticScan ? 'text-green-400' : 'text-gray-400'
    },
    {
      icon: Lock,
      label: 'Firewall',
      value: systemStatus.firewall ? 'ACTIVE' : 'INACTIVE',
      color: systemStatus.firewall ? 'text-green-400' : 'text-red-400'
    },
    {
      icon: Eye,
      label: 'Honeypot',
      value: systemStatus.honeypot ? 'DEPLOYED' : 'INACTIVE',
      color: systemStatus.honeypot ? 'text-green-400' : 'text-gray-400'
    },
    {
      icon: Wifi,
      label: 'Devices',
      value: systemStatus.connectedDevices.toString(),
      color: 'text-cyber-400'
    },
    {
      icon: AlertTriangle,
      label: 'Threats',
      value: systemStatus.threatsDetected.toString(),
      color: systemStatus.threatsDetected > 0 ? 'text-red-400' : 'text-green-400'
    }
  ];

  return (
    <div className="fixed bottom-0 left-0 right-0 h-12 bg-dark-900/95 backdrop-blur-md border-t border-cyber-400/30 flex items-center justify-between px-6">
      <div className="flex items-center space-x-8">
        {statusItems.map((item, index) => {
          const Icon = item.icon;
          return (
            <div key={index} className="flex items-center space-x-2">
              <Icon className={`w-4 h-4 ${item.color}`} />
              <span className="text-xs text-cyber-400">{item.label}:</span>
              <span className={`text-xs font-semibold ${item.color}`}>{item.value}</span>
            </div>
          );
        })}
      </div>
      
      <div className="flex items-center space-x-4">
        <div className="text-xs text-cyber-400">
          Khetrapal v3.5.0 | CPU: 12% | RAM: 256MB | Uptime: 2h 45m
        </div>
      </div>
    </div>
  );
};

export default StatusBar;
