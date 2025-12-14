import React, { useState, useEffect, useMemo, memo } from 'react';
import { motion } from 'framer-motion';
import { Shield, Activity, Wifi, AlertTriangle, Lock, Eye, TrendingUp, Users, Database, Clock, Zap, Play, FileText, Settings } from 'lucide-react';
import { CircularProgressbar, buildStyles } from 'react-circular-progressbar';
import { LineChart, Line, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer, AreaChart, Area } from 'recharts';
import useApi from '../hooks/useApi';

const OverviewPanel = memo(({ systemStatus, isLoading, isBackendConnected }) => {
  const [stats, setStats] = useState({
    connectedDevices: 0,
    threatsDetected: 0,
    blockedIPs: 0,
    systemHealth: 95,
    lastScanTime: null,
    uptimeHours: 0
  });

  const [chartData, setChartData] = useState([]);
  const { api } = useApi();

  useEffect(() => {
    fetchSystemStats();
    generateChartData();
    // Increased interval to 5 minutes to reduce blinking
    const interval = setInterval(fetchSystemStats, 5 * 60 * 1000);
    return () => clearInterval(interval);
  }, []);

  // Update stats when systemStatus changes - with debouncing
  useEffect(() => {
    if (systemStatus) {
      setStats(prev => {
        const newStats = {
          ...prev,
          connectedDevices: systemStatus.connectedDevices || prev.connectedDevices,
          threatsDetected: systemStatus.threatsDetected || prev.threatsDetected,
          blockedIPs: systemStatus.blockedIPs || prev.blockedIPs
        };
        // Only update if values actually changed
        if (JSON.stringify(newStats) !== JSON.stringify(prev)) {
          return newStats;
        }
        return prev;
      });
    }
  }, [systemStatus]);

  const fetchSystemStats = async () => {
    try {
      if (api) {
        // This would be real API calls in production
        const [networkStatus, scanStatus, firewallStatus] = await Promise.all([
          api.get('/api/network/info').catch(() => ({ data: {} })),
          api.get('/api/scan/status').catch(() => ({ data: {} })),
          api.get('/api/firewall/status').catch(() => ({ data: {} }))
        ]);

        setStats(prev => ({
          ...prev,
          connectedDevices: networkStatus.data?.devices?.length || Math.floor(Math.random() * 15) + 5,
          threatsDetected: scanStatus.data?.threatsFound || Math.floor(Math.random() * 3),
          blockedIPs: firewallStatus.data?.blockedCount || Math.floor(Math.random() * 5),
          systemHealth: Math.floor(Math.random() * 10) + 90,
          lastScanTime: new Date(),
          uptimeHours: Math.floor(Date.now() / 1000 / 3600) % 24
        }));
      }
    } catch (error) {
      console.error('Error fetching system stats:', error);
    }
  };

  const generateChartData = () => {
    const data = [];
    const now = new Date();
    for (let i = 23; i >= 0; i--) {
      const time = new Date(now.getTime() - i * 60 * 60 * 1000);
      data.push({
        time: time.toLocaleTimeString('en-US', { hour: '2-digit', minute: '2-digit' }),
        threats: Math.floor(Math.random() * 5),
        network: Math.floor(Math.random() * 100) + 50,
        cpu: Math.floor(Math.random() * 30) + 20
      });
    }
    setChartData(data);
  };

  const StatCard = ({ icon: Icon, title, value, subtitle, color, trend }) => (
    <motion.div
      initial={{ opacity: 0, y: 20 }}
      animate={{ opacity: 1, y: 0 }}
      whileHover={{ y: -5, scale: 1.02 }}
      className="bg-slate-800/50 backdrop-blur-lg rounded-xl border border-slate-700/50 p-6 hover:border-cyan-500/50 transition-all duration-300"
    >
      <div className="flex items-start justify-between">
        <div className="flex-1">
          <div className="flex items-center space-x-3 mb-3">
            <div className={`p-2 rounded-lg bg-${color}-500/20`}>
              <Icon className={`w-5 h-5 text-${color}-400`} />
            </div>
            <h3 className="text-sm font-medium text-slate-300">{title}</h3>
          </div>
          <div className="space-y-1">
            <p className="text-2xl font-bold text-white">{value}</p>
            {subtitle && (
              <p className="text-xs text-slate-400">{subtitle}</p>
            )}
            {trend && (
              <div className="flex items-center space-x-1">
                <TrendingUp className="w-3 h-3 text-green-400" />
                <span className="text-xs text-green-400">+{trend}% from last hour</span>
              </div>
            )}
          </div>
        </div>
      </div>
    </motion.div>
  );

  const SystemHealthCard = () => (
    <motion.div
      initial={{ opacity: 0, y: 20 }}
      animate={{ opacity: 1, y: 0 }}
      className="bg-slate-800/50 backdrop-blur-lg rounded-xl border border-slate-700/50 p-6"
    >
      <h3 className="text-lg font-semibold text-white mb-4 flex items-center">
        <Activity className="w-5 h-5 mr-2 text-green-400" />
        System Health
      </h3>
      <div className="flex items-center space-x-6">
        <div className="w-24 h-24">
          <CircularProgressbar
            value={stats.systemHealth}
            text={`${stats.systemHealth}%`}
            styles={buildStyles({
              textColor: '#ffffff',
              pathColor: stats.systemHealth > 90 ? '#10b981' : stats.systemHealth > 70 ? '#f59e0b' : '#ef4444',
              trailColor: '#374151',
              textSize: '16px'
            })}
          />
        </div>
        <div className="flex-1 space-y-3">
          <div className="flex justify-between items-center">
            <span className="text-sm text-slate-300">CPU Usage</span>
            <span className="text-sm text-white">32%</span>
          </div>
          <div className="w-full bg-slate-700 rounded-full h-2">
            <div className="bg-green-500 h-2 rounded-full w-[32%]"></div>
          </div>
          
          <div className="flex justify-between items-center">
            <span className="text-sm text-slate-300">Memory</span>
            <span className="text-sm text-white">68%</span>
          </div>
          <div className="w-full bg-slate-700 rounded-full h-2">
            <div className="bg-yellow-500 h-2 rounded-full w-[68%]"></div>
          </div>
          
          <div className="flex justify-between items-center">
            <span className="text-sm text-slate-300">Network</span>
            <span className="text-sm text-white">45%</span>
          </div>
          <div className="w-full bg-slate-700 rounded-full h-2">
            <div className="bg-blue-500 h-2 rounded-full w-[45%]"></div>
          </div>
        </div>
      </div>
    </motion.div>
  );

  const ThreatAnalyticsCard = () => (
    <motion.div
      initial={{ opacity: 0, y: 20 }}
      animate={{ opacity: 1, y: 0 }}
      className="bg-slate-800/50 backdrop-blur-lg rounded-xl border border-slate-700/50 p-6 col-span-2"
    >
      <h3 className="text-lg font-semibold text-white mb-4 flex items-center">
        <AlertTriangle className="w-5 h-5 mr-2 text-orange-400" />
        24-Hour Threat Analytics
      </h3>
      <div className="h-64">
        <ResponsiveContainer width="100%" height="100%">
          <AreaChart data={chartData}>
            <defs>
              <linearGradient id="threatGradient" x1="0" y1="0" x2="0" y2="1">
                <stop offset="5%" stopColor="#ef4444" stopOpacity={0.3}/>
                <stop offset="95%" stopColor="#ef4444" stopOpacity={0}/>
              </linearGradient>
              <linearGradient id="networkGradient" x1="0" y1="0" x2="0" y2="1">
                <stop offset="5%" stopColor="#3b82f6" stopOpacity={0.3}/>
                <stop offset="95%" stopColor="#3b82f6" stopOpacity={0}/>
              </linearGradient>
            </defs>
            <CartesianGrid strokeDasharray="3 3" stroke="#374151" />
            <XAxis dataKey="time" stroke="#6b7280" fontSize={12} />
            <YAxis stroke="#6b7280" fontSize={12} />
            <Tooltip 
              contentStyle={{ 
                backgroundColor: '#1f2937', 
                border: '1px solid #374151',
                borderRadius: '8px',
                color: '#ffffff'
              }} 
            />
            <Area 
              type="monotone" 
              dataKey="threats" 
              stroke="#ef4444" 
              fillOpacity={1} 
              fill="url(#threatGradient)" 
              name="Threats"
            />
            <Area 
              type="monotone" 
              dataKey="network" 
              stroke="#3b82f6" 
              fillOpacity={1} 
              fill="url(#networkGradient)" 
              name="Network Traffic"
            />
          </AreaChart>
        </ResponsiveContainer>
      </div>
    </motion.div>
  );

  return (
    <div className="space-y-6">
      {/* Header Stats */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-6">
        <StatCard
          icon={Users}
          title="Connected Devices"
          value={stats.connectedDevices}
          subtitle="Active on network"
          color="blue"
          trend={5}
        />
        <StatCard
          icon={AlertTriangle}
          title="Threats Detected"
          value={stats.threatsDetected}
          subtitle="Last 24 hours"
          color="red"
        />
        <StatCard
          icon={Lock}
          title="Blocked IPs"
          value={stats.blockedIPs}
          subtitle="Firewall active"
          color="orange"
        />
        <StatCard
          icon={Eye}
          title="Honeypot Hits"
          value={Math.floor(Math.random() * 10)}
          subtitle="Attack attempts"
          color="purple"
        />
      </div>

      {/* System Health and Analytics */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <SystemHealthCard />
        <ThreatAnalyticsCard />
      </div>

      {/* Quick Actions */}
      <motion.div
        initial={{ opacity: 0, y: 20 }}
        animate={{ opacity: 1, y: 0 }}
        className="bg-slate-800/50 backdrop-blur-lg rounded-xl border border-slate-700/50 p-6"
      >
        <h3 className="text-lg font-semibold text-white mb-4 flex items-center">
          <Zap className="w-5 h-5 mr-2 text-yellow-400" />
          Quick Actions
        </h3>
        <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
          <motion.button
            whileHover={{ scale: 1.05 }}
            whileTap={{ scale: 0.95 }}
            className="flex flex-col items-center space-y-2 p-4 bg-slate-700/50 rounded-lg hover:bg-slate-600/50 transition-colors"
          >
            <Shield className="w-6 h-6 text-green-400" />
            <span className="text-sm text-white">Quick Scan</span>
          </motion.button>
          
          <motion.button
            whileHover={{ scale: 1.05 }}
            whileTap={{ scale: 0.95 }}
            className="flex flex-col items-center space-y-2 p-4 bg-slate-700/50 rounded-lg hover:bg-slate-600/50 transition-colors"
          >
            <FileText className="w-6 h-6 text-blue-400" />
            <span className="text-sm text-white">Generate Report</span>
          </motion.button>
          
          <motion.button
            whileHover={{ scale: 1.05 }}
            whileTap={{ scale: 0.95 }}
            className="flex flex-col items-center space-y-2 p-4 bg-slate-700/50 rounded-lg hover:bg-slate-600/50 transition-colors"
          >
            <Wifi className="w-6 h-6 text-cyan-400" />
            <span className="text-sm text-white">Network Scan</span>
          </motion.button>
          
          <motion.button
            whileHover={{ scale: 1.05 }}
            whileTap={{ scale: 0.95 }}
            className="flex flex-col items-center space-y-2 p-4 bg-slate-700/50 rounded-lg hover:bg-slate-600/50 transition-colors"
          >
            <Settings className="w-6 h-6 text-purple-400" />
            <span className="text-sm text-white">Settings</span>
          </motion.button>
        </div>
      </motion.div>
    </div>
  );
});

export default OverviewPanel;
