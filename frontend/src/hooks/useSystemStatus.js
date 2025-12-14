import { useQuery, useMutation, useQueryClient } from 'react-query';
import { toast } from 'react-hot-toast';
import useApi from './useApi';

export const useSystemStatus = () => {
  const { api, isBackendConnected } = useApi();
  const queryClient = useQueryClient();

  // Fetch system status with React Query
  const {
    data: systemStatus,
    isLoading,
    error,
    refetch
  } = useQuery(
    ['systemStatus'],
    async () => {
      if (!isBackendConnected || !api) {
        throw new Error('Backend not connected');
      }
      
      const response = await api.get('/api/status');
      return response.data;
    },
    {
      enabled: isBackendConnected && !!api,
      refetchInterval: 30000, // Refetch every 30 seconds (stabilized)
      refetchIntervalInBackground: false, // Don't refetch when tab is not active
      retry: 1, // Reduced retry attempts to prevent blinking
      retryDelay: 2000,
      staleTime: 25000, // Consider data fresh for 25 seconds
      cacheTime: 60000, // Keep in cache for 1 minute
      refetchOnWindowFocus: false, // Don't refetch on window focus
      refetchOnMount: false, // Don't refetch on component mount if data exists
      refetchOnReconnect: false, // Don't refetch on reconnect
      onError: (error) => {
        console.error('Failed to fetch system status:', error);
      }
    }
  );

  // Toggle service mutations
  const toggleFirewall = useMutation(
    async (enabled) => {
      const response = await api.post('/api/firewall/toggle', { enabled });
      return response.data;
    },
    {
      onSuccess: (data, enabled) => {
        queryClient.invalidateQueries(['systemStatus']);
        toast.success(
          `Firewall ${enabled ? 'enabled' : 'disabled'} successfully`,
          {
            icon: enabled ? '🟢' : '🔴',
            style: {
              background: '#1a1a2e',
              color: '#00d2ff',
              border: '1px solid #00d2ff33'
            }
          }
        );
      },
      onError: (error) => {
        toast.error(`Failed to toggle Firewall: ${error.message}`, {
          icon: '❌',
          style: {
            background: '#1a1a2e',
            color: '#ff6b6b',
            border: '1px solid #ff6b6b33'
          }
        });
      }
    }
  );

  const toggleHoneypot = useMutation(
    async (enabled) => {
      const response = await api.post('/api/honeypot/toggle', { enabled });
      return response.data;
    },
    {
      onSuccess: (data, enabled) => {
        queryClient.invalidateQueries(['systemStatus']);
        toast.success(
          `Honeypot ${enabled ? 'enabled' : 'disabled'} successfully`,
          {
            icon: enabled ? '🟢' : '🔴',
            style: {
              background: '#1a1a2e',
              color: '#00d2ff',
              border: '1px solid #00d2ff33'
            }
          }
        );
      },
      onError: (error) => {
        toast.error(`Failed to toggle Honeypot: ${error.message}`, {
          icon: '❌',
          style: {
            background: '#1a1a2e',
            color: '#ff6b6b',
            border: '1px solid #ff6b6b33'
          }
        });
      }
    }
  );

  const toggleReverseShellDetection = useMutation(
    async (enabled) => {
      const response = await api.post('/api/reverse-shell/toggle', { enabled });
      return response.data;
    },
    {
      onSuccess: (data, enabled) => {
        queryClient.invalidateQueries(['systemStatus']);
        toast.success(
          `Reverse Shell Detection ${enabled ? 'enabled' : 'disabled'} successfully`,
          {
            icon: enabled ? '🟢' : '🔴',
            style: {
              background: '#1a1a2e',
              color: '#00d2ff',
              border: '1px solid #00d2ff33'
            }
          }
        );
      },
      onError: (error) => {
        toast.error(`Failed to toggle Reverse Shell Detection: ${error.message}`, {
          icon: '❌',
          style: {
            background: '#1a1a2e',
            color: '#ff6b6b',
            border: '1px solid #ff6b6b33'
          }
        });
      }
    }
  );

  const toggleAutomaticScan = useMutation(
    async (enabled) => {
      const response = await api.post('/api/scan/auto-toggle', { enabled });
      return response.data;
    },
    {
      onSuccess: (data, enabled) => {
        queryClient.invalidateQueries(['systemStatus']);
        toast.success(
          `Automatic Scan ${enabled ? 'enabled' : 'disabled'} successfully`,
          {
            icon: enabled ? '🟢' : '🔴',
            style: {
              background: '#1a1a2e',
              color: '#00d2ff',
              border: '1px solid #00d2ff33'
            }
          }
        );
      },
      onError: (error) => {
        toast.error(`Failed to toggle Automatic Scan: ${error.message}`, {
          icon: '❌',
          style: {
            background: '#1a1a2e',
            color: '#ff6b6b',
            border: '1px solid #ff6b6b33'
          }
        });
      }
    }
  );

  // Network scan mutation
  const networkScan = useMutation(
    async () => {
      const response = await api.post('/api/scan/network');
      return response.data;
    },
    {
      onSuccess: () => {
        queryClient.invalidateQueries(['systemStatus']);
        queryClient.invalidateQueries(['networkDevices']);
        toast.success('Network scan completed successfully', {
          icon: '🔍',
          style: {
            background: '#1a1a2e',
            color: '#00d2ff',
            border: '1px solid #00d2ff33'
          }
        });
      },
      onError: (error) => {
        toast.error(`Network scan failed: ${error.message}`, {
          icon: '❌',
          style: {
            background: '#1a1a2e',
            color: '#ff6b6b',
            border: '1px solid #ff6b6b33'
          }
        });
      }
    }
  );

  // Security scan mutation
  const securityScan = useMutation(
    async () => {
      const response = await api.post('/api/scan/security');
      return response.data;
    },
    {
      onSuccess: () => {
        queryClient.invalidateQueries(['systemStatus']);
        queryClient.invalidateQueries(['securityAlerts']);
        toast.success('Security scan completed successfully', {
          icon: '🔒',
          style: {
            background: '#1a1a2e',
            color: '#00d2ff',
            border: '1px solid #00d2ff33'
          }
        });
      },
      onError: (error) => {
        toast.error(`Security scan failed: ${error.message}`, {
          icon: '❌',
          style: {
            background: '#1a1a2e',
            color: '#ff6b6b',
            border: '1px solid #ff6b6b33'
          }
        });
      }
    }
  );

  // Default system status structure
  const defaultStatus = {
    scanning: false,
    automaticScan: false,
    firewall: false,
    honeypot: false,
    reverseShellDetection: false,
    connectedDevices: 0,
    threatsDetected: 0,
    blockedIPs: 0,
    cpuUsage: 0,
    memoryUsage: 0,
    networkActivity: 0,
    lastScanTime: null,
    uptime: 0,
    systemHealth: 'good'
  };

  return {
    systemStatus: systemStatus || defaultStatus,
    isLoading,
    error,
    refetch,
    
    // Actions
    toggleFirewall: toggleFirewall.mutate,
    toggleHoneypot: toggleHoneypot.mutate,
    toggleReverseShellDetection: toggleReverseShellDetection.mutate,
    toggleAutomaticScan: toggleAutomaticScan.mutate,
    startNetworkScan: networkScan.mutate,
    startSecurityScan: securityScan.mutate,
    
    // Loading states
    isTogglingFirewall: toggleFirewall.isLoading,
    isTogglingHoneypot: toggleHoneypot.isLoading,
    isTogglingReverseShell: toggleReverseShellDetection.isLoading,
    isTogglingAutoScan: toggleAutomaticScan.isLoading,
    isNetworkScanning: networkScan.isLoading,
    isSecurityScanning: securityScan.isLoading,
    
    // Connection status
    isBackendConnected
  };
};

export default useSystemStatus;
