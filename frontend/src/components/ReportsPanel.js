import React, { useState, useEffect } from 'react';
import { FileText, Download, Eye, Calendar, BarChart3, Plus, AlertCircle } from 'lucide-react';
import { useApi } from '../hooks/useApi';

const ReportsPanel = () => {
  const [reports, setReports] = useState([]);
  const [loading, setLoading] = useState(true);
  const [generating, setGenerating] = useState(false);
  const [error, setError] = useState(null);
  const api = useApi();

  useEffect(() => {
    fetchReports();
  }, []);

  const fetchReports = async () => {
    try {
      setLoading(true);
      setError(null);
      const response = await api.getReports();
      setReports(response.data.reports || []);
    } catch (err) {
      console.error('Error fetching reports:', err);
      setError('Failed to load reports');
      setReports([]);
    } finally {
      setLoading(false);
    }
  };

  const generateReport = async (type = 'security') => {
    try {
      setGenerating(true);
      setError(null);
      const response = await api.generateReport({ type });
      if (response.data.status === 'success') {
        // Refresh reports list
        await fetchReports();
      }
    } catch (err) {
      console.error('Error generating report:', err);
      setError('Failed to generate report');
    } finally {
      setGenerating(false);
    }
  };

  const downloadReport = async (filename) => {
    try {
      const response = await api.downloadReport(filename);
      
      // Create blob link to download
      const url = window.URL.createObjectURL(new Blob([response.data]));
      const link = document.createElement('a');
      link.href = url;
      link.setAttribute('download', filename);
      document.body.appendChild(link);
      link.click();
      link.remove();
      window.URL.revokeObjectURL(url);
    } catch (err) {
      console.error('Error downloading report:', err);
      setError('Failed to download report');
    }
  };

  const viewReport = async (filename) => {
    try {
      const baseUrl = 'http://localhost:5000';
      const viewUrl = `${baseUrl}/api/reports/view/${filename}`;
      window.open(viewUrl, '_blank');
    } catch (err) {
      console.error('Error viewing report:', err);
      setError('Failed to view report');
    }
  };

  const formatFileSize = (bytes) => {
    if (bytes === 0) return '0 Bytes';
    const k = 1024;
    const sizes = ['Bytes', 'KB', 'MB', 'GB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
  };

  const formatDate = (dateString) => {
    const date = new Date(dateString);
    return date.toLocaleString();
  };

  const getTypeColor = (type) => {
    switch (type) {
      case 'scan': return 'text-blue-400 bg-blue-500/20 border-blue-500/30';
      case 'network': return 'text-green-400 bg-green-500/20 border-green-500/30';
      case 'summary': return 'text-purple-400 bg-purple-500/20 border-purple-500/30';
      default: return 'text-gray-400 bg-gray-500/20 border-gray-500/30';
    }
  };

  return (
    <div className="space-y-6">
      {/* Generate New Report */}
      <div className="cyber-card p-6">
        <h2 className="text-2xl font-bold text-cyber-100 mb-6 flex items-center">
          <FileText className="w-8 h-8 mr-3 text-neon-blue" />
          Security Reports
        </h2>

        {/* Error Display */}
        {error && (
          <div className="bg-red-900/50 border border-red-500/50 rounded-lg p-4 flex items-center mb-6">
            <AlertCircle className="w-5 h-5 text-red-400 mr-3" />
            <span className="text-red-100">{error}</span>
          </div>
        )}
        
        <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
          <button 
            onClick={() => generateReport('security')}
            disabled={generating}
            className="cyber-button-success p-6 text-left disabled:opacity-50 disabled:cursor-not-allowed"
          >
            <BarChart3 className="w-8 h-8 mb-3" />
            <h3 className="font-semibold mb-2">
              {generating ? 'Generating...' : 'Generate Security Report'}
            </h3>
            <p className="text-sm opacity-80">Create comprehensive security analysis report</p>
          </button>
          
          <button 
            onClick={() => generateReport('quick')}
            disabled={generating}
            className="cyber-button p-6 text-left disabled:opacity-50 disabled:cursor-not-allowed"
          >
            <FileText className="w-8 h-8 mb-3" />
            <h3 className="font-semibold mb-2">
              {generating ? 'Generating...' : 'Quick Report'}
            </h3>
            <p className="text-sm opacity-80">Create quick security summary report</p>
          </button>
        </div>
      </div>

      {/* Recent Reports */}
      <div className="cyber-card p-6">
        <h3 className="text-xl font-semibold text-cyber-100 mb-6">Recent Reports</h3>
        
        {loading ? (
          <div className="flex justify-center items-center py-8">
            <div className="animate-spin rounded-full h-8 w-8 border-b-2 border-neon-blue"></div>
            <span className="ml-3 text-cyber-300">Loading reports...</span>
          </div>
        ) : reports.length === 0 ? (
          <div className="text-center py-8">
            <FileText className="w-12 h-12 text-cyber-400 mx-auto mb-4" />
            <p className="text-cyber-300">No reports available</p>
            <p className="text-sm text-cyber-400 mt-2">Generate your first report to get started</p>
          </div>
        ) : (
          <div className="space-y-4">
            {reports.map((report) => (
              <div key={report.filename} className="bg-dark-800/50 p-4 rounded-lg border border-cyber-400/20 flex items-center justify-between">
                <div className="flex items-center space-x-4">
                  <FileText className="w-10 h-10 text-neon-blue" />
                  <div>
                    <h4 className="font-semibold text-cyber-100">{report.name}</h4>
                    <div className="flex items-center space-x-4 text-sm text-cyber-400 mt-1">
                      <span>{formatDate(report.created)}</span>
                      <span>•</span>
                      <span>{formatFileSize(report.size)}</span>
                    </div>
                  </div>
                </div>
                
                <div className="flex space-x-2">
                  <button 
                    onClick={() => viewReport(report.filename)}
                    className="cyber-button-sm flex items-center space-x-1 hover:bg-blue-600/20"
                  >
                    <Eye className="w-4 h-4" />
                    <span>View</span>
                  </button>
                  <button 
                    onClick={() => downloadReport(report.filename)}
                    className="cyber-button-sm flex items-center space-x-1 hover:bg-green-600/20"
                  >
                    <Download className="w-4 h-4" />
                    <span>Download</span>
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Report Statistics */}
      <div className="grid grid-cols-1 md:grid-cols-4 gap-6">
        <div className="cyber-card p-6 text-center">
          <FileText className="w-8 h-8 text-blue-400 mx-auto mb-2" />
          <h3 className="text-2xl font-bold text-blue-400">47</h3>
          <p className="text-cyber-300">Total Reports</p>
        </div>
        
        <div className="cyber-card p-6 text-center">
          <BarChart3 className="w-8 h-8 text-green-400 mx-auto mb-2" />
          <h3 className="text-2xl font-bold text-green-400">12</h3>
          <p className="text-cyber-300">This Month</p>
        </div>
        
        <div className="cyber-card p-6 text-center">
          <Download className="w-8 h-8 text-purple-400 mx-auto mb-2" />
          <h3 className="text-2xl font-bold text-purple-400">156</h3>
          <p className="text-cyber-300">Downloads</p>
        </div>
        
        <div className="cyber-card p-6 text-center">
          <Calendar className="w-8 h-8 text-yellow-400 mx-auto mb-2" />
          <h3 className="text-2xl font-bold text-yellow-400">3.2 MB</h3>
          <p className="text-cyber-300">Avg Size</p>
        </div>
      </div>
    </div>
  );
};

export default ReportsPanel;
