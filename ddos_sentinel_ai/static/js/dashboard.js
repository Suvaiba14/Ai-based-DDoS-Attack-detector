/* ==========================================================================
   Dashboard Overview Interactive Plotly Charts & Telemetry Sync
   ========================================================================== */

(function () {
  const layoutBase = {
    paper_bgcolor: 'rgba(0,0,0,0)',
    plot_bgcolor: 'rgba(10,17,34,0.65)',
    font: { color: '#cbd5e1', family: 'Inter, sans-serif', size: 12 },
    margin: { t: 24, r: 18, b: 42, l: 50 },
    xaxis: { gridcolor: 'rgba(148,163,184,0.1)', zeroline: false },
    yaxis: { gridcolor: 'rgba(148,163,184,0.1)', zeroline: false },
  };

  function renderCharts(stats) {
    // 1. Network Traffic Overview Timeline
    const timeline = stats.timeline || [];
    if (timeline.length === 0) {
      Plotly.newPlot('trafficOverviewChart', [{
        x: ['No Telemetry Yet'],
        y: [0],
        type: 'bar',
        marker: { color: '#1e293b' },
      }], {
        ...layoutBase,
        annotations: [{
          text: 'Run Sample Scan or Live Simulation to populate real traffic telemetry',
          showarrow: false,
          font: { color: '#94a3b8', size: 13 },
          xref: 'paper', yref: 'paper', x: 0.5, y: 0.5,
        }],
      }, { responsive: true, displayModeBar: false });
    } else {
      const timestamps = timeline.map(t => t.timestamp);
      const normalSeries = timeline.map(t => t.normal_cnt);
      const attackSeries = timeline.map(t => t.attack_cnt);

      Plotly.newPlot('trafficOverviewChart', [
        {
          x: timestamps,
          y: normalSeries,
          name: 'Normal Traffic',
          type: 'scatter',
          mode: 'lines+markers',
          fill: 'tozeroy',
          line: { color: '#10b981', width: 2.5 },
          fillcolor: 'rgba(16, 185, 129, 0.14)',
        },
        {
          x: timestamps,
          y: attackSeries,
          name: 'DDoS Attack Traffic',
          type: 'scatter',
          mode: 'lines+markers',
          fill: 'tozeroy',
          line: { color: '#ef4444', width: 2.5 },
          fillcolor: 'rgba(239, 68, 68, 0.18)',
        },
      ], {
        ...layoutBase,
        legend: { orientation: 'h', y: 1.12, x: 0 },
      }, { responsive: true, displayModeBar: false });
    }

    // 2. Normal vs Malicious Donut Chart
    const normalVal = stats.normal_count || 0;
    const attackVal = stats.attack_count || 0;
    if (normalVal === 0 && attackVal === 0) {
      Plotly.newPlot('trafficRatioChart', [{
        values: [1],
        labels: ['Awaiting Data'],
        type: 'pie',
        hole: 0.62,
        marker: { colors: ['#1e293b'] },
        textinfo: 'none',
      }], {
        ...layoutBase,
        margin: { t: 16, r: 16, b: 16, l: 16 },
        showlegend: false,
        annotations: [{ text: '0 Flows', showarrow: false, font: { size: 15, color: '#94a3b8' } }],
      }, { responsive: true, displayModeBar: false });
    } else {
      Plotly.newPlot('trafficRatioChart', [{
        values: [normalVal, attackVal],
        labels: ['Normal Traffic', 'DDoS Attack'],
        type: 'pie',
        hole: 0.6,
        marker: { colors: ['#10b981', '#ef4444'] },
        textinfo: 'percent+label',
        textfont: { color: '#f8fafc' },
      }], {
        ...layoutBase,
        margin: { t: 16, r: 16, b: 16, l: 16 },
        legend: { orientation: 'h', y: -0.05 },
      }, { responsive: true, displayModeBar: false });
    }

    // 3. Attack Severity Distribution
    const sev = stats.severity_distribution || { LOW: 0, MEDIUM: 0, HIGH: 0, CRITICAL: 0 };
    Plotly.newPlot('severityDistChart', [{
      x: ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'],
      y: [sev.LOW || 0, sev.MEDIUM || 0, sev.HIGH || 0, sev.CRITICAL || 0],
      type: 'bar',
      marker: {
        color: ['#38bdf8', '#f59e0b', '#f97316', '#ef4444'],
        line: { width: 1, color: 'rgba(255,255,255,0.15)' },
      },
      text: [sev.LOW || 0, sev.MEDIUM || 0, sev.HIGH || 0, sev.CRITICAL || 0],
      textposition: 'auto',
    }], {
      ...layoutBase,
      margin: { t: 18, r: 18, b: 36, l: 42 },
    }, { responsive: true, displayModeBar: false });
  }

  function updateDomStats(stats) {
    const setText = (id, val) => {
      const el = document.getElementById(id);
      if (el) el.textContent = val;
    };
    setText('kpiTotalPackets', stats.total_packets);
    setText('kpiNormalCount', stats.normal_count);
    setText('kpiAttackCount', stats.attack_count);
    setText('kpiActiveAlerts', stats.active_attacks);
    setText('kpiSuspiciousIps', stats.suspicious_ips);
    setText('kpiBlockedIps', stats.blocked_ips);
    setText('kpiSecurityStatus', stats.security_status);
    updateGlobalStatusPill(stats.security_status);

    const alertsBody = document.getElementById('recentAlertsBody');
    if (alertsBody) {
      if (!stats.recent_alerts || stats.recent_alerts.length === 0) {
        alertsBody.innerHTML = `<tr><td colspan="9" class="text-center text-secondary py-4">No DDoS attacks logged in SQLite yet.</td></tr>`;
      } else {
        alertsBody.innerHTML = stats.recent_alerts.map(a => `
          <tr>
            <td class="mono text-info">${a.detection_code}</td>
            <td class="mono">${a.source_ip}</td>
            <td>${a.protocol}</td>
            <td class="mono">${a.packet_rate !== null ? a.packet_rate + ' pps' : 'N/A'}</td>
            <td>${a.attack_type}</td>
            <td class="mono">${a.confidence !== null ? a.confidence + '%' : 'N/A'}</td>
            <td><span class="badge-soc badge-${a.severity.toLowerCase()}">${a.severity}</span></td>
            <td><span class="badge-soc badge-${a.status.toLowerCase()}">${a.status}</span></td>
            <td class="mono small text-secondary">${a.timestamp}</td>
          </tr>
        `).join('');
      }
    }

    const batchesBody = document.getElementById('recentBatchesBody');
    if (batchesBody && stats.recent_batches) {
      if (stats.recent_batches.length === 0) {
        batchesBody.innerHTML = `<tr><td colspan="5" class="text-center text-secondary py-3">No analysis batches recorded yet.</td></tr>`;
      } else {
        batchesBody.innerHTML = stats.recent_batches.map(b => `
          <tr>
            <td class="fw-medium">${b.filename}</td>
            <td class="mono">${b.total_records}</td>
            <td class="mono text-danger">${b.attack_count}</td>
            <td><span class="badge-soc badge-${b.highest_severity.toLowerCase()}">${b.highest_severity}</span></td>
            <td class="mono small text-secondary">${b.created_at}</td>
          </tr>
        `).join('');
      }
    }
  }

  async function refreshDashboard() {
    try {
      const resp = await fetch('/api/dashboard/stats');
      const data = await resp.json();
      if (data.status === 'ok') {
        updateDomStats(data.stats);
        renderCharts(data.stats);
      }
    } catch (err) {
      console.error('Dashboard refresh error:', err);
    }
  }

  document.addEventListener('DOMContentLoaded', () => {
    if (window.INITIAL_DASHBOARD_STATS) {
      renderCharts(window.INITIAL_DASHBOARD_STATS);
    }

    const refreshBtn = document.getElementById('refreshDashboardBtn');
    if (refreshBtn) {
      refreshBtn.addEventListener('click', () => {
        refreshDashboard();
        showToast('Dashboard telemetry refreshed from SQLite.', 'info');
      });
    }

    const demoBtn = document.getElementById('quickDemoScanBtn');
    if (demoBtn) {
      demoBtn.addEventListener('click', async () => {
        demoBtn.disabled = true;
        demoBtn.innerHTML = '<span class="spinner-border spinner-border-sm me-1"></span> Analyzing...';
        try {
          const formData = new FormData();
          formData.append('use_sample', 'true');
          formData.append('max_rows', '120');
          const res = await fetch('/api/detect/csv', { method: 'POST', body: formData });
          const json = await res.json();
          if (json.status === 'ok') {
            showToast(
              `Analyzed ${json.result.total_records} sample flows: ${json.result.normal_count} Normal, ${json.result.attack_count} DDoS Attacks.`,
              json.result.attack_count > 0 ? 'warning' : 'success'
            );
            await refreshDashboard();
          } else {
            showToast(json.error || 'Sample scan failed.', 'error');
          }
        } catch (err) {
          showToast('Error running sample scan.', 'error');
        } finally {
          demoBtn.disabled = false;
          demoBtn.innerHTML = '<i class="bi bi-lightning-charge-fill me-1"></i> Run Sample Dataset Scan';
        }
      });
    }

    // Periodic refresh every 8 seconds
    setInterval(refreshDashboard, 8000);
  });
})();
