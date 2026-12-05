/* ==========================================================================
   Live Network Traffic Monitoring (SIMULATION MODE)
   ========================================================================== */

(function () {
  let timerId = null;
  let isRunning = false;
  const maxPoints = 25;
  const timeLabels = [];
  const ppsSeries = [];
  const normalSeries = [];
  const attackSeries = [];
  const streamRows = [];
  const alertItems = [];

  const startBtn = document.getElementById('startSimBtn');
  const stopBtn = document.getElementById('stopSimBtn');
  const statusLabel = document.getElementById('simStatusLabel');

  function initChart() {
    Plotly.newPlot('liveTrafficChart', [
      {
        x: timeLabels,
        y: ppsSeries,
        name: 'Avg Packet Rate (pps)',
        type: 'scatter',
        mode: 'lines+markers',
        line: { color: '#00d4ff', width: 2.5 },
        fill: 'tozeroy',
        fillcolor: 'rgba(0, 212, 255, 0.12)',
      },
      {
        x: timeLabels,
        y: attackSeries,
        name: 'DDoS Flows / Tick',
        type: 'bar',
        yaxis: 'y2',
        marker: { color: 'rgba(239, 68, 68, 0.75)' },
      },
      {
        x: timeLabels,
        y: normalSeries,
        name: 'Normal Flows / Tick',
        type: 'bar',
        yaxis: 'y2',
        marker: { color: 'rgba(16, 185, 129, 0.65)' },
      },
    ], {
      paper_bgcolor: 'rgba(0,0,0,0)',
      plot_bgcolor: 'rgba(10,17,34,0.65)',
      font: { color: '#cbd5e1', family: 'Inter, sans-serif', size: 12 },
      margin: { t: 28, r: 52, b: 42, l: 55 },
      barmode: 'stack',
      xaxis: { gridcolor: 'rgba(148,163,184,0.1)' },
      yaxis: { title: 'Packets / sec', gridcolor: 'rgba(148,163,184,0.1)' },
      yaxis2: { title: 'Flows', overlaying: 'y', side: 'right', showgrid: false, rangemode: 'tozero' },
      legend: { orientation: 'h', y: 1.14 },
    }, { responsive: true, displayModeBar: false });
  }

  function renderAlertFeed() {
    const feed = document.getElementById('liveAlertsFeed');
    if (alertItems.length === 0) {
      feed.innerHTML = `<div class="text-secondary text-center py-5 small">No DDoS attacks detected yet in this session.</div>`;
      return;
    }
    feed.innerHTML = alertItems.slice(0, 12).map(item => `
      <div class="p-2 mb-2 rounded-3" style="background:rgba(239,68,68,0.09);border:1px solid rgba(239,68,68,0.28);">
        <div class="d-flex justify-content-between align-items-center mb-1">
          <span class="mono fw-semibold text-danger small">${item.source_ip}</span>
          <span class="badge-soc badge-${item.severity.toLowerCase()}">${item.severity}</span>
        </div>
        <div class="d-flex justify-content-between small text-secondary">
          <span>${item.attack_type} (${item.protocol})</span>
          <span class="mono">${item.packet_rate} pps</span>
        </div>
        <div class="text-muted mono" style="font-size:0.7rem;">${item.timestamp} • Conf: ${item.confidence}%</div>
      </div>
    `).join('');
  }

  function renderStreamTable() {
    const tbody = document.getElementById('liveStreamTable');
    if (streamRows.length === 0) return;
    tbody.innerHTML = streamRows.slice(0, 24).map(r => {
      const isAtk = r.prediction === 'DDoS ATTACK';
      return `
        <tr>
          <td class="mono small text-secondary">${r.timestamp}</td>
          <td class="mono">${r.source_ip}</td>
          <td class="mono text-secondary">${r.destination_ip}</td>
          <td>${r.protocol}</td>
          <td class="mono">${r.packet_rate !== null ? r.packet_rate + ' pps' : 'N/A'}</td>
          <td class="mono">${r.flow_duration !== null ? r.flow_duration + ' µs' : 'N/A'}</td>
          <td><span class="badge-soc ${isAtk ? 'badge-attack' : 'badge-normal'}">${r.prediction}</span></td>
          <td class="mono">${r.confidence !== null ? r.confidence + '%' : 'N/A'}</td>
          <td><span class="badge-soc badge-${r.severity.toLowerCase()}">${r.severity}</span></td>
          <td>${r.attack_type}</td>
        </tr>
      `;
    }).join('');
  }

  async function runTick() {
    if (!isRunning) return;
    try {
      const res = await fetch('/api/monitoring/tick');
      const data = await res.json();
      if (data.status !== 'ok') {
        if (data.status === 'stopped') {
          stopLocalLoop();
        }
        return;
      }

      document.getElementById('livePps').textContent = data.avg_pps.toFixed(2);
      document.getElementById('liveTotalPps').textContent = data.total_pps.toFixed(1);
      document.getElementById('liveVolume').textContent = data.volume_kbps.toFixed(2);
      document.getElementById('liveNormal').textContent = data.simulation_state.session_normal;
      document.getElementById('liveMalicious').textContent = data.simulation_state.session_attacks;

      timeLabels.push(data.timestamp);
      ppsSeries.push(data.avg_pps);
      normalSeries.push(data.batch_normal);
      attackSeries.push(data.batch_attacks);

      if (timeLabels.length > maxPoints) {
        timeLabels.shift();
        ppsSeries.shift();
        normalSeries.shift();
        attackSeries.shift();
      }

      Plotly.update('liveTrafficChart', {
        x: [timeLabels, timeLabels, timeLabels],
        y: [ppsSeries, attackSeries, normalSeries],
      });

      for (const rec of data.records) {
        streamRows.unshift(rec);
        if (rec.prediction === 'DDoS ATTACK') {
          alertItems.unshift(rec);
        }
      }
      if (streamRows.length > 48) streamRows.length = 48;
      if (alertItems.length > 30) alertItems.length = 30;

      renderStreamTable();
      renderAlertFeed();

      if (data.auto_blocked && data.auto_blocked.length > 0) {
        showToast(`Simulated Auto-Mitigation blocked: ${data.auto_blocked.join(', ')}`, 'warning');
      }
      if (data.batch_attacks > 0) {
        updateGlobalStatusPill('ELEVATED RISK');
      }
    } catch (err) {
      console.error('Monitoring tick error:', err);
    }
  }

  function stopLocalLoop() {
    isRunning = false;
    if (timerId) {
      clearInterval(timerId);
      timerId = null;
    }
    startBtn.disabled = false;
    stopBtn.disabled = true;
    statusLabel.textContent = 'STOPPED';
    statusLabel.className = 'fw-semibold text-secondary';
  }

  async function startSimulation() {
    startBtn.disabled = true;
    try {
      const res = await fetch('/api/monitoring/start', { method: 'POST' });
      const data = await res.json();
      if (data.status === 'ok') {
        isRunning = true;
        stopBtn.disabled = false;
        statusLabel.textContent = 'ACTIVE (SIMULATION)';
        statusLabel.className = 'fw-semibold text-success';
        showToast('Live Traffic Simulation started (SIMULATION MODE).', 'success');
        await runTick();
        const interval = Math.max(800, data.interval_ms || window.SIM_INTERVAL_MS || 1500);
        timerId = setInterval(runTick, interval);
      } else {
        startBtn.disabled = false;
        showToast(data.error || 'Failed to start simulation.', 'error');
      }
    } catch (err) {
      startBtn.disabled = false;
      showToast('Network error starting simulation.', 'error');
    }
  }

  async function stopSimulation() {
    stopLocalLoop();
    try {
      await fetch('/api/monitoring/stop', { method: 'POST' });
      showToast('Live Traffic Simulation stopped.', 'info');
    } catch (err) {
      console.error(err);
    }
  }

  document.addEventListener('DOMContentLoaded', () => {
    initChart();
    startBtn.addEventListener('click', startSimulation);
    stopBtn.addEventListener('click', stopSimulation);
    if (window.SIM_INITIAL_ACTIVE) {
      isRunning = true;
      startBtn.disabled = true;
      stopBtn.disabled = false;
      statusLabel.textContent = 'ACTIVE (SIMULATION)';
      statusLabel.className = 'fw-semibold text-success';
      timerId = setInterval(runTick, Math.max(800, window.SIM_INTERVAL_MS || 1500));
    }
  });
})();
