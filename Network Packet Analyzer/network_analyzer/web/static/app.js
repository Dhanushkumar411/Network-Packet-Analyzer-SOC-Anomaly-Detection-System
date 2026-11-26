// Network Packet Analyzer - SOC Dashboard Application
let activeProtocol = 'ALL';
let anomalyOnly = false;
let searchQuery = '';
let activeTab = 'alerts';
let autoRefreshTimer = null;
let currentPacketId = null;

document.addEventListener('DOMContentLoaded', () => {
  initEventListeners();
  loadData();
  startAutoRefresh();
});

function initEventListeners() {
  // Protocol Filter Buttons
  document.querySelectorAll('.filter-btn').forEach(btn => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      activeProtocol = btn.dataset.proto;
      loadPackets();
    });
  });

  // Anomaly Only Checkbox
  const anomalyCheck = document.getElementById('anomalyOnlyCheck');
  if (anomalyCheck) {
    anomalyCheck.addEventListener('change', (e) => {
      anomalyOnly = e.target.checked;
      loadPackets();
    });
  }

  // Search Input (Debounced)
  let searchTimeout;
  const searchInput = document.getElementById('searchInput');
  if (searchInput) {
    searchInput.addEventListener('input', (e) => {
      clearTimeout(searchTimeout);
      searchTimeout = setTimeout(() => {
        searchQuery = e.target.value.trim();
        loadPackets();
      }, 300);
    });
  }

  // Refresh & Clear Buttons
  document.getElementById('refreshBtn').addEventListener('click', loadData);
  document.getElementById('clearBtn').addEventListener('click', clearAll);

  // Auto-refresh Checkbox
  document.getElementById('autoRefreshCheck').addEventListener('change', (e) => {
    if (e.target.checked) {
      startAutoRefresh();
    } else {
      stopAutoRefresh();
    }
  });

  // Tab Switching
  document.querySelectorAll('.tab-btn').forEach(btn => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
      document.querySelectorAll('.tab-content').forEach(c => c.classList.remove('active'));
      btn.classList.add('active');
      activeTab = btn.dataset.tab;
      const targetContent = document.getElementById(activeTab === 'alerts' ? 'tabAlerts' : 'tabStats');
      if (targetContent) targetContent.classList.add('active');
    });
  });

  // Modal Close
  document.getElementById('modalCloseBtn').addEventListener('click', closeModal);
  document.getElementById('packetModal').addEventListener('click', (e) => {
    if (e.target.id === 'packetModal') closeModal();
  });

  // Copy Hex Button
  document.getElementById('copyHexBtn').addEventListener('click', () => {
    const pre = document.getElementById('hexdumpPre');
    navigator.clipboard.writeText(pre.innerText).then(() => {
      const btn = document.getElementById('copyHexBtn');
      btn.innerText = 'Copied!';
      setTimeout(() => { btn.innerText = 'Copy Hex'; }, 1500);
    });
  });
}

function startAutoRefresh() {
  stopAutoRefresh();
  autoRefreshTimer = setInterval(() => {
    loadData();
  }, 1500);
}

function stopAutoRefresh() {
  if (autoRefreshTimer) {
    clearInterval(autoRefreshTimer);
    autoRefreshTimer = null;
  }
}

async function loadData() {
  await Promise.all([loadStats(), loadPackets(), loadAlerts()]);
}

// 1. Fetch & Render KPIs
async function loadStats() {
  try {
    const res = await fetch('/api/stats');
    if (!res.ok) return;
    const stats = await res.json();

    document.getElementById('kpiTotalPackets').innerText = stats.total_packets.toLocaleString();
    document.getElementById('kpiTotalBytes').innerText = formatBytes(stats.total_bytes);
    document.getElementById('kpiRatePps').innerText = `${stats.packets_per_sec} pps`;
    document.getElementById('kpiRateBps').innerText = formatBps(stats.bits_per_sec);
    document.getElementById('kpiAlertCount').innerText = stats.total_anomalies;

    // Threat level badge
    const threatBadge = document.getElementById('threatIndicator');
    const activeThreatsLabel = document.getElementById('kpiActiveThreats');
    if (stats.total_anomalies > 5) {
      threatBadge.className = 'threat-indicator critical';
      threatBadge.querySelector('.threat-label').innerText = 'CRITICAL ATTACK DETECTED';
      activeThreatsLabel.innerText = `${stats.total_anomalies} active threat signatures`;
    } else if (stats.total_anomalies > 0) {
      threatBadge.className = 'threat-indicator elevated';
      threatBadge.querySelector('.threat-label').innerText = 'ELEVATED RISK';
      activeThreatsLabel.innerText = `${stats.total_anomalies} anomaly detected`;
    } else {
      threatBadge.className = 'threat-indicator';
      threatBadge.querySelector('.threat-label').innerText = 'SYSTEM HEALTHY';
      activeThreatsLabel.innerText = 'No active alerts';
    }

    // Mini Protocol Badges in KPI
    const miniBars = document.getElementById('protoMiniBars');
    const protos = stats.protocols || {};
    miniBars.innerHTML = Object.entries(protos)
      .filter(([k, v]) => v > 0 && ['TCP', 'UDP', 'DNS', 'ICMP', 'ARP'].includes(k))
      .map(([k, v]) => `<span class="proto-pill">${k}: ${v}</span>`)
      .join('');

    // Tab Stats (Breakdown & Talkers)
    renderStatsTab(stats);
  } catch (err) {
    console.error('Failed to load stats:', err);
  }
}

function renderStatsTab(stats) {
  const breakdownContainer = document.getElementById('protoBreakdownList');
  if (breakdownContainer && stats.protocols) {
    breakdownContainer.innerHTML = Object.entries(stats.protocols)
      .map(([proto, count]) => `
        <div class="proto-breakdown-row">
          <span>${proto}</span>
          <span style="font-weight:bold;">${count.toLocaleString()}</span>
        </div>
      `).join('');
  }

  const talkersContainer = document.getElementById('topTalkersList');
  if (talkersContainer && stats.top_talkers) {
    talkersContainer.innerHTML = stats.top_talkers.length ? stats.top_talkers.map(t => `
      <div class="talker-row">
        <span>${t.ip}</span>
        <span style="color:var(--accent-cyan); font-weight:bold;">${t.count} pkts</span>
      </div>
    `).join('') : '<div class="empty-state">No IP traffic yet.</div>';
  }
}

// 2. Fetch & Render Packet Stream
async function loadPackets() {
  try {
    const params = new URLSearchParams({
      limit: 60,
      protocol: activeProtocol,
      anomaly_only: anomalyOnly,
      search: searchQuery
    });
    const res = await fetch(`/api/packets?${params.toString()}`);
    if (!res.ok) return;
    const data = await res.json();

    const tbody = document.getElementById('packetTableBody');
    document.getElementById('packetCountLabel').innerText = `Showing ${data.packets.length} of ${data.total} captured packets`;

    if (!data.packets || data.packets.length === 0) {
      tbody.innerHTML = `<tr><td colspan="7" class="empty-state">No matching packets found.</td></tr>`;
      return;
    }

    tbody.innerHTML = data.packets.map(pkt => {
      const protoClass = pkt.protocol.toLowerCase();
      const anomalyClass = pkt.is_anomaly ? 'anomaly-row' : '';
      const timeOnly = pkt.time_str.split(' ')[1] || pkt.time_str;
      const warnIcon = pkt.is_anomaly ? '<span style="color:#ef4444; margin-right:4px;">&#9888;</span>' : '';

      return `
        <tr class="${anomalyClass}" onclick="openPacketModal(${pkt.id})">
          <td>#${pkt.id}</td>
          <td style="color:var(--text-secondary);">${timeOnly}</td>
          <td><span class="proto-badge ${protoClass}">${pkt.protocol}</span></td>
          <td>${escapeHtml(pkt.source)}</td>
          <td>${escapeHtml(pkt.destination)}</td>
          <td>${pkt.length} B</td>
          <td title="${escapeHtml(pkt.summary)}">${warnIcon}${escapeHtml(pkt.summary)}</td>
        </tr>
      `;
    }).join('');
  } catch (err) {
    console.error('Failed to load packets:', err);
  }
}

// 3. Fetch & Render Alerts Feed
async function loadAlerts() {
  try {
    const res = await fetch('/api/alerts');
    if (!res.ok) return;
    const data = await res.json();

    const badge = document.getElementById('alertTabBadge');
    badge.innerText = data.total;

    const feed = document.getElementById('alertsFeed');
    if (!data.alerts || data.alerts.length === 0) {
      feed.innerHTML = `<div class="empty-state">No security anomalies detected. System status is clean.</div>`;
      return;
    }

    feed.innerHTML = data.alerts.map(a => {
      const sevClass = a.severity.toLowerCase();
      return `
        <div class="alert-item severity-${sevClass}">
          <div class="alert-top">
            <span class="alert-id">${a.alert_id}</span>
            <span class="severity-pill ${sevClass}">${a.severity}</span>
          </div>
          <div class="alert-title">${escapeHtml(a.alert_type)}</div>
          <div class="alert-desc">${escapeHtml(a.description)}</div>
          <div class="alert-mitigation">
            <strong>Mitigation:</strong> ${escapeHtml(a.mitigation)}
          </div>
          <div class="alert-meta">
            <span>Src: ${escapeHtml(a.source_ip)} &#10142; ${escapeHtml(a.target_ip)}</span>
            <span>${a.time_str.split(' ')[1] || a.time_str}</span>
          </div>
        </div>
      `;
    }).join('');
  } catch (err) {
    console.error('Failed to load alerts:', err);
  }
}

// 4. Deep Packet Inspector Modal
async function openPacketModal(pktId) {
  try {
    const res = await fetch(`/api/packet/${pktId}`);
    if (!res.ok) return;
    const pkt = await res.json();

    currentPacketId = pkt.id;
    document.getElementById('modalPacketTitle').innerText = `Packet #${pkt.id} Inspection`;
    const protoBadge = document.getElementById('modalPacketProto');
    protoBadge.className = `proto-badge ${pkt.protocol.toLowerCase()}`;
    protoBadge.innerText = pkt.protocol;

    // Render Protocol Layer Tree
    const tree = document.getElementById('layerTree');
    tree.innerHTML = renderLayerTree(pkt);

    // Render Hex Dump
    document.getElementById('hexdumpPre').innerText = pkt.hex_dump || 'Hex dump unavailable.';

    // Open Modal
    document.getElementById('packetModal').classList.add('open');
  } catch (err) {
    console.error('Failed to open packet modal:', err);
  }
}

function renderLayerTree(pkt) {
  let html = '';
  const layers = pkt.layers || {};

  // Layer 1: Frame Summary
  html += `
    <div class="layer-card">
      <div class="layer-card-header">
        <span>Frame #${pkt.id}: ${pkt.length} bytes captured</span>
        <span>${pkt.time_str}</span>
      </div>
      <div class="layer-card-body">
        <div class="field-item"><span class="field-name">Highest Protocol</span><span class="field-value">${pkt.protocol}</span></div>
        <div class="field-item"><span class="field-name">Payload Length</span><span class="field-value">${pkt.payload_len} bytes</span></div>
        <div class="field-item"><span class="field-name">Anomaly Status</span><span class="field-value ${pkt.is_anomaly ? 'text-danger' : ''}">${pkt.is_anomaly ? 'SUSPICIOUS / ATTACK PATTERN' : 'Normal'}</span></div>
      </div>
    </div>
  `;

  // Layer 2: Ethernet
  if (layers.ethernet) {
    const eth = layers.ethernet;
    html += `
      <div class="layer-card">
        <div class="layer-card-header">
          <span>Ethernet II (MAC Layer)</span>
          <span>${eth.ethertype_name}</span>
        </div>
        <div class="layer-card-body">
          <div class="field-item"><span class="field-name">Source MAC</span><span class="field-value">${eth.src_mac}</span></div>
          <div class="field-item"><span class="field-name">Destination MAC</span><span class="field-value">${eth.dst_mac}</span></div>
          <div class="field-item"><span class="field-name">EtherType</span><span class="field-value">${eth.ethertype} (${eth.ethertype_name})</span></div>
        </div>
      </div>
    `;
  }

  // Layer 3: IP (v4 or v6)
  if (layers.ip) {
    const ip = layers.ip;
    html += `
      <div class="layer-card">
        <div class="layer-card-header">
          <span>IPv4 (Internet Protocol Version 4)</span>
          <span>${ip.src_ip} &#10142; ${ip.dst_ip}</span>
        </div>
        <div class="layer-card-body">
          <div class="field-item"><span class="field-name">Source IP</span><span class="field-value">${ip.src_ip}</span></div>
          <div class="field-item"><span class="field-name">Destination IP</span><span class="field-value">${ip.dst_ip}</span></div>
          <div class="field-item"><span class="field-name">Protocol</span><span class="field-value">${ip.protocol_name} (${ip.protocol})</span></div>
          <div class="field-item"><span class="field-name">Header Length / Total</span><span class="field-value">${ip.header_length} / ${ip.total_length} bytes</span></div>
          <div class="field-item"><span class="field-name">Time to Live (TTL)</span><span class="field-value">${ip.ttl}</span></div>
          <div class="field-item"><span class="field-name">Identification</span><span class="field-value">${ip.id}</span></div>
          <div class="field-item"><span class="field-name">Checksum</span><span class="field-value">${ip.checksum}</span></div>
          <div class="field-item"><span class="field-name">Flags (DF / MF)</span><span class="field-value">DF=${ip.flags.dont_fragment}, MF=${ip.flags.more_fragments}</span></div>
        </div>
      </div>
    `;
  }

  // Layer 4: TCP
  if (layers.tcp) {
    const tcp = layers.tcp;
    html += `
      <div class="layer-card">
        <div class="layer-card-header">
          <span>TCP (Transmission Control Protocol)</span>
          <span>Port ${tcp.src_port} &#10142; ${tcp.dst_port} [${tcp.flags_summary}]</span>
        </div>
        <div class="layer-card-body">
          <div class="field-item"><span class="field-name">Source Port</span><span class="field-value">${tcp.src_port}</span></div>
          <div class="field-item"><span class="field-name">Destination Port</span><span class="field-value">${tcp.dst_port} (${tcp.service})</span></div>
          <div class="field-item"><span class="field-name">Sequence Number</span><span class="field-value">${tcp.seq_number}</span></div>
          <div class="field-item"><span class="field-name">Acknowledgment Number</span><span class="field-value">${tcp.ack_number}</span></div>
          <div class="field-item"><span class="field-name">Active Flags</span><span class="field-value" style="color:var(--accent-cyan); font-weight:bold;">${tcp.flags_summary}</span></div>
          <div class="field-item"><span class="field-name">Window Size</span><span class="field-value">${tcp.window_size}</span></div>
          <div class="field-item"><span class="field-name">Checksum</span><span class="field-value">${tcp.checksum}</span></div>
          <div class="field-item"><span class="field-name">Header Length</span><span class="field-value">${tcp.header_length} bytes</span></div>
        </div>
      </div>
    `;
  }

  // Layer 4: UDP
  if (layers.udp) {
    const udp = layers.udp;
    html += `
      <div class="layer-card">
        <div class="layer-card-header">
          <span>UDP (User Datagram Protocol)</span>
          <span>Port ${udp.src_port} &#10142; ${udp.dst_port} (${udp.service})</span>
        </div>
        <div class="layer-card-body">
          <div class="field-item"><span class="field-name">Source Port</span><span class="field-value">${udp.src_port}</span></div>
          <div class="field-item"><span class="field-name">Destination Port</span><span class="field-value">${udp.dst_port} (${udp.service})</span></div>
          <div class="field-item"><span class="field-name">Length</span><span class="field-value">${udp.length} bytes</span></div>
          <div class="field-item"><span class="field-name">Checksum</span><span class="field-value">${udp.checksum}</span></div>
        </div>
      </div>
    `;
  }

  // Application Layer: DNS
  if (layers.dns) {
    const dns = layers.dns;
    let qHtml = dns.questions.map(q => `<div><strong>${q.type}:</strong> ${q.name} (${q.class})</div>`).join('');
    let aHtml = dns.answers.map(a => `<div><strong>${a.type} (TTL ${a.ttl}s):</strong> ${a.data}</div>`).join('');
    if (!aHtml) aHtml = '<span style="color:var(--text-muted);">None</span>';

    html += `
      <div class="layer-card">
        <div class="layer-card-header">
          <span>DNS (Domain Name System)</span>
          <span>${dns.qr} - ${dns.rcode}</span>
        </div>
        <div class="layer-card-body">
          <div class="field-item"><span class="field-name">Transaction ID</span><span class="field-value">${dns.id}</span></div>
          <div class="field-item"><span class="field-name">Message Type</span><span class="field-value">${dns.qr} (${dns.opcode})</span></div>
          <div class="field-item"><span class="field-name">Questions</span><span class="field-value">${qHtml}</span></div>
          <div class="field-item"><span class="field-name">Answers</span><span class="field-value">${aHtml}</span></div>
          <div class="field-item"><span class="field-name">Authoritative / Truncated</span><span class="field-value">AA=${dns.authoritative}, TC=${dns.truncated}</span></div>
          <div class="field-item"><span class="field-name">Recursion (Desired/Avail)</span><span class="field-value">RD=${dns.recursion_desired}, RA=${dns.recursion_available}</span></div>
        </div>
      </div>
    `;
  }

  return html;
}

function closeModal() {
  document.getElementById('packetModal').classList.remove('open');
  currentPacketId = null;
}

// 5. Traffic Simulation Trigger
async function triggerSimulation(type) {
  try {
    const res = await fetch('/api/simulate', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ type })
    });
    if (res.ok) {
      await loadData();
    }
  } catch (err) {
    console.error('Simulation failed:', err);
  }
}

// 6. Clear All Packets
async function clearAll() {
  try {
    await fetch('/api/clear', { method: 'POST' });
    await loadData();
  } catch (err) {
    console.error('Clear failed:', err);
  }
}

// Utility Helpers
function formatBytes(bytes) {
  if (bytes === 0) return '0 B';
  const k = 1024;
  const sizes = ['B', 'KB', 'MB', 'GB'];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
}

function formatBps(bps) {
  if (bps < 1000) return `${bps} bps`;
  if (bps < 1000000) return `${(bps / 1000).toFixed(1)} Kbps`;
  return `${(bps / 1000000).toFixed(2)} Mbps`;
}

function escapeHtml(str) {
  if (!str) return '';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}
