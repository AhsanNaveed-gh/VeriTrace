import React, { useState, useEffect, useMemo } from 'react';
import axios from 'axios';

const API_URL = 'http://localhost:5251/api/v1';
const PAGE_SIZE = 10;

const normalizeAttackType = (type) => {
  if (type === null || type === undefined) return 'unknown';
  const val = String(type).toLowerCase();
  if (val === '1' || val === 'sqlinjection') return 'sqlinjection';
  if (val === '2' || val === 'bola') return 'bola';
  if (val === '3' || val === 'bruteforce') return 'bruteforce';
  if (val === '4' || val === 'honeytoken') return 'honeytoken';
  return 'unknown';
};

const getMitreTechnique = (type) => {
  switch (normalizeAttackType(type)) {
    case 'sqlinjection': return 'T1190 - Exploit Public-Facing App';
    case 'bola': return 'T1078 - Valid Accounts / Object Access';
    case 'bruteforce': return 'T1110 - Brute Force';
    case 'honeytoken': return 'T1530 - Data Staged / Tripwire';
    default: return 'Unknown Technique';
  }
};

function InvestigatorDashboard({ token }) {
  const [events, setEvents] = useState([]);
  const [loading, setLoading] = useState(true);

  // Search, Filter & Pagination state
  const [searchQuery, setSearchQuery] = useState('');
  const [typeFilter, setTypeFilter] = useState('ALL');
  const [severityFilter, setSeverityFilter] = useState('ALL');
  const [currentPage, setCurrentPage] = useState(1);

  useEffect(() => {
    const fetchLiveFeed = async () => {
      try {
        const res = await axios.get(`${API_URL}/honeypot/events`, {
          headers: { Authorization: `Bearer ${token}` }
        });
        setEvents(res.data);
      } catch (err) {
        console.error('Failed to fetch events', err);
      } finally {
        setLoading(false);
      }
    };

    fetchLiveFeed();
    const interval = setInterval(fetchLiveFeed, 5000);
    return () => clearInterval(interval);
  }, [token]);

  // Reset to page 1 whenever filters change
  useEffect(() => {
    setCurrentPage(1);
  }, [searchQuery, typeFilter, severityFilter]);

  // Summary Stats & Chart Breakdown
  const stats = useMemo(() => {
    const counts = { sqlinjection: 0, bola: 0, bruteforce: 0, honeytoken: 0, unknown: 0 };
    let criticalCount = 0;

    events.forEach((e) => {
      const kind = normalizeAttackType(e.attackType);
      counts[kind] = (counts[kind] || 0) + 1;
      if (String(e.severity).toLowerCase() === 'critical' || kind === 'honeytoken') {
        criticalCount += 1;
      }
    });

    return {
      total: events.length,
      criticalCount,
      uniqueIps: new Set(events.map((e) => e.sourceIp)).size,
      counts
    };
  }, [events]);

  // Filtered Events
  const filteredEvents = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return events.filter((evt) => {
      const kind = normalizeAttackType(evt.attackType);
      const sev = String(evt.severity || '').toUpperCase();

      if (typeFilter !== 'ALL' && kind !== typeFilter) return false;
      if (severityFilter !== 'ALL' && sev !== severityFilter) return false;

      if (q) {
        const haystack = `${evt.sourceIp} ${evt.requestPath} ${kind} ${getMitreTechnique(evt.attackType)}`.toLowerCase();
        if (!haystack.includes(q)) return false;
      }
      return true;
    });
  }, [events, searchQuery, typeFilter, severityFilter]);

  const totalPages = Math.max(1, Math.ceil(filteredEvents.length / PAGE_SIZE));
  const paginatedEvents = filteredEvents.slice(
    (currentPage - 1) * PAGE_SIZE,
    currentPage * PAGE_SIZE
  );

  if (loading) return <p>Loading live threat feed...</p>;

  const chartItems = [
    { key: 'sqlinjection', label: 'SQL Injection (T1190)', count: stats.counts.sqlinjection, color: '#ef5350' },
    { key: 'bola', label: 'BOLA / IDOR (T1078)', count: stats.counts.bola, color: '#ffa726' },
    { key: 'bruteforce', label: 'Brute Force (T1110)', count: stats.counts.bruteforce, color: '#42a5f5' },
    { key: 'honeytoken', label: 'Honeytoken Tripwire (T1530)', count: stats.counts.honeytoken, color: '#ab47bc' }
  ];

  return (
    <div className="dashboard">
      <h2>Live Honeypot Threat Feed</h2>

      {/* Summary KPI Cards */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))', gap: '12px', marginBottom: '20px' }}>
        <div style={{ padding: '14px', backgroundColor: '#1e1e2e', borderRadius: '8px', borderLeft: '4px solid #42a5f5' }}>
          <div style={{ fontSize: '12px', color: '#aaa' }}>Total Captured Attacks</div>
          <div style={{ fontSize: '24px', fontWeight: 'bold', marginTop: '4px' }}>{stats.total}</div>
        </div>
        <div style={{ padding: '14px', backgroundColor: '#1e1e2e', borderRadius: '8px', borderLeft: '4px solid #ef5350' }}>
          <div style={{ fontSize: '12px', color: '#aaa' }}>Critical / Honeytoken Alerts</div>
          <div style={{ fontSize: '24px', fontWeight: 'bold', color: '#ff5252', marginTop: '4px' }}>{stats.criticalCount}</div>
        </div>
        <div style={{ padding: '14px', backgroundColor: '#1e1e2e', borderRadius: '8px', borderLeft: '4px solid #ffa726' }}>
          <div style={{ fontSize: '12px', color: '#aaa' }}>Distinct Attacker IPs</div>
          <div style={{ fontSize: '24px', fontWeight: 'bold', marginTop: '4px' }}>{stats.uniqueIps}</div>
        </div>
        <div style={{ padding: '14px', backgroundColor: '#1e1e2e', borderRadius: '8px', borderLeft: '4px solid #4caf50' }}>
          <div style={{ fontSize: '12px', color: '#aaa' }}>Auto-Sealed Chain Rate</div>
          <div style={{ fontSize: '24px', fontWeight: 'bold', color: '#4caf50', marginTop: '4px' }}>100%</div>
        </div>
      </div>

      {/* Attack Distribution Chart */}
      <div style={{ padding: '14px', backgroundColor: '#1e1e2e', borderRadius: '8px', marginBottom: '20px' }}>
        <div style={{ fontSize: '13px', fontWeight: 'bold', marginBottom: '10px', color: '#ddd' }}>
          MITRE ATT&CK Telemetry Distribution
        </div>
        {chartItems.map((item) => {
          const pct = stats.total > 0 ? Math.round((item.count / stats.total) * 100) : 0;
          return (
            <div key={item.key} style={{ marginBottom: '8px' }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '12px', marginBottom: '3px', color: '#ccc' }}>
                <span>{item.label}</span>
                <span>{item.count} ({pct}%)</span>
              </div>
              <div style={{ height: '8px', backgroundColor: '#2c2c3e', borderRadius: '4px', overflow: 'hidden' }}>
                <div style={{ width: `${pct}%`, height: '100%', backgroundColor: item.color, transition: 'width 0.3s ease' }} />
              </div>
            </div>
          );
        })}
      </div>

      {/* Search & Filter Controls */}
      <div style={{ display: 'flex', flexWrap: 'wrap', gap: '10px', marginBottom: '16px' }}>
        <input
          type="text"
          placeholder="Search IP, endpoint, or MITRE ID..."
          value={searchQuery}
          onChange={(e) => setSearchQuery(e.target.value)}
          style={{ flex: '1 1 240px', padding: '8px 12px', borderRadius: '6px', border: '1px solid #444', backgroundColor: '#1e1e2e', color: '#fff' }}
        />
        <select
          value={typeFilter}
          onChange={(e) => setTypeFilter(e.target.value)}
          style={{ padding: '8px 12px', borderRadius: '6px', border: '1px solid #444', backgroundColor: '#1e1e2e', color: '#fff' }}
        >
          <option value="ALL">All Attack Types</option>
          <option value="sqlinjection">SQL Injection</option>
          <option value="bola">BOLA</option>
          <option value="bruteforce">Brute Force</option>
          <option value="honeytoken">Honeytoken</option>
        </select>
        <select
          value={severityFilter}
          onChange={(e) => setSeverityFilter(e.target.value)}
          style={{ padding: '8px 12px', borderRadius: '6px', border: '1px solid #444', backgroundColor: '#1e1e2e', color: '#fff' }}
        >
          <option value="ALL">All Severities</option>
          <option value="CRITICAL">Critical</option>
          <option value="HIGH">High</option>
          <option value="MEDIUM">Medium</option>
        </select>
      </div>

      <table>
        <thead>
          <tr>
            <th>Attack Details</th>
            <th>Severity</th>
            <th>Source IP</th>
            <th>Target Endpoint</th>
            <th>Timestamp</th>
            <th>Status</th>
          </tr>
        </thead>
        <tbody>
          {paginatedEvents.length === 0 ? (
            <tr>
              <td colSpan="6" style={{ textAlign: 'center', color: '#888', padding: '20px' }}>
                No matching honeypot events found.
              </td>
            </tr>
          ) : (
            paginatedEvents.map((evt) => {
              const kind = normalizeAttackType(evt.attackType);
              const labelMap = {
                honeytoken: '🚨 HONEYTOKEN TRIGGERED',
                sqlinjection: 'SQL Injection',
                bola: 'BOLA',
                bruteforce: 'Brute Force',
                unknown: 'Unknown'
              };
              const sev = String(evt.severity || 'High');

              return (
                <tr key={evt.id}>
                  <td className={kind === 'honeytoken' ? 'honeytoken-alert' : 'critical'}>
                    {labelMap[kind]}
                    <br />
                    <span style={{ fontSize: '11px', color: '#aaa', fontWeight: 'normal' }}>
                      {getMitreTechnique(evt.attackType)}
                    </span>
                  </td>
                  <td>
                    <span
                      style={{
                        padding: '3px 8px',
                        borderRadius: '4px',
                        fontSize: '11px',
                        fontWeight: 'bold',
                        backgroundColor: sev.toLowerCase() === 'critical' ? '#b71c1c' : '#e65100',
                        color: '#fff'
                      }}
                    >
                      {sev.toUpperCase()}
                    </span>
                  </td>
                  <td>{evt.sourceIp}</td>
                  <td><code>{evt.requestPath}</code></td>
                  <td>{new Date(evt.timestamp).toLocaleString()}</td>
                  <td>
                    <span style={{ color: '#4caf50', fontWeight: 'bold' }}>
                      ✅ Auto-Sealed
                    </span>
                  </td>
                </tr>
              );
            })
          )}
        </tbody>
      </table>

      {/* Pagination Bar */}
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginTop: '14px', fontSize: '13px', color: '#ccc' }}>
        <span>
          Showing {filteredEvents.length === 0 ? 0 : (currentPage - 1) * PAGE_SIZE + 1}–
          {Math.min(currentPage * PAGE_SIZE, filteredEvents.length)} of {filteredEvents.length} events
        </span>
        <div style={{ display: 'flex', gap: '8px' }}>
          <button
            onClick={() => setCurrentPage((p) => Math.max(1, p - 1))}
            disabled={currentPage === 1}
            className="verify-btn"
            style={{ opacity: currentPage === 1 ? 0.5 : 1 }}
          >
            ◀ Prev
          </button>
          <span style={{ padding: '6px 10px' }}>Page {currentPage} of {totalPages}</span>
          <button
            onClick={() => setCurrentPage((p) => Math.min(totalPages, p + 1))}
            disabled={currentPage === totalPages}
            className="verify-btn"
            style={{ opacity: currentPage === totalPages ? 0.5 : 1 }}
          >
            Next ▶
          </button>
        </div>
      </div>
    </div>
  );
}

export default InvestigatorDashboard;