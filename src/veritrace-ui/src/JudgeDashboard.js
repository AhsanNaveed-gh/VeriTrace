import React, { useState, useEffect, useCallback, useMemo } from 'react';
import axios from 'axios';

const API_URL = 'http://localhost:5251/api/v1';
const PAGE_SIZE = 8;

function JudgeDashboard({ token }) {
  const [evidenceList, setEvidenceList] = useState([]);
  const [loading, setLoading] = useState(true);
  const [verificationResults, setVerificationResults] = useState({});
  const [anchoring, setAnchoring] = useState(false);
  const [anchorReceipt, setAnchorReceipt] = useState(null);
  const [chainAudit, setChainAudit] = useState(null);

  // Search, Filter & Pagination state
  const [searchQuery, setSearchQuery] = useState('');
  const [typeFilter, setTypeFilter] = useState('ALL');
  const [anchorFilter, setAnchorFilter] = useState('ALL');
  const [currentPage, setCurrentPage] = useState(1);

  const fetchEvidence = useCallback(async () => {
    try {
      const res = await axios.get(`${API_URL}/evidence/all`, {
        headers: { Authorization: `Bearer ${token}` }
      });
      setEvidenceList(res.data);
    } catch (err) {
      console.error('Failed to fetch evidence', err);
    } finally {
      setLoading(false);
    }
  }, [token]);

  useEffect(() => {
    fetchEvidence();
  }, [fetchEvidence]);

  useEffect(() => {
    setCurrentPage(1);
  }, [searchQuery, typeFilter, anchorFilter]);

  const anchorChain = async () => {
    setAnchoring(true);
    try {
      const res = await axios.post(
        `${API_URL}/evidence/anchor-integrity`,
        {},
        { headers: { Authorization: `Bearer ${token}` } }
      );
      setAnchorReceipt(res.data);
      await fetchEvidence();
    } catch (err) {
      console.error('Anchor error:', err);
      alert(err.response?.data?.message || 'Failed to anchor to Sepolia. Check API logs.');
    } finally {
      setAnchoring(false);
    }
  };

  const verifyFullChain = async () => {
    try {
      const res = await axios.get(`${API_URL}/evidence/verify-chain`, {
        headers: { Authorization: `Bearer ${token}` }
      });
      setChainAudit(res.data);
    } catch (err) {
      alert('Full chain verification failed.');
    }
  };

  const verifyEvidence = async (evidenceId) => {
    try {
      const res = await axios.get(`${API_URL}/evidence/${evidenceId}/verify`, {
        headers: { Authorization: `Bearer ${token}` }
      });
      setVerificationResults((prev) => ({
        ...prev,
        [evidenceId]: res.data
      }));
    } catch (err) {
      alert('Verification failed.');
    }
  };

  const downloadPdf = async (evidenceId) => {
    try {
      const res = await axios.get(`${API_URL}/evidence/${evidenceId}/pdf`, {
        headers: { Authorization: `Bearer ${token}` },
        responseType: 'blob'
      });

      const blob = new Blob([res.data], { type: 'application/pdf' });
      const url = window.URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.setAttribute('download', `VeriTrace_Evidence_${evidenceId}.pdf`);
      document.body.appendChild(link);
      link.click();
      link.remove();
      window.URL.revokeObjectURL(url);
    } catch (err) {
      console.error('Download Error Details:', err);
      alert('Failed to download PDF. Check the browser console (F12) or API terminal.');
    }
  };

  const stats = useMemo(() => {
    const signedCount = evidenceList.filter((e) => e.isSigned).length;
    const anchoredCount = evidenceList.filter((e) => Boolean(e.blockchainTxHash)).length;
    return {
      total: evidenceList.length,
      signedCount,
      anchoredCount
    };
  }, [evidenceList]);

  const filteredEvidence = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return evidenceList.filter((evt) => {
      const attackType = String(evt.attackType || '').toLowerCase();
      if (typeFilter !== 'ALL' && attackType !== typeFilter.toLowerCase()) return false;
      if (anchorFilter === 'ANCHORED' && !evt.blockchainTxHash) return false;
      if (anchorFilter === 'UNANCHORED' && evt.blockchainTxHash) return false;

      if (q) {
        const haystack = `${evt.sourceIp} ${evt.requestPath} ${evt.requestBody} ${evt.sha256Hash} ${evt.mitreTechniqueId} ${evt.attackType}`.toLowerCase();
        if (!haystack.includes(q)) return false;
      }
      return true;
    });
  }, [evidenceList, searchQuery, typeFilter, anchorFilter]);

  const totalPages = Math.max(1, Math.ceil(filteredEvidence.length / PAGE_SIZE));
  const paginatedEvidence = filteredEvidence.slice(
    (currentPage - 1) * PAGE_SIZE,
    currentPage * PAGE_SIZE
  );

  if (loading) return <p>Loading sealed evidence...</p>;

  return (
    <div className="dashboard judge-dashboard">
      <h2>Forensic Audit Portal</h2>
      <p>
        Review and cryptographically verify the integrity of submitted evidence. This portal is designed for independent auditors who do not trust the system administrators.
      </p>

      {/* Summary KPI Cards */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))', gap: '12px', marginBottom: '20px' }}>
        <div style={{ padding: '14px', backgroundColor: '#1e1e2e', borderRadius: '8px', borderLeft: '4px solid #42a5f5' }}>
          <div style={{ fontSize: '12px', color: '#aaa' }}>Total Sealed Evidence</div>
          <div style={{ fontSize: '24px', fontWeight: 'bold', marginTop: '4px' }}>{stats.total}</div>
        </div>
        <div style={{ padding: '14px', backgroundColor: '#1e1e2e', borderRadius: '8px', borderLeft: '4px solid #4caf50' }}>
          <div style={{ fontSize: '12px', color: '#aaa' }}>ECDSA P-256 Signed</div>
          <div style={{ fontSize: '24px', fontWeight: 'bold', color: '#4caf50', marginTop: '4px' }}>{stats.signedCount} / {stats.total}</div>
        </div>
        <div style={{ padding: '14px', backgroundColor: '#1e1e2e', borderRadius: '8px', borderLeft: '4px solid #ab47bc' }}>
          <div style={{ fontSize: '12px', color: '#aaa' }}>Sepolia Anchored Entries</div>
          <div style={{ fontSize: '24px', fontWeight: 'bold', color: '#ce93d8', marginTop: '4px' }}>{stats.anchoredCount}</div>
        </div>
      </div>

      {/* Judicial Actions Bar */}
      <div style={{ display: 'flex', flexWrap: 'wrap', gap: '12px', marginBottom: '16px' }}>
        <button
          onClick={anchorChain}
          disabled={anchoring}
          className="verify-btn"
          style={{ backgroundColor: '#8e24aa' }}
        >
          {anchoring ? '⏳ Anchoring to Sepolia...' : '🔗 Anchor Current Chain Head to Sepolia'}
        </button>

        <button
          onClick={verifyFullChain}
          className="verify-btn"
          style={{ backgroundColor: '#1565c0' }}
        >
          🛡️ Audit Full Hash Chain
        </button>
      </div>

      {/* Full Chain Audit Banner */}
      {chainAudit && (
        <div style={{ marginBottom: '16px', padding: '12px', backgroundColor: '#1e1e2e', borderRadius: '6px', border: `1px solid ${chainAudit.isChainIntact ? '#4caf50' : '#f44336'}` }}>
          <strong style={{ color: chainAudit.isChainIntact ? '#4caf50' : '#f44336' }}>
            {chainAudit.isChainIntact
              ? `✅ Full Chain Intact (${chainAudit.totalChainEntries} sequential custody links verified)`
              : `❌ Chain Tampering Detected (${chainAudit.brokenLinks?.length} broken links)`}
          </strong>
        </div>
      )}

      {/* Sepolia Anchor Receipt Banner */}
      {anchorReceipt && (
        <div style={{ marginBottom: '18px', padding: '12px', backgroundColor: '#1e1e2e', borderRadius: '6px', border: '1px solid #8e24aa' }}>
          <div style={{ color: '#4caf50', fontWeight: 'bold', marginBottom: '4px' }}>
            ✅ {anchorReceipt.message} ({anchorReceipt.network})
          </div>
          <div style={{ fontSize: '12px', fontFamily: 'monospace', color: '#ccc', wordBreak: 'break-all' }}>
            <strong>Anchored SHA-256 Digest:</strong> {anchorReceipt.anchoredDigest}
          </div>
          {anchorReceipt.transactionHash && (
            <div style={{ fontSize: '12px', marginTop: '6px' }}>
              <strong>Etherscan Proof: </strong>
              <a
                href={`https://sepolia.etherscan.io/tx/${anchorReceipt.transactionHash}`}
                target="_blank"
                rel="noopener noreferrer"
                style={{ color: '#64b5f6', textDecoration: 'underline' }}
              >
                https://sepolia.etherscan.io/tx/{anchorReceipt.transactionHash}
              </a>
            </div>
          )}
        </div>
      )}

      {/* Search & Filter Controls */}
      <div style={{ display: 'flex', flexWrap: 'wrap', gap: '10px', marginBottom: '16px' }}>
        <input
          type="text"
          placeholder="Search IP, payload, SHA-256 hash, or MITRE ID..."
          value={searchQuery}
          onChange={(e) => setSearchQuery(e.target.value)}
          style={{ flex: '1 1 250px', padding: '8px 12px', borderRadius: '6px', border: '1px solid #444', backgroundColor: '#1e1e2e', color: '#fff' }}
        />
        <select
          value={typeFilter}
          onChange={(e) => setTypeFilter(e.target.value)}
          style={{ padding: '8px 12px', borderRadius: '6px', border: '1px solid #444', backgroundColor: '#1e1e2e', color: '#fff' }}
        >
          <option value="ALL">All Attack Types</option>
          <option value="SQLInjection">SQL Injection</option>
          <option value="BOLA">BOLA</option>
          <option value="BruteForce">Brute Force</option>
          <option value="Honeytoken">Honeytoken</option>
        </select>
        <select
          value={anchorFilter}
          onChange={(e) => setAnchorFilter(e.target.value)}
          style={{ padding: '8px 12px', borderRadius: '6px', border: '1px solid #444', backgroundColor: '#1e1e2e', color: '#fff' }}
        >
          <option value="ALL">All Anchor States</option>
          <option value="ANCHORED">Sepolia Anchored Only</option>
          <option value="UNANCHORED">Unanchored Only</option>
        </select>
      </div>

      <table>
        <thead>
          <tr>
            <th>Attack Details (Evidence)</th>
            <th>Cryptographic Hash & Anchor</th>
            <th>Action / Status</th>
          </tr>
        </thead>
        <tbody>
          {paginatedEvidence.length === 0 ? (
            <tr>
              <td colSpan="3" style={{ textAlign: 'center', color: '#888', padding: '20px' }}>
                No matching evidence records found.
              </td>
            </tr>
          ) : (
            paginatedEvidence.map((evt) => {
              const result = verificationResults[evt.id];
              const isAuthentic = result?.status?.includes('GREEN');

              return (
                <tr key={evt.id}>
                  <td>
                    <div style={{ marginBottom: '5px' }}>
                      <strong style={{ color: '#ff5252', fontSize: '16px' }}>{evt.attackType} ATTACK</strong>
                      {evt.mitreTechniqueId && (
                        <span style={{ marginLeft: '8px', fontSize: '12px', color: '#aaa' }}>
                          [{evt.mitreTechniqueId} - {evt.mitreTechniqueName}]
                        </span>
                      )}
                    </div>
                    <div style={{ color: '#ccc' }}>
                      <strong>Attacker IP:</strong> {evt.sourceIp}
                    </div>
                    <div style={{ color: '#ccc' }}>
                      <strong>Target Endpoint:</strong> {evt.requestPath}
                    </div>
                    <div style={{ color: '#ccc' }}>
                      <strong>Payload Intercepted:</strong> <code>{evt.requestBody}</code>
                    </div>
                    <div style={{ fontSize: '12px', color: '#888', marginTop: '10px' }}>
                      Sealed on: {new Date(evt.createdAt).toLocaleString()}
                    </div>
                  </td>

                  <td style={{ width: '270px' }}>
                    <details>
                      <summary style={{ cursor: 'pointer', color: '#1976d2' }}>View Technical Hash</summary>
                      <div style={{ fontFamily: 'monospace', fontSize: '11px', wordBreak: 'break-all', color: '#888', marginTop: '8px' }}>
                        {evt.sha256Hash}
                      </div>
                    </details>

                    <div style={{ fontSize: '12px', marginTop: '8px', color: evt.isSigned ? '#4caf50' : '#ff9800' }}>
                      {evt.isSigned ? '🔏 ECDSA P-256 Signed' : '⚠️ Unsigned'}
                    </div>

                    {evt.blockchainTxHash && (
                      <div style={{ fontSize: '12px', marginTop: '6px' }}>
                        <a
                          href={`https://sepolia.etherscan.io/tx/${evt.blockchainTxHash}`}
                          target="_blank"
                          rel="noopener noreferrer"
                          style={{ color: '#64b5f6', textDecoration: 'underline' }}
                        >
                          ⛓️ View on Sepolia Etherscan
                        </a>
                      </div>
                    )}
                  </td>

                  <td>
                    {result ? (
                      <div className={isAuthentic ? 'status-green' : 'status-red'} style={{ marginBottom: '10px' }}>
                        <strong>{result.status}</strong>
                        <div style={{ fontSize: '11px', marginTop: '4px' }}>
                          Hash: {result.hashValid ? '✅' : '❌'} | ECDSA Sig: {result.signatureValid ? '✅' : '❌'}
                        </div>
                      </div>
                    ) : (
                      <button onClick={() => verifyEvidence(evt.id)} className="verify-btn" style={{ marginBottom: '10px' }}>
                        Verify Integrity
                      </button>
                    )}
                    <br />
                    <button onClick={() => downloadPdf(evt.id)} className="verify-btn" style={{ backgroundColor: '#d32f2f' }}>
                      📄 Download Report
                    </button>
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
          Showing {filteredEvidence.length === 0 ? 0 : (currentPage - 1) * PAGE_SIZE + 1}–
          {Math.min(currentPage * PAGE_SIZE, filteredEvidence.length)} of {filteredEvidence.length} records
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

export default JudgeDashboard;