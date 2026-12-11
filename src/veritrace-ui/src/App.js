import React, { useState } from 'react';
import { BrowserRouter as Router, Routes, Route, Navigate } from 'react-router-dom';
import Login from './Login';
import InvestigatorDashboard from './InvestigatorDashboard';
import JudgeDashboard from './JudgeDashboard';
import './App.css';

function App() {
  const [token, setToken] = useState(localStorage.getItem('token') || null);
  const [role, setRole] = useState(localStorage.getItem('role') || null);

  const handleLogin = (newToken, newRole) => {
    setToken(newToken);
    setRole(newRole);
    localStorage.setItem('token', newToken);
    localStorage.setItem('role', newRole);
  };

  const handleLogout = () => {
    setToken(null);
    setRole(null);
    localStorage.removeItem('token');
    localStorage.removeItem('role');
  };

  return (
    <Router>
      <div className="app-container">
        {token && (
          <nav className="navbar">
            <h2>VeriTrace Forensics</h2>
            <button onClick={handleLogout} className="logout-btn">Logout</button>
          </nav>
        )}
        
        <Routes>
          {/* 1. If not logged in, show Login. If logged in, go to the right dashboard */}
          <Route path="/" element={
            !token ? <Login onLogin={handleLogin} /> : 
            (role === 'Auditor' || role === 'JudicialReviewer') ? <Navigate to="/judge" /> : <Navigate to="/investigator" />
          } />
          
          {/* 2. Investigator Route (Admin or Investigator) */}
          <Route path="/investigator" element={
            token && (role === 'Admin' || role === 'Investigator') ? <InvestigatorDashboard token={token} /> : <Navigate to="/" />
          } />
          
          {/* 3. Auditor Route (Auditor or JudicialReviewer) */}
          <Route path="/judge" element={
            token && (role === 'Auditor' || role === 'JudicialReviewer') ? <JudgeDashboard token={token} /> : <Navigate to="/" />
          } />
        </Routes>
      </div>
    </Router>
  );
}

export default App;