import React from 'react';
import ReactDOM from 'react-dom/client';
import './index.css';
import App from './App';
import reportWebVitals from './reportWebVitals';

// --- SILENCE RESIZEOBSERVER ERROR ---
const resizeObserverErrorHandler = (e) => {
  if (
    e.message === "ResizeObserver loop completed with undelivered notifications." ||
    e.message === "ResizeObserver loop limit exceeded"
  ) {
    // Prevent the error from bubbling up to the React Error Overlay
    e.stopImmediatePropagation();
    // Prevent the browser console from showing the error
    e.preventDefault();
  }
};

window.addEventListener('error', resizeObserverErrorHandler);
// ------------------------------------

const root = ReactDOM.createRoot(document.getElementById('root'));
root.render(
  <React.StrictMode>
    <App />
  </React.StrictMode>
);

reportWebVitals();