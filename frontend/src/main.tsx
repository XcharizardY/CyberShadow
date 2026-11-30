// Browser and Electron renderer entry point: applies the saved theme and mounts the React app.
import { createRoot } from 'react-dom/client';
import App from './App';
import './style.css';
import './cybershadow.css';
import './rework.css';
import './manual.css';
import './brand.css';
import './minimal.css';
import './login-polish.css';
import './company-onboarding.css';
import './chat-unread.css';
import './admin-setup.css';

try {
  const saved = localStorage.getItem('cybershadow-theme');
  const preferred = window.matchMedia?.('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
  const theme = saved === 'light' || saved === 'dark' ? saved : preferred;
  document.documentElement.dataset.theme = theme;
  document.querySelector('meta[name="color-scheme"]')?.setAttribute('content', theme);
  document.querySelector('meta[name="theme-color"]')?.setAttribute('content', theme === 'dark' ? '#0a0c0b' : '#e9ebe6');
} catch {
  document.documentElement.dataset.theme = 'light';
}

createRoot(document.getElementById('root')!).render(<App />);
