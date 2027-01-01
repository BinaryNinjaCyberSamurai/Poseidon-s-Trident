import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { useBackend } from './api';
import { App } from './App';
import './styles.css';

async function start() {
  if (import.meta.env.MODE === 'demo') {
    useBackend((await import('./demo')).demo);
  }
  createRoot(document.getElementById('root')!).render(
    <StrictMode>
      <App />
    </StrictMode>,
  );
}

void start();
