import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { registerSW } from 'virtual:pwa-register';
import App from './App';
import '@fontsource-variable/geist';
import '@fontsource-variable/geist-mono';
import './index.css';
import { errorMessage } from './lib/format';
import { notify } from './lib/notify';
import { initTheme } from './lib/prefs';

initTheme();

// Centralised error handling: anything not caught locally ends up in the notification centre.
window.addEventListener('error', (e) => notify('error', 'Unexpected error', e.message));
window.addEventListener('unhandledrejection', (e) => {
  const reason = e.reason as unknown;
  if (reason instanceof Error && reason.name === 'AbortError') return; // user-cancelled work
  notify('error', 'Unexpected error', errorMessage(reason));
});

if (import.meta.env.PROD) {
  registerSW({
    immediate: true,
    onOfflineReady: () => notify('success', 'Ready to work offline', 'The application and all tools are cached on this device.'),
    onRegisterError: (e) => notify('warn', 'Offline mode unavailable', errorMessage(e)),
  });
}

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
