import { lazy } from 'react';
import { HashRouter, Route, Routes } from 'react-router-dom';
import { Layout } from './components/shell/Layout';

// Pages are lazy so the first paint only loads the shell. Heavy engines load on demand inside each tool.
const Dashboard = lazy(() => import('./pages/Dashboard'));
const ToolPage = lazy(() => import('./pages/ToolPage'));
const Cases = lazy(() => import('./pages/Cases'));
const CaseDetail = lazy(() => import('./pages/CaseDetail'));
const Evidence = lazy(() => import('./pages/Evidence'));
const Iocs = lazy(() => import('./pages/Iocs'));
const Timeline = lazy(() => import('./pages/Timeline'));
const Reports = lazy(() => import('./pages/Reports'));
const Settings = lazy(() => import('./pages/Settings'));
const Docs = lazy(() => import('./pages/Docs'));

function NotFound() {
  return <div className="mx-auto max-w-xl p-8 text-center"><h1 className="text-xl font-semibold">Page not found</h1><p className="mt-1 text-muted">Use search (Ctrl+K) or the sidebar to find a tool.</p></div>;
}

/** Hash routing: deep links never reach the static host, so GitHub Pages needs no 404 fallback or rewrite rules. */
export default function App() {
  return (
    <HashRouter>
      <Routes>
        <Route element={<Layout />}>
          <Route index element={<Dashboard />} />
          <Route path="tool/:id" element={<ToolPage />} />
          <Route path="cases" element={<Cases />} />
          <Route path="cases/:id" element={<CaseDetail />} />
          <Route path="evidence" element={<Evidence />} />
          <Route path="iocs" element={<Iocs />} />
          <Route path="timeline" element={<Timeline />} />
          <Route path="reports" element={<Reports />} />
          <Route path="settings" element={<Settings />} />
          <Route path="docs" element={<Docs />} />
          <Route path="*" element={<NotFound />} />
        </Route>
      </Routes>
    </HashRouter>
  );
}
