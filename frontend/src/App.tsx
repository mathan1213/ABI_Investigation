import React from 'react';
import { BrowserRouter, Routes, Route, useLocation } from 'react-router-dom';
import { AuthProvider } from './context/AuthContext';
import { ScanProvider } from './context/ScanContext';
import { Navbar } from './components/Navbar';
import { Footer } from './components/Footer';
import { ToastContainer } from './components/ToastContainer';
import { ProtectedRoute } from './components/ProtectedRoute';

import { Dashboard } from './pages/Dashboard';
import { LinkTelegram } from './pages/LinkTelegram';
import { RepoCheck } from './pages/RepoCheck';
import { NetworkCheck } from './pages/NetworkCheck';
import { Report } from './pages/Report';
import { Login } from './pages/Login';
import { Register } from './pages/Register';
import { VerifyEmail } from './pages/VerifyEmail';
import { Privacy } from './pages/Privacy';
import { AdminLogin } from './pages/AdminLogin';
import { AdminDashboard } from './pages/AdminDashboard';
import { NotFound } from './pages/NotFound';

const liveTools = import.meta.env.DEV && import.meta.env.VITE_ENABLE_LOCAL_TOOLS === 'true';
const publicRegistration = import.meta.env.VITE_ALLOW_REGISTRATION !== 'false';

const Unavailable: React.FC<{ text: string }> = ({text}) => (
  <section className="max-w-lg rounded-xl border border-slate-700 p-6 text-slate-200">
    <h1 className="mb-2 text-xl font-bold">Unavailable in this deployment</h1>
    <p>{text}</p>
  </section>
);

const AppContent: React.FC = () => {
  const location = useLocation();
  const isAdminRoute = location.pathname.startsWith('/admin');

  // Separate Admin Experience: Custom full-screen portal & layout without user navbar
  if (isAdminRoute) {
    return (
      <div className="min-h-screen bg-[#070B14] text-slate-100 selection:bg-purple-500/30 selection:text-purple-200">
        <Routes>
          <Route path="/admin/login" element={<AdminLogin />} />
          <Route
            path="/admin"
            element={
              <ProtectedRoute adminOnly>
                <AdminDashboard />
              </ProtectedRoute>
            }
          />
          <Route
            path="/admin/*"
            element={
              <ProtectedRoute adminOnly>
                <AdminDashboard />
              </ProtectedRoute>
            }
          />
        </Routes>
        <ToastContainer />
      </div>
    );
  }

  // Standard User Experience: public navigation, pages & footer
  return (
    <div className="min-h-screen flex flex-col bg-[#0B1220] bg-cyber-gradient text-slate-100 selection:bg-cyan-500/30 selection:text-cyan-200">
      {/* Top Sticky User Navigation */}
      <Navbar />

      {/* Main Page Area */}
      <main className="flex-1 w-full max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-8 md:py-10">
        <Routes>
          {/* Public Auth & Info Routes */}
          <Route path="/login" element={<Login />} />
          <Route path="/register" element={publicRegistration ? <Register /> : <Unavailable text="This demo uses accounts supplied by the operator." />} />
          <Route path="/verify-email" element={<VerifyEmail />} />
          <Route path="/privacy" element={<Privacy />} />

          {/* Protected User Routes */}
          <Route
            path="/"
            element={
              <ProtectedRoute>
                <Dashboard />
              </ProtectedRoute>
            }
          />
          <Route
            path="/dashboard"
            element={
              <ProtectedRoute>
                <Dashboard />
              </ProtectedRoute>
            }
          />
          <Route
            path="/telegram"
            element={
              <ProtectedRoute>
                <LinkTelegram />
              </ProtectedRoute>
            }
          />
          <Route
            path="/repo"
            element={
              <ProtectedRoute>
                {liveTools ? <RepoCheck /> : <Unavailable text="Live repository checks are off. Use Telegram export analysis or the dashboard’s sample data." />}
              </ProtectedRoute>
            }
          />
          <Route
            path="/network"
            element={
              <ProtectedRoute>
                {liveTools ? <NetworkCheck /> : <Unavailable text="Live network checks are off. Use Telegram export analysis or the dashboard’s sample data." />}
              </ProtectedRoute>
            }
          />
          <Route
            path="/report"
            element={
              <ProtectedRoute>
                <Report />
              </ProtectedRoute>
            }
          />

          {/* Fallback */}
          <Route path="*" element={<NotFound />} />
        </Routes>
      </main>

      {/* Toast Notification Container */}
      <ToastContainer />

      {/* Privacy-Centric Footer */}
      <Footer />
    </div>
  );
};

export const App: React.FC = () => {
  return (
    <AuthProvider>
      <ScanProvider>
        <BrowserRouter>
          <AppContent />
        </BrowserRouter>
      </ScanProvider>
    </AuthProvider>
  );
};

export default App;
