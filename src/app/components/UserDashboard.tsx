import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Shield,
  Lock,
  Bot,
  Settings,
  LogOut,
  RefreshCw,
  AlertTriangle,
  CheckCircle2,
  KeyRound,
  Fingerprint,
  FileText,
  FileSpreadsheet,
  Smartphone,
  Clock,
  Server,
  LayoutDashboard,
  Bell,
  Image as ImageIcon,
} from 'lucide-react';
import { supabase, apiRequest } from '@/lib/supabase';
import { evaluateDeterministicRisk, parseDeviceInfo } from '@/lib/securityEngine';
import { exportSecurityReportCsv, exportSecurityReportPdf } from '@/lib/reportExport';
import { SecurityLayers } from './SecurityLayers';
import { DataVault } from './DataVault';
import { PhotoAlbum } from './PhotoAlbum';
import { SecurityAssistant } from './SecurityAssistant';
import { AccountSettings } from './AccountSettings';
import { AppLockModal } from './AppLockModal';
import type {
  UserProfile,
  UserSettingsRecord,
  VaultFolderRecord,
  VaultItemRecord,
  WebAuthnCredentialRecord,
  LoginHistoryRecord,
  UserSessionRecord,
  FirewallEventRecord,
  IdsAlertRecord,
  SecurityEventRecord,
  RiskAssessment,
  HealthStatus,
  ThemePreference,
} from '@/lib/types';

interface UserDashboardProps {
  profile: UserProfile;
  themePreference: ThemePreference;
  onChangeTheme: (t: ThemePreference) => void;
  onProfileUpdated: (p: UserProfile) => void;
  onSignOut: () => Promise<void>;
}

type UserTab = 'dashboard' | 'vault' | 'album' | 'security' | 'notifications' | 'settings';
type SecuritySubTab = 'assistant' | 'layers';

function explainUserAlertSimple(alertType: string): string {
  switch (alertType) {
    case 'IDS_NEW_DEVICE_SIGNIN':
      return 'A sign-in came from a browser or device fingerprint that had not accessed your account before.';
    case 'IDS_NEW_IP_SIGNIN':
      return 'A sign-in originated from an IP address not seen in your previous sessions.';
    case 'IDS_SUCCESS_AFTER_FAILURES':
      return 'A successful login occurred shortly after multiple failed password attempts.';
    case 'IDS_BRUTE_FORCE_ATTEMPT':
      return 'Multiple failed password attempts targeted your account within a short time window.';
    case 'IDS_INJECTION_PROBE_DETECTED':
      return 'The Application Firewall blocked a request containing suspicious script or SQL syntax.';
    default:
      return 'Security telemetry flagged an access or authentication event that may need verification.';
  }
}

export function UserDashboard({
  profile,
  themePreference,
  onChangeTheme,
  onProfileUpdated,
  onSignOut,
}: UserDashboardProps) {
  const [activeTab, setActiveTab] = useState<UserTab>('dashboard');
  const [securitySubTab, setSecuritySubTab] = useState<SecuritySubTab>('assistant');
  const [notifFilter, setNotifFilter] = useState<'all' | 'open_alerts' | 'firewall' | 'logins'>('all');

  const [loading, setLoading] = useState(true);
  const [analyzingRisk, setAnalyzingRisk] = useState(false);
  const [lockReason, setLockReason] = useState<string | undefined>(undefined);
  const [isLocked, setIsLocked] = useState(() => {
    if (!profile.app_lock_enabled) return false;
    const navigation = performance.getEntriesByType('navigation')[0] as PerformanceNavigationTiming | undefined;
    return navigation?.type === 'reload';
  });

  const [settings, setSettings] = useState<UserSettingsRecord | null>(null);
  const [vaultItems, setVaultItems] = useState<VaultItemRecord[]>([]);
  const [vaultFolders, setVaultFolders] = useState<VaultFolderRecord[]>([]);
  const [passkeys, setPasskeys] = useState<WebAuthnCredentialRecord[]>([]);
  const [loginHistory, setLoginHistory] = useState<LoginHistoryRecord[]>([]);
  const [sessions, setSessions] = useState<UserSessionRecord[]>([]);
  const [firewallEvents, setFirewallEvents] = useState<FirewallEventRecord[]>([]);
  const [idsAlerts, setIdsAlerts] = useState<IdsAlertRecord[]>([]);
  const [securityEvents, setSecurityEvents] = useState<SecurityEventRecord[]>([]);
  const [healthStatus, setHealthStatus] = useState<HealthStatus | null>(null);
  const [riskAssessment, setRiskAssessment] = useState<RiskAssessment>(() =>
    evaluateDeterministicRisk({
      profile,
      loginHistory: [],
      idsAlerts: [],
      firewallEvents: [],
      sessions: [],
      passkeyCount: 0,
    })
  );

  const inactivityTimeoutSec = profile.app_lock_timeout_sec || 30;

  const refreshHealth = useCallback(async () => {
    const start = performance.now();
    const res = await apiRequest<HealthStatus>('/api/health');
    const latencyMs = Math.round(performance.now() - start);
    if (res.ok && res.data && typeof res.data.ok === 'boolean') {
      setHealthStatus({ ...res.data, latencyMs });
    } else {
      setHealthStatus({
        ok: false,
        service: 'Chakravyuh AI Security Gateway',
        timestamp: new Date().toISOString(),
        supabaseConfigured: false,
        aiEngineMode: 'deterministic_rule_engine',
        latencyMs,
      });
    }
  }, []);

  const loadAllTelemetry = useCallback(async () => {
    setLoading(true);
    try {
      const [
        { data: vData },
        { data: fData, error: fErr },
        { data: pkData },
        { data: lhData },
        { data: sessData },
        { data: fwData },
        { data: idsData },
        { data: evData },
        { data: setData },
      ] = await Promise.all([
        supabase
          .from('vault_items')
          .select('*')
          .eq('user_id', profile.id)
          .order('created_at', { ascending: false }),
        supabase
          .from('vault_folders')
          .select('*')
          .eq('user_id', profile.id)
          .order('name', { ascending: true }),
        supabase
          .from('webauthn_credentials')
          .select('*')
          .eq('user_id', profile.id)
          .order('created_at', { ascending: false }),
        supabase
          .from('login_history')
          .select('*')
          .eq('user_id', profile.id)
          .order('created_at', { ascending: false })
          .limit(30),
        supabase
          .from('user_sessions')
          .select('*')
          .eq('user_id', profile.id)
          .order('created_at', { ascending: false }),
        supabase
          .from('firewall_events')
          .select('*')
          .eq('user_id', profile.id)
          .order('created_at', { ascending: false })
          .limit(30),
        supabase
          .from('ids_alerts')
          .select('*')
          .eq('user_id', profile.id)
          .order('created_at', { ascending: false })
          .limit(30),
        supabase
          .from('security_events')
          .select('*')
          .eq('user_id', profile.id)
          .order('created_at', { ascending: false })
          .limit(30),
        supabase
          .from('user_settings')
          .select('*')
          .eq('user_id', profile.id)
          .maybeSingle(),
      ]);

      const v = (vData || []) as VaultItemRecord[];
      const pk = (pkData || []) as WebAuthnCredentialRecord[];
      const lh = (lhData || []) as LoginHistoryRecord[];
      const sess = (sessData || []) as UserSessionRecord[];
      const fw = (fwData || []) as FirewallEventRecord[];
      const ids = (idsData || []) as IdsAlertRecord[];
      const ev = (evData || []) as SecurityEventRecord[];

      setVaultItems(v);
      setVaultFolders(!fErr && fData ? (fData as VaultFolderRecord[]) : []);
      setPasskeys(pk);
      setLoginHistory(lh);
      setSessions(sess);
      setFirewallEvents(fw);
      setIdsAlerts(ids);
      setSecurityEvents(ev);
      if (setData) setSettings(setData as UserSettingsRecord);

      setRiskAssessment(
        evaluateDeterministicRisk({
          profile,
          loginHistory: lh,
          idsAlerts: ids,
          firewallEvents: fw,
          sessions: sess,
          passkeyCount: pk.length,
        })
      );
    } finally {
      setLoading(false);
    }
  }, [profile]);

  useEffect(() => {
    void loadAllTelemetry();
    void refreshHealth();
  }, [loadAllTelemetry, refreshHealth]);

  // Automatic portal lock after inactivity (default 30s)
  useEffect(() => {
    if (isLocked) return;

    let timer: ReturnType<typeof setTimeout>;
    const timeoutMs = inactivityTimeoutSec * 1000;

    const resetTimer = () => {
      clearTimeout(timer);
      timer = setTimeout(() => {
        setLockReason(`Automatically locked after ${inactivityTimeoutSec} seconds of inactivity.`);
        setIsLocked(true);
      }, timeoutMs);
    };

    resetTimer();
    const events = ['mousemove', 'keydown', 'click', 'scroll', 'touchstart'];
    events.forEach((ev) => window.addEventListener(ev, resetTimer, { passive: true }));
    return () => {
      clearTimeout(timer);
      events.forEach((ev) => window.removeEventListener(ev, resetTimer));
    };
  }, [inactivityTimeoutSec, isLocked]);

  const handleRunRiskAnalysis = async () => {
    setAnalyzingRisk(true);
    try {
      const res = await apiRequest<{
        riskScore: number;
        riskLevel: RiskAssessment['riskLevel'];
        engineType: RiskAssessment['engineType'];
        factors: RiskAssessment['factors'];
        recommendations: string[];
        summary: string;
      }>('/api/security/analyze-risk', { method: 'POST' });

      if (res.ok && res.data) {
        setRiskAssessment({
          ...res.data,
          assessedAt: new Date().toISOString(),
        });
      } else {
        const local = evaluateDeterministicRisk({
          profile,
          loginHistory,
          idsAlerts,
          firewallEvents,
          sessions,
          passkeyCount: passkeys.length,
        });
        setRiskAssessment(local);
      }
    } finally {
      setAnalyzingRisk(false);
    }
  };

  const timelineItems = useMemo(() => {
    const items: Array<{
      id: string;
      time: string;
      category: 'AUTH' | 'FIREWALL' | 'IDS' | 'SECURITY';
      title: string;
      detail: string;
      severity: 'low' | 'medium' | 'high' | 'critical';
    }> = [];

    for (const ev of securityEvents) {
      items.push({
        id: `ev-${ev.id}`,
        time: ev.created_at,
        category: 'SECURITY',
        title: ev.event_type,
        detail: ev.details,
        severity: ev.severity,
      });
    }
    for (const fw of firewallEvents.filter((f) => f.action !== 'allowed')) {
      items.push({
        id: `fw-${fw.id}`,
        time: fw.created_at,
        category: 'FIREWALL',
        title: `${fw.action.toUpperCase()}: ${fw.rule_triggered}`,
        detail: `${fw.method} ${fw.endpoint} from ${fw.source_ip}`,
        severity: fw.severity,
      });
    }
    for (const al of idsAlerts) {
      items.push({
        id: `ids-${al.id}`,
        time: al.created_at,
        category: 'IDS',
        title: al.alert_type,
        detail: al.description,
        severity: al.severity,
      });
    }
    for (const lh of loginHistory.slice(0, 12)) {
      items.push({
        id: `lh-${lh.id}`,
        time: lh.created_at,
        category: 'AUTH',
        title: lh.success ? `Login Success (${lh.auth_method})` : `Login Failed (${lh.auth_method})`,
        detail: `IP: ${lh.ip_address || 'unknown'} • ${parseDeviceInfo(lh.user_agent).summary}`,
        severity: lh.success ? 'low' : 'high',
      });
    }

    return items
      .sort((a, b) => new Date(b.time).getTime() - new Date(a.time).getTime())
      .slice(0, 35);
  }, [securityEvents, firewallEvents, idsAlerts, loginHistory]);

  const threatAlerts = useMemo(() => {
    const openIds = idsAlerts.filter((a) => !a.resolved);
    const blockedFw = firewallEvents.filter((f) => f.action !== 'allowed');
    const failedLogins = loginHistory.filter((l) => !l.success);
    return { openIds, blockedFw, failedLogins };
  }, [idsAlerts, firewallEvents, loginHistory]);

  const notificationCount = threatAlerts.openIds.length + threatAlerts.failedLogins.slice(0, 5).length;

  const riskBadgeColors: Record<RiskAssessment['riskLevel'], string> = {
    low: 'bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 border-emerald-500/30',
    medium: 'bg-amber-500/10 text-amber-600 dark:text-amber-400 border-amber-500/30',
    high: 'bg-orange-500/10 text-orange-600 dark:text-orange-400 border-orange-500/30',
    critical: 'bg-red-500/10 text-red-600 dark:text-red-400 border-red-500/30',
  };

  const reportPayload = {
    profile,
    risk: riskAssessment,
    loginHistory,
    idsAlerts,
    firewallEvents,
    sessions,
    vaultCount: vaultItems.length,
    passkeyCount: passkeys.length,
  };

  const openAiAssistant = () => {
    setSecuritySubTab('assistant');
    setActiveTab('security');
  };

  return (
    <div className="min-h-screen bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100">
      {isLocked && (
        <AppLockModal
          profile={profile}
          lockReason={lockReason}
          onUnlock={() => {
            setIsLocked(false);
            setLockReason(undefined);
          }}
          onSignOut={onSignOut}
          onProfileUpdated={onProfileUpdated}
        />
      )}

      <header className="sticky top-0 z-30 border-b border-slate-200 dark:border-slate-800 bg-white/85 dark:bg-slate-950/85 backdrop-blur-md">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 h-16 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <div className="p-2 rounded-xl bg-cyan-500/10 border border-cyan-500/30">
              <Shield className="w-5 h-5 text-cyan-600 dark:text-cyan-400" />
            </div>
            <div>
              <div className="font-bold text-sm sm:text-base flex items-center gap-2">
                <span>Chakravyuh AI</span>
                <span className="text-[11px] px-2 py-0.5 rounded-full bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 border border-emerald-500/25 font-medium">
                  RLS ISOLATED
                </span>
              </div>
              <div className="text-xs text-slate-500">
                @{profile.username} &bull; {profile.display_name || profile.email}
              </div>
            </div>
          </div>

          <div className="flex items-center gap-2">
            <span className="hidden md:inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-slate-100 dark:bg-slate-900 border border-slate-200 dark:border-slate-800 text-[11px] text-slate-500">
              <Clock className="w-3 h-3 text-purple-500" />
              Auto-Lock: {inactivityTimeoutSec}s
            </span>
            <button
              type="button"
              onClick={openAiAssistant}
              className="hidden sm:inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300 text-xs font-medium"
            >
              <Bot className="w-3.5 h-3.5" />
              AI Assistant
            </button>
            <button
              type="button"
              onClick={() => {
                setLockReason('Session manually locked.');
                setIsLocked(true);
              }}
              title="Lock session now"
              className="px-3 py-1.5 rounded-lg border border-purple-500/30 bg-purple-500/10 text-purple-700 dark:text-purple-300 text-xs font-medium inline-flex items-center gap-1.5"
            >
              <Lock className="w-3.5 h-3.5" />
              <span className="hidden sm:inline">Lock</span>
            </button>
            <button
              type="button"
              onClick={() => {
                void loadAllTelemetry();
                void refreshHealth();
              }}
              title="Refresh telemetry"
              className="p-2 rounded-lg border border-slate-200 dark:border-slate-800 hover:bg-slate-100 dark:hover:bg-slate-900 text-slate-500"
            >
              <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin' : ''}`} />
            </button>
            <button
              type="button"
              onClick={onSignOut}
              className="px-3 py-1.5 rounded-lg bg-slate-900 dark:bg-slate-800 hover:bg-red-600 text-white text-xs font-medium inline-flex items-center gap-1.5 transition-colors"
            >
              <LogOut className="w-3.5 h-3.5" />
              Sign Out
            </button>
          </div>
        </div>
      </header>

      <main className="max-w-7xl mx-auto px-4 sm:px-6 py-6 space-y-6">
        {/* Clean 5-Item Primary Navigation */}
        <nav className="flex flex-wrap gap-2 border-b border-slate-200 dark:border-slate-800 pb-3">
          {(
            [
              { id: 'dashboard', label: 'Dashboard', icon: LayoutDashboard },
              { id: 'vault', label: 'My Digital Vault', icon: KeyRound },
              { id: 'album', label: 'Album', icon: ImageIcon },
              { id: 'security', label: 'Security', icon: Shield },
              { id: 'notifications', label: 'Notifications', icon: Bell, badge: notificationCount },
              { id: 'settings', label: 'Settings', icon: Settings },
            ] as Array<{ id: UserTab; label: string; icon: typeof Shield; badge?: number }>
          ).map((tab) => {
            const Icon = tab.icon;
            return (
              <button
                key={tab.id}
                type="button"
                onClick={() => setActiveTab(tab.id)}
                className={`px-4 py-2 rounded-xl text-xs sm:text-sm font-medium inline-flex items-center gap-2 transition-colors ${
                  activeTab === tab.id
                    ? 'bg-cyan-600 text-white shadow-sm'
                    : 'bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-300 hover:border-cyan-500/40'
                }`}
              >
                <Icon className="w-4 h-4" />
                {tab.label}
                {typeof tab.badge === 'number' && tab.badge > 0 && (
                  <span
                    className={`px-1.5 py-0.5 rounded-full text-[10px] font-bold ${
                      activeTab === tab.id
                        ? 'bg-white text-cyan-700'
                        : 'bg-red-500/15 text-red-600 dark:text-red-300'
                    }`}
                  >
                    {tab.badge}
                  </span>
                )}
              </button>
            );
          })}
        </nav>

        {/* 1. DASHBOARD */}
        {activeTab === 'dashboard' && (
          <div className="space-y-6">
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
              <div className="rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-5">
                <div className="text-xs text-slate-500 mb-1">Security Risk Score</div>
                <div className="flex items-baseline justify-between">
                  <span className="text-2xl font-extrabold">{riskAssessment.riskScore}/100</span>
                  <span
                    className={`px-2.5 py-0.5 rounded-full text-[11px] font-bold uppercase border ${
                      riskBadgeColors[riskAssessment.riskLevel]
                    }`}
                  >
                    {riskAssessment.riskLevel}
                  </span>
                </div>
                <div className="text-[11px] text-slate-500 mt-2">
                  {riskAssessment.engineType === 'hybrid_llm_assisted'
                    ? 'Hybrid LLM + Rule Engine'
                    : 'Deterministic Rule Engine'}
                </div>
              </div>

              <button
                type="button"
                onClick={() => setActiveTab('vault')}
                className="text-left rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 hover:border-purple-500/40 p-5 transition-colors"
              >
                <div className="text-xs text-slate-500 mb-1">My Digital Vault</div>
                <div className="flex items-baseline justify-between">
                  <span className="text-2xl font-extrabold">{vaultItems.length}</span>
                  <span className="text-xs font-medium text-purple-600 dark:text-purple-400">
                    {vaultFolders.length} Folder(s)
                  </span>
                </div>
                <div className="text-[11px] text-slate-500 mt-2">
                  {profile.vault_verifier_ciphertext
                    ? 'AES-256-GCM Master Key Active'
                    : 'Initialize Vault Passphrase ->'}
                </div>
              </button>

              <button
                type="button"
                onClick={() => setActiveTab('notifications')}
                className="text-left rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 hover:border-cyan-500/40 p-5 transition-colors"
              >
                <div className="text-xs text-slate-500 mb-1">Alerts &amp; Notifications</div>
                <div className="flex items-baseline justify-between">
                  <span className="text-2xl font-extrabold">{threatAlerts.openIds.length}</span>
                  <span className="text-xs font-medium text-blue-600 dark:text-blue-400">
                    {threatAlerts.blockedFw.length} FW blocks
                  </span>
                </div>
                <div className="text-[11px] text-slate-500 mt-2">
                  {idsAlerts.length} total IDS alert(s) logged
                </div>
              </button>

              <div className="rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-5">
                <div className="text-xs text-slate-500 mb-1">Authentication Hardening</div>
                <div className="flex items-center gap-2 mt-1">
                  <Fingerprint className="w-5 h-5 text-cyan-500" />
                  <span className="text-sm font-bold">
                    {passkeys.length} Passkey(s) &bull; PIN {profile.app_lock_enabled ? 'ON' : 'OFF'}
                  </span>
                </div>
                <div className="text-[11px] text-slate-500 mt-2">
                  Active sessions: {sessions.filter((s) => s.is_active).length}
                </div>
              </div>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
              {/* AI Posture & Reports */}
              <div className="lg:col-span-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-6">
                <div className="flex flex-wrap items-center justify-between gap-2 mb-4">
                  <h3 className="font-bold text-base">AI Security Posture &amp; Reports</h3>
                  <div className="flex items-center gap-1.5">
                    <button
                      type="button"
                      onClick={() => exportSecurityReportPdf(reportPayload)}
                      className="px-2.5 py-1.5 rounded-lg border border-slate-200 dark:border-slate-800 hover:border-cyan-500 text-xs font-medium inline-flex items-center gap-1"
                    >
                      <FileText className="w-3.5 h-3.5 text-cyan-500" />
                      PDF
                    </button>
                    <button
                      type="button"
                      onClick={() => exportSecurityReportCsv(reportPayload)}
                      className="px-2.5 py-1.5 rounded-lg border border-slate-200 dark:border-slate-800 hover:border-emerald-500 text-xs font-medium inline-flex items-center gap-1"
                    >
                      <FileSpreadsheet className="w-3.5 h-3.5 text-emerald-500" />
                      CSV
                    </button>
                    <button
                      type="button"
                      onClick={handleRunRiskAnalysis}
                      disabled={analyzingRisk}
                      className="px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-semibold inline-flex items-center gap-1.5"
                    >
                      <RefreshCw className={`w-3.5 h-3.5 ${analyzingRisk ? 'animate-spin' : ''}`} />
                      Analyze
                    </button>
                  </div>
                </div>

                <p className="text-xs text-slate-600 dark:text-slate-300 leading-relaxed mb-4">
                  {riskAssessment.summary}
                </p>

                <div className="space-y-2 mb-4">
                  {riskAssessment.recommendations.map((rec, idx) => (
                    <div
                      key={idx}
                      className="p-3 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-xs flex items-start gap-2.5"
                    >
                      <CheckCircle2 className="w-4 h-4 text-emerald-500 shrink-0 mt-0.5" />
                      <span>{rec}</span>
                    </div>
                  ))}
                </div>

                <button
                  type="button"
                  onClick={openAiAssistant}
                  className="w-full py-2.5 rounded-xl bg-emerald-600/10 hover:bg-emerald-600/20 border border-emerald-500/30 text-emerald-700 dark:text-emerald-300 text-xs font-semibold inline-flex items-center justify-center gap-2"
                >
                  <Bot className="w-4 h-4" />
                  Ask Personal AI Security Assistant (URLs, Alerts, Posture)
                </button>
              </div>

              {/* Recent Threat Alerts Preview */}
              <div className="lg:col-span-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-6">
                <div className="flex items-center justify-between mb-4">
                  <h3 className="font-bold text-base">Recent Security Alerts</h3>
                  <button
                    type="button"
                    onClick={() => setActiveTab('notifications')}
                    className="text-xs text-cyan-600 dark:text-cyan-400 hover:underline"
                  >
                    Open Notifications &rarr;
                  </button>
                </div>
                <div className="space-y-2.5 max-h-72 overflow-y-auto pr-1">
                  {threatAlerts.openIds.length === 0 && threatAlerts.blockedFw.length === 0 ? (
                    <div className="p-5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-xs text-slate-500 flex items-center gap-2.5">
                      <CheckCircle2 className="w-5 h-5 text-emerald-500 shrink-0" />
                      <span>
                        No unresolved IDS alerts or blocked firewall events exist in your account telemetry.
                      </span>
                    </div>
                  ) : (
                    <>
                      {threatAlerts.openIds.slice(0, 5).map((al) => (
                        <div
                          key={al.id}
                          className="p-3 rounded-xl bg-red-500/5 border border-red-500/25 text-xs"
                        >
                          <div className="flex items-center justify-between gap-2 mb-1">
                            <span className="font-semibold text-red-600 dark:text-red-400 flex items-center gap-1.5">
                              <AlertTriangle className="w-3.5 h-3.5" />
                              {al.alert_type}
                            </span>
                            <span className="text-[10px] uppercase px-2 py-0.5 rounded bg-red-500/15 text-red-600 dark:text-red-300 font-bold">
                              {al.severity}
                            </span>
                          </div>
                          <p className="text-slate-600 dark:text-slate-300">{al.description}</p>
                        </div>
                      ))}
                      {threatAlerts.blockedFw.slice(0, 4).map((fw) => (
                        <div
                          key={fw.id}
                          className="p-3 rounded-xl bg-amber-500/5 border border-amber-500/25 text-xs"
                        >
                          <div className="flex items-center justify-between gap-2 mb-1">
                            <span className="font-mono font-semibold text-amber-700 dark:text-amber-300">
                              {fw.rule_triggered}
                            </span>
                            <span className="text-[10px] uppercase px-2 py-0.5 rounded bg-amber-500/15 font-bold">
                              {fw.action}
                            </span>
                          </div>
                          <p className="text-slate-600 dark:text-slate-400">
                            {fw.method} {fw.endpoint} &bull; IP: {fw.source_ip}
                          </p>
                        </div>
                      ))}
                    </>
                  )}
                </div>
              </div>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
              {/* Security Activity Timeline */}
              <div className="lg:col-span-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-6">
                <h3 className="font-bold text-base mb-4">Security Activity Timeline</h3>
                <div className="space-y-2.5 max-h-72 overflow-y-auto pr-1">
                  {timelineItems.length === 0 ? (
                    <div className="p-5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-xs text-slate-500">
                      No security activity events have been recorded yet. Real authentication, firewall, and vault actions will appear here.
                    </div>
                  ) : (
                    timelineItems.slice(0, 12).map((item) => (
                      <div
                        key={item.id}
                        className="p-3 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-xs"
                      >
                        <div className="flex items-center justify-between gap-2 mb-1">
                          <span className="font-semibold">{item.title}</span>
                          <span className="text-[10px] uppercase px-2 py-0.5 rounded bg-slate-200 dark:bg-slate-800 font-mono">
                            {item.category}
                          </span>
                        </div>
                        <p className="text-slate-600 dark:text-slate-400">{item.detail}</p>
                        <div className="text-[10px] text-slate-400 mt-1">
                          {new Date(item.time).toLocaleString()}
                        </div>
                      </div>
                    ))
                  )}
                </div>
              </div>

              {/* Device Intelligence & System Health */}
              <div className="lg:col-span-6 space-y-6">
                <div className="rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-6">
                  <div className="flex items-center justify-between mb-3">
                    <h3 className="font-bold text-base flex items-center gap-2">
                      <Smartphone className="w-4 h-4 text-cyan-500" />
                      Active Devices &amp; Sessions
                    </h3>
                    <button
                      type="button"
                      onClick={() => setActiveTab('settings')}
                      className="text-xs text-cyan-600 dark:text-cyan-400 hover:underline"
                    >
                      Manage Devices &rarr;
                    </button>
                  </div>
                  {sessions.filter((s) => s.is_active).length === 0 ? (
                    <p className="text-xs text-slate-500">No active sessions recorded.</p>
                  ) : (
                    <div className="space-y-2">
                      {sessions
                        .filter((s) => s.is_active)
                        .slice(0, 3)
                        .map((s) => {
                          const dev = parseDeviceInfo(s.device_info || s.session_fingerprint);
                          return (
                            <div
                              key={s.id}
                              className="flex items-center justify-between p-2.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-xs"
                            >
                              <div>
                                <div className="font-semibold">{dev.summary}</div>
                                <div className="text-[11px] text-slate-500">
                                  IP: {s.ip_address || 'unknown'} &bull; {new Date(s.created_at).toLocaleString()}
                                </div>
                              </div>
                              <span
                                className={`px-2 py-0.5 rounded-full text-[10px] font-bold uppercase ${
                                  s.is_trusted
                                    ? 'bg-emerald-500/10 text-emerald-600 dark:text-emerald-400'
                                    : 'bg-cyan-500/10 text-cyan-600 dark:text-cyan-400'
                                }`}
                              >
                                {s.is_trusted ? 'Trusted' : 'Active'}
                              </span>
                            </div>
                          );
                        })}
                    </div>
                  )}
                </div>

                <div className="rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-6">
                  <div className="flex items-center justify-between mb-3">
                    <h3 className="font-bold text-base flex items-center gap-2">
                      <Server className="w-4 h-4 text-emerald-500" />
                      Gateway &amp; Protection Health
                    </h3>
                    <button
                      type="button"
                      onClick={refreshHealth}
                      className="text-xs text-slate-500 hover:text-cyan-500 inline-flex items-center gap-1"
                    >
                      <RefreshCw className="w-3 h-3" />
                      Ping
                    </button>
                  </div>
                  <div className="grid grid-cols-2 gap-3 text-xs">
                    <div className="p-3 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800">
                      <div className="text-slate-400">API Gateway</div>
                      <div className={`font-semibold mt-0.5 ${healthStatus?.ok ? 'text-emerald-500' : 'text-red-500'}`}>
                        {healthStatus?.ok ? `Online (${healthStatus.latencyMs ?? 0}ms)` : 'Offline'}
                      </div>
                    </div>
                    <div className="p-3 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800">
                      <div className="text-slate-400">Database &amp; RLS</div>
                      <div className="font-semibold mt-0.5">
                        {healthStatus?.supabaseConnected
                          ? `Connected (${healthStatus.supabaseDbLatencyMs ?? 0}ms)`
                          : healthStatus?.supabaseConfigured
                          ? 'Configured'
                          : 'Unconfigured'}
                      </div>
                    </div>
                    <div className="p-3 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800">
                      <div className="text-slate-400">Firewall &amp; IDS</div>
                      <div className="font-semibold mt-0.5">
                        FW {healthStatus?.firewallEnabled !== false ? 'ON' : 'OFF'} &bull; IDS {healthStatus?.idsEnabled !== false ? 'ON' : 'OFF'}
                      </div>
                    </div>
                    <div className="p-3 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800">
                      <div className="text-slate-400">Lockdown State</div>
                      <div
                        className={`font-semibold mt-0.5 ${
                          healthStatus?.emergencyLockdown ? 'text-red-500' : 'text-emerald-500'
                        }`}
                      >
                        {healthStatus?.emergencyLockdown ? 'LOCKDOWN ACTIVE' : 'Normal Operation'}
                      </div>
                    </div>
                  </div>
                </div>
              </div>
            </div>
          </div>
        )}

        {/* 2. MY DIGITAL VAULT */}
        {activeTab === 'vault' && (
          <DataVault
            profile={profile}
            items={vaultItems}
            folders={vaultFolders}
            passkeyCount={passkeys.length}
            onRefreshVault={loadAllTelemetry}
            onProfileUpdated={onProfileUpdated}
          />
        )}

        {/* 3. SECURITY (AI Assistant + Defense Layers + URL Checker) */}
        {activeTab === 'security' && (
          <div className="space-y-5">
            <div className="flex flex-wrap gap-2">
              <button
                type="button"
                onClick={() => setSecuritySubTab('assistant')}
                className={`px-4 py-2 rounded-xl text-xs font-semibold inline-flex items-center gap-2 border ${
                  securitySubTab === 'assistant'
                    ? 'bg-emerald-600 text-white border-emerald-600'
                    : 'bg-white dark:bg-slate-900 border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-300'
                }`}
              >
                <Bot className="w-4 h-4" />
                Personal AI Security Assistant
              </button>
              <button
                type="button"
                onClick={() => setSecuritySubTab('layers')}
                className={`px-4 py-2 rounded-xl text-xs font-semibold inline-flex items-center gap-2 border ${
                  securitySubTab === 'layers'
                    ? 'bg-cyan-600 text-white border-cyan-600'
                    : 'bg-white dark:bg-slate-900 border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-300'
                }`}
              >
                <Shield className="w-4 h-4" />
                4 Defense Layers &amp; URL Inspector
              </button>
            </div>

            {securitySubTab === 'assistant' ? (
              <SecurityAssistant
                profile={profile}
                settings={settings}
                risk={riskAssessment}
                loginHistory={loginHistory}
                idsAlerts={idsAlerts}
                firewallEvents={firewallEvents}
                sessions={sessions}
                vaultCount={vaultItems.length}
                passkeyCount={passkeys.length}
              />
            ) : (
              <SecurityLayers
                profile={profile}
                firewallEvents={firewallEvents}
                idsAlerts={idsAlerts}
                riskAssessment={riskAssessment}
                vaultCount={vaultItems.length}
                onRefreshTelemetry={loadAllTelemetry}
                onRunRiskAnalysis={handleRunRiskAnalysis}
                analyzingRisk={analyzingRisk}
              />
            )}
          </div>
        )}

        {/* 4. NOTIFICATIONS */}
        {activeTab === 'notifications' && (
          <div className="space-y-5">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h2 className="text-lg font-bold">Security Notifications &amp; Activity Feed</h2>
                <p className="text-xs text-slate-500">
                  Real security alerts, blocked firewall attempts, login notifications, and Vault audit events for @{profile.username}.
                </p>
              </div>
              <div className="flex flex-wrap gap-1.5">
                {(
                  [
                    { id: 'all', label: `All Events (${timelineItems.length})` },
                    { id: 'open_alerts', label: `Open IDS Alerts (${threatAlerts.openIds.length})` },
                    { id: 'firewall', label: `Firewall Blocks (${threatAlerts.blockedFw.length})` },
                    { id: 'logins', label: `Failed Logins (${threatAlerts.failedLogins.length})` },
                  ] as const
                ).map((f) => (
                  <button
                    key={f.id}
                    type="button"
                    onClick={() => setNotifFilter(f.id)}
                    className={`px-3 py-1.5 rounded-xl text-xs font-medium border ${
                      notifFilter === f.id
                        ? 'bg-cyan-600 text-white border-cyan-600'
                        : 'bg-white dark:bg-slate-900 border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-300'
                    }`}
                  >
                    {f.label}
                  </button>
                ))}
              </div>
            </div>

            {notifFilter === 'open_alerts' && (
              <div className="space-y-3">
                {threatAlerts.openIds.length === 0 ? (
                  <div className="p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 text-xs text-slate-500 flex items-center gap-2">
                    <CheckCircle2 className="w-5 h-5 text-emerald-500" />
                    No unresolved IDS alerts exist on your account.
                  </div>
                ) : (
                  threatAlerts.openIds.map((al) => (
                    <div key={al.id} className="p-4 rounded-2xl bg-white dark:bg-slate-900 border border-red-500/30 space-y-2 text-xs">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-bold text-red-600 dark:text-red-400 flex items-center gap-1.5">
                          <AlertTriangle className="w-4 h-4" />
                          {al.alert_type}
                        </span>
                        <span className="text-[11px] text-slate-400">{new Date(al.created_at).toLocaleString()}</span>
                      </div>
                      <p className="text-slate-700 dark:text-slate-200">{al.description}</p>
                      <p className="text-slate-500">
                        <strong>Plain-language meaning:</strong> {explainUserAlertSimple(al.alert_type)}
                      </p>
                      <div className="flex flex-wrap gap-2 pt-1">
                        <button
                          type="button"
                          onClick={openAiAssistant}
                          className="px-2.5 py-1 rounded-lg bg-emerald-600/10 text-emerald-700 dark:text-emerald-300 font-semibold"
                        >
                          Ask AI Assistant About This
                        </button>
                        <button
                          type="button"
                          onClick={() => setActiveTab('settings')}
                          className="px-2.5 py-1 rounded-lg bg-slate-100 dark:bg-slate-800 font-semibold"
                        >
                          Review Active Sessions
                        </button>
                      </div>
                    </div>
                  ))
                )}
              </div>
            )}

            {notifFilter === 'firewall' && (
              <div className="space-y-2.5">
                {threatAlerts.blockedFw.length === 0 ? (
                  <div className="p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 text-xs text-slate-500">
                    No blocked or throttled firewall events recorded for your account.
                  </div>
                ) : (
                  threatAlerts.blockedFw.map((fw) => (
                    <div key={fw.id} className="p-4 rounded-2xl bg-white dark:bg-slate-900 border border-amber-500/30 text-xs">
                      <div className="flex items-center justify-between mb-1">
                        <span className="font-mono font-bold text-amber-700 dark:text-amber-300">{fw.rule_triggered}</span>
                        <span className="text-[11px] text-slate-400">{new Date(fw.created_at).toLocaleString()}</span>
                      </div>
                      <p className="text-slate-600 dark:text-slate-300">
                        {fw.action.toUpperCase()} {fw.method} {fw.endpoint} &bull; IP: {fw.source_ip}
                      </p>
                    </div>
                  ))
                )}
              </div>
            )}

            {notifFilter === 'logins' && (
              <div className="space-y-2.5">
                {threatAlerts.failedLogins.length === 0 ? (
                  <div className="p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 text-xs text-slate-500">
                    No failed login attempts recorded for your account.
                  </div>
                ) : (
                  threatAlerts.failedLogins.map((lh) => (
                    <div key={lh.id} className="p-4 rounded-2xl bg-white dark:bg-slate-900 border border-red-500/30 text-xs">
                      <div className="flex items-center justify-between mb-1">
                        <span className="font-bold text-red-600 dark:text-red-400">
                          Failed Sign-In ({lh.auth_method})
                        </span>
                        <span className="text-[11px] text-slate-400">{new Date(lh.created_at).toLocaleString()}</span>
                      </div>
                      <p className="text-slate-600 dark:text-slate-300">
                        IP: {lh.ip_address || 'unknown'} &bull; {parseDeviceInfo(lh.user_agent).summary}
                        {lh.failure_reason ? ` • Reason: ${lh.failure_reason}` : ''}
                      </p>
                    </div>
                  ))
                )}
              </div>
            )}

            {notifFilter === 'all' && (
              <div className="space-y-2.5">
                {timelineItems.length === 0 ? (
                  <div className="p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 text-xs text-slate-500">
                    No notifications or telemetry events recorded yet.
                  </div>
                ) : (
                  timelineItems.map((item) => (
                    <div
                      key={item.id}
                      className="p-4 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 text-xs"
                    >
                      <div className="flex items-center justify-between gap-2 mb-1">
                        <span className="font-bold">{item.title}</span>
                        <div className="flex items-center gap-2">
                          <span className="text-[10px] uppercase px-2 py-0.5 rounded bg-slate-100 dark:bg-slate-800 font-mono">
                            {item.category}
                          </span>
                          <span className="text-[11px] text-slate-400">
                            {new Date(item.time).toLocaleString()}
                          </span>
                        </div>
                      </div>
                      <p className="text-slate-600 dark:text-slate-300">{item.detail}</p>
                    </div>
                  ))
                )}
              </div>
            )}
          </div>
        )}

        {/* PRIVATE PHOTO ALBUM */}
        {activeTab === 'album' && <PhotoAlbum username={profile.username} />}

        {/* 5. SETTINGS */}
        {activeTab === 'settings' && (
          <AccountSettings
            profile={profile}
            settings={settings}
            passkeys={passkeys}
            sessions={sessions}
            loginHistory={loginHistory}
            idsAlerts={idsAlerts}
            firewallEvents={firewallEvents}
            vaultItems={vaultItems}
            riskAssessment={riskAssessment}
            healthStatus={healthStatus}
            themePreference={themePreference}
            onChangeTheme={onChangeTheme}
            onProfileUpdated={onProfileUpdated}
            onSettingsUpdated={setSettings}
            onRefreshAccountData={loadAllTelemetry}
            onRefreshHealth={refreshHealth}
            onSignOut={onSignOut}
          />
        )}
      </main>
    </div>
  );
}
