import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Shield,
  Lock,
  Bot,
  Settings,
  LogOut,
  Activity,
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
} from 'lucide-react';
import { supabase, apiRequest } from '@/lib/supabase';
import { evaluateDeterministicRisk, parseDeviceInfo } from '@/lib/securityEngine';
import { exportSecurityReportCsv, exportSecurityReportPdf } from '@/lib/reportExport';
import { SecurityLayers } from './SecurityLayers';
import { DataVault } from './DataVault';
import { SecurityAssistant } from './SecurityAssistant';
import { AccountSettings } from './AccountSettings';
import { AppLockModal } from './AppLockModal';
import type {
  UserProfile,
  UserSettingsRecord,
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

type UserTab = 'overview' | 'layers' | 'vault' | 'assistant' | 'settings';

export function UserDashboard({
  profile,
  themePreference,
  onChangeTheme,
  onProfileUpdated,
  onSignOut,
}: UserDashboardProps) {
  const [activeTab, setActiveTab] = useState<UserTab>('overview');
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
          .limit(25),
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

  // Unified real chronological Security Activity Timeline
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
    for (const lh of loginHistory.slice(0, 10)) {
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
      .slice(0, 25);
  }, [securityEvents, firewallEvents, idsAlerts, loginHistory]);

  const threatAlerts = useMemo(() => {
    const openIds = idsAlerts.filter((a) => !a.resolved);
    const blockedFw = firewallEvents.filter((f) => f.action !== 'allowed');
    return { openIds, blockedFw };
  }, [idsAlerts, firewallEvents]);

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
        <div className="flex flex-wrap gap-2 border-b border-slate-200 dark:border-slate-800 pb-3">
          {(
            [
              { id: 'overview', label: 'Security Intelligence', icon: Activity },
              { id: 'layers', label: '4 Defense Layers', icon: Shield },
              { id: 'vault', label: 'Zero-Knowledge Vault', icon: KeyRound },
              { id: 'assistant', label: 'Personal AI Assistant', icon: Bot },
              { id: 'settings', label: 'Settings', icon: Settings },
            ] as const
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
              </button>
            );
          })}
        </div>

        {activeTab === 'overview' && (
          <div className="space-y-6">
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
              <div className="rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-5">
                <div className="text-xs text-slate-500 mb-1">AI Security Score</div>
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
                    ? 'Groq / LLM + Rule Engine'
                    : 'Deterministic Rule Engine'}
                </div>
              </div>

              <div className="rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-5">
                <div className="text-xs text-slate-500 mb-1">AES-256-GCM Vault</div>
                <div className="flex items-baseline justify-between">
                  <span className="text-2xl font-extrabold">{vaultItems.length}</span>
                  <span className="text-xs font-medium text-purple-600 dark:text-purple-400">
                    Encrypted Items
                  </span>
                </div>
                <div className="text-[11px] text-slate-500 mt-2">
                  {profile.vault_verifier_ciphertext
                    ? 'Master key verifier active'
                    : 'Vault not yet initialized'}
                </div>
              </div>

              <div className="rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-5">
                <div className="text-xs text-slate-500 mb-1">Smart Threat Alert Center</div>
                <div className="flex items-baseline justify-between">
                  <span className="text-2xl font-extrabold">{threatAlerts.openIds.length}</span>
                  <span className="text-xs font-medium text-blue-600 dark:text-blue-400">
                    {threatAlerts.blockedFw.length} FW blocks
                  </span>
                </div>
                <div className="text-[11px] text-slate-500 mt-2">
                  {idsAlerts.length} total IDS alert(s) logged
                </div>
              </div>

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
              {/* AI Risk & Export */}
              <div className="lg:col-span-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-6">
                <div className="flex flex-wrap items-center justify-between gap-2 mb-4">
                  <h3 className="font-bold text-base">AI Posture &amp; Security Reports</h3>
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

                <div className="space-y-2">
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
              </div>

              {/* Smart Threat Alert Center */}
              <div className="lg:col-span-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-6">
                <h3 className="font-bold text-base mb-4">Smart Threat Alert Center</h3>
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
                      {threatAlerts.openIds.map((al) => (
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
                      {threatAlerts.blockedFw.slice(0, 6).map((fw) => (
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
                    timelineItems.map((item) => (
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

              {/* Device Intelligence & Real-Time System Health */}
              <div className="lg:col-span-6 space-y-6">
                <div className="rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-6">
                  <div className="flex items-center justify-between mb-3">
                    <h3 className="font-bold text-base flex items-center gap-2">
                      <Smartphone className="w-4 h-4 text-cyan-500" />
                      Device &amp; Session Intelligence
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
                      Real-Time System Health Monitor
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
                      <div className="text-slate-400">PostgreSQL RLS</div>
                      <div className="font-semibold mt-0.5">
                        {healthStatus?.supabaseConfigured ? 'Verified Connected' : 'Unconfigured'}
                      </div>
                    </div>
                    <div className="p-3 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800">
                      <div className="text-slate-400">AI Engine</div>
                      <div className="font-semibold mt-0.5">
                        {healthStatus?.groqConfigured ? 'Groq LLM Active' : 'Deterministic Engine'}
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

        {activeTab === 'layers' && (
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

        {activeTab === 'vault' && (
          <DataVault
            profile={profile}
            items={vaultItems}
            onRefreshVault={loadAllTelemetry}
            onProfileUpdated={onProfileUpdated}
          />
        )}

        {activeTab === 'assistant' && (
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
        )}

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
