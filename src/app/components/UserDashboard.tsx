import { useCallback, useEffect, useState } from 'react';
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
} from 'lucide-react';
import { supabase, apiRequest } from '@/lib/supabase';
import { evaluateDeterministicRisk } from '@/lib/securityEngine';
import { SecurityLayers } from './SecurityLayers';
import { DataVault } from './DataVault';
import { SecurityAssistant } from './SecurityAssistant';
import { AccountSettings } from './AccountSettings';
import { AppLockModal } from './AppLockModal';
import type {
  UserProfile,
  VaultItemRecord,
  WebAuthnCredentialRecord,
  LoginHistoryRecord,
  UserSessionRecord,
  FirewallEventRecord,
  IdsAlertRecord,
  SecurityEventRecord,
  RiskAssessment,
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
  const [isLocked, setIsLocked] = useState(() => {
    if (!profile.app_lock_enabled) return false;
    // A browser reload restores the Supabase session but must re-lock the workspace.
    const navigation = performance.getEntriesByType('navigation')[0] as PerformanceNavigationTiming | undefined;
    return navigation?.type === 'reload';
  });

  const [vaultItems, setVaultItems] = useState<VaultItemRecord[]>([]);
  const [passkeys, setPasskeys] = useState<WebAuthnCredentialRecord[]>([]);
  const [loginHistory, setLoginHistory] = useState<LoginHistoryRecord[]>([]);
  const [sessions, setSessions] = useState<UserSessionRecord[]>([]);
  const [firewallEvents, setFirewallEvents] = useState<FirewallEventRecord[]>([]);
  const [idsAlerts, setIdsAlerts] = useState<IdsAlertRecord[]>([]);
  const [securityEvents, setSecurityEvents] = useState<SecurityEventRecord[]>([]);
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
    loadAllTelemetry();
  }, [loadAllTelemetry]);

  useEffect(() => {
    if (!profile.app_lock_enabled || isLocked) return;

    let timer: ReturnType<typeof setTimeout>;
    const timeoutMs = (profile.app_lock_timeout_sec || 300) * 1000;

    const resetTimer = () => {
      clearTimeout(timer);
      timer = setTimeout(() => setIsLocked(true), timeoutMs);
    };

    resetTimer();
    const events = ['mousemove', 'keydown', 'click', 'scroll'];
    events.forEach((ev) => window.addEventListener(ev, resetTimer, { passive: true }));
    return () => {
      clearTimeout(timer);
      events.forEach((ev) => window.removeEventListener(ev, resetTimer));
    };
  }, [profile.app_lock_enabled, profile.app_lock_timeout_sec, isLocked]);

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
        await supabase.from('ai_risk_assessments').insert({
          user_id: profile.id,
          risk_score: local.riskScore,
          risk_level: local.riskLevel,
          engine_type: local.engineType,
          factors: local.factors,
          recommendations: local.recommendations,
          summary: local.summary,
        });
      }
    } finally {
      setAnalyzingRisk(false);
    }
  };

  const riskBadgeColors: Record<RiskAssessment['riskLevel'], string> = {
    low: 'bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 border-emerald-500/30',
    medium: 'bg-amber-500/10 text-amber-600 dark:text-amber-400 border-amber-500/30',
    high: 'bg-orange-500/10 text-orange-600 dark:text-orange-400 border-orange-500/30',
    critical: 'bg-red-500/10 text-red-600 dark:text-red-400 border-red-500/30',
  };

  return (
    <div className="min-h-screen bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100">
      {isLocked && (
        <AppLockModal
          profile={profile}
          onUnlock={() => setIsLocked(false)}
          onSignOut={onSignOut}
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
                  APPROVED USER
                </span>
              </div>
              <div className="text-xs text-slate-500">
                @{profile.username} &bull; {profile.email}
              </div>
            </div>
          </div>

          <div className="flex items-center gap-2">
            {profile.app_lock_enabled && (
              <button
                type="button"
                onClick={() => setIsLocked(true)}
                title="Lock session now"
                className="px-3 py-1.5 rounded-lg border border-purple-500/30 bg-purple-500/10 text-purple-700 dark:text-purple-300 text-xs font-medium inline-flex items-center gap-1.5"
              >
                <Lock className="w-3.5 h-3.5" />
                <span className="hidden sm:inline">Lock Screen</span>
              </button>
            )}
            <button
              type="button"
              onClick={loadAllTelemetry}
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
              { id: 'overview', label: 'Security Overview', icon: Activity },
              { id: 'layers', label: '4 Defense Layers', icon: Shield },
              { id: 'vault', label: 'Zero-Knowledge Vault', icon: KeyRound },
              { id: 'assistant', label: 'Personal AI Assistant', icon: Bot },
              { id: 'settings', label: 'Account & Passkeys', icon: Settings },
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
                <div className="text-xs text-slate-500 mb-1">Account Risk Score</div>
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

              <div className="rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-5">
                <div className="text-xs text-slate-500 mb-1">AES-256-GCM Vault</div>
                <div className="flex items-baseline justify-between">
                  <span className="text-2xl font-extrabold">{vaultItems.length}</span>
                  <span className="text-xs font-medium text-purple-600 dark:text-purple-400">
                    Encrypted Items
                  </span>
                </div>
                <div className="text-[11px] text-slate-500 mt-2">
                  Zero-knowledge RLS isolated
                </div>
              </div>

              <div className="rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-5">
                <div className="text-xs text-slate-500 mb-1">Open IDS Alerts</div>
                <div className="flex items-baseline justify-between">
                  <span className="text-2xl font-extrabold">
                    {idsAlerts.filter((a) => !a.resolved).length}
                  </span>
                  <span className="text-xs font-medium text-blue-600 dark:text-blue-400">
                    {idsAlerts.length} total logged
                  </span>
                </div>
                <div className="text-[11px] text-slate-500 mt-2">
                  Active sessions: {sessions.filter((s) => s.is_active).length}
                </div>
              </div>

              <div className="rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-5">
                <div className="text-xs text-slate-500 mb-1">Second-Factor Hardening</div>
                <div className="flex items-center gap-2 mt-1">
                  <Fingerprint className="w-5 h-5 text-cyan-500" />
                  <span className="text-sm font-bold">
                    {passkeys.length} Passkey(s) &bull; PIN {profile.app_lock_enabled ? 'ON' : 'OFF'}
                  </span>
                </div>
                <div className="text-[11px] text-slate-500 mt-2">
                  {profile.vault_verifier_ciphertext
                    ? 'Vault master verifier active'
                    : 'Vault master verifier pending'}
                </div>
              </div>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
              <div className="lg:col-span-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-6">
                <div className="flex items-center justify-between mb-4">
                  <h3 className="font-bold text-base">AI Posture Assessment &amp; Recommendations</h3>
                  <button
                    type="button"
                    onClick={handleRunRiskAnalysis}
                    disabled={analyzingRisk}
                    className="px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-semibold inline-flex items-center gap-1.5"
                  >
                    <RefreshCw className={`w-3.5 h-3.5 ${analyzingRisk ? 'animate-spin' : ''}`} />
                    Analyze Now
                  </button>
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

              <div className="lg:col-span-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-6">
                <h3 className="font-bold text-base mb-4">Live Security Event Stream</h3>
                <div className="space-y-2.5 max-h-72 overflow-y-auto pr-1">
                  {securityEvents.length === 0 ? (
                    <p className="text-xs text-slate-500">No security events recorded yet.</p>
                  ) : (
                    securityEvents.map((ev) => (
                      <div
                        key={ev.id}
                        className="p-3 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-xs"
                      >
                        <div className="flex items-center justify-between gap-2 mb-1">
                          <span className="font-semibold flex items-center gap-1.5">
                            {ev.status === 'error' ? (
                              <AlertTriangle className="w-3.5 h-3.5 text-red-500" />
                            ) : (
                              <CheckCircle2 className="w-3.5 h-3.5 text-cyan-500" />
                            )}
                            {ev.event_type}
                          </span>
                          <span className="text-[10px] uppercase px-2 py-0.5 rounded bg-slate-200 dark:bg-slate-800 font-mono">
                            {ev.layer}
                          </span>
                        </div>
                        <p className="text-slate-600 dark:text-slate-400">{ev.details}</p>
                        <div className="text-[10px] text-slate-400 mt-1">
                          {new Date(ev.created_at).toLocaleString()}
                        </div>
                      </div>
                    ))
                  )}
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
            passkeys={passkeys}
            sessions={sessions}
            loginHistory={loginHistory}
            themePreference={themePreference}
            onChangeTheme={onChangeTheme}
            onProfileUpdated={onProfileUpdated}
            onRefreshAccountData={loadAllTelemetry}
          />
        )}
      </main>
    </div>
  );
}
