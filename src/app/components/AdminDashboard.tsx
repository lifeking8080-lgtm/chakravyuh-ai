import { memo, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  ShieldAlert,
  Users,
  UserCheck,
  UserX,
  Ban,
  CheckCircle2,
  Eye,
  Shield,
  FileText,
  LogOut,
  RefreshCw,
  Lock,
  Plus,
  Trash2,
  Activity,
  Bot,
  Send,
  Loader2,
  AlertTriangle,
  Fingerprint,
  KeyRound,
  FileSpreadsheet,
  Search,
  Radio,
  Unlock,
  Sparkles,
  Info,
  Network,
  ArrowDownLeft,
  ArrowUpRight,
  Sliders,
  FlaskConical,
  Database,
  Server,
  Sun,
  Moon,
  Monitor,
  Volume2,
  Pause,
  Play,
  Square,
  RotateCcw,
  UserPlus,
  ArrowUpDown,
  RotateCw,
  Check,
  XCircle,
} from 'lucide-react';
import {
  ResponsiveContainer,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
  CartesianGrid,
} from 'recharts';
import { supabase, apiRequest, apiBaseUrl, buildApiUrl } from '@/lib/supabase';
import { hashAppLockPin, verifyAppLockPin } from '@/lib/crypto';
import {
  isPlatformAuthenticatorAvailable,
  registerServerVerifiedPasskey,
  verifyServerPasskeyAssertion,
} from '@/lib/webauthn';
import { exportSecurityReportCsv, exportSecurityReportPdf } from '@/lib/reportExport';
import { AppLockModal } from './AppLockModal';
import type {
  UserProfile,
  AccessRequestRecord,
  IdsAlertRecord,
  FirewallEventRecord,
  BlockedIpRecord,
  AdminAuditLogRecord,
  LoginHistoryRecord,
  SecurityEventRecord,
  WebAuthnCredentialRecord,
  SystemSecurityState,
  SystemSecurityConfig,
  FirewallRulesConfig,
  TrafficLogEntry,
  TrafficSummarySnapshot,
  ThreeTierThreatStatus,
  HealthStatus,
  RealIdsAnalysisSnapshot,
  AdminIdsAnalysisResult,
  ThemePreference,
  AiProviderHealthStatus,
  SystemErrorRecord,
  AiActionProposalRecord,
  IntelligentSystemReport,
  IntelligentReportFinding,
} from '@/lib/types';

interface AdminDashboardProps {
  adminProfile: UserProfile;
  themePreference: ThemePreference;
  onChangeTheme: (t: ThemePreference) => void;
  onSignOut: () => Promise<void>;
}

type AdminTab =
  | 'overview'
  | 'traffic'
  | 'approvals'
  | 'users'
  | 'threats'
  | 'firewall'
  | 'ai'
  | 'audit'
  | 'owner-auth';

interface AdminChatMessage {
  id: string;
  role: 'user' | 'assistant';
  content: string;
  engine?: string;
  aiAvailable?: boolean;
  aiError?: string | null;
  proposedActions?: AiActionProposalRecord[];
  timestamp: string;
}

function upsertById<T extends { id: string }>(list: T[], item: T, maxItems = 150): T[] {
  const idx = list.findIndex((x) => x.id === item.id);
  if (idx >= 0) {
    const copy = [...list];
    copy[idx] = { ...copy[idx], ...item };
    return copy;
  }
  return [item, ...list].slice(0, maxItems);
}

const TelemetryBarChart = memo(function TelemetryBarChart({
  data,
}: {
  data: Array<{ name: string; count: number }>;
}) {
  return (
    <div className="h-64 w-full">
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={data}>
          <CartesianGrid strokeDasharray="3 3" stroke="#334155" opacity={0.2} />
          <XAxis dataKey="name" tick={{ fontSize: 11 }} />
          <YAxis allowDecimals={false} tick={{ fontSize: 11 }} />
          <Tooltip />
          <Bar dataKey="count" fill="#7c3aed" radius={[6, 6, 0, 0]} />
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
});

export function AdminDashboard({
  adminProfile: initialProfile,
  themePreference,
  onChangeTheme,
  onSignOut,
}: AdminDashboardProps) {
  const [adminProfile, setAdminProfile] = useState<UserProfile>(initialProfile);
  const [activeTab, setActiveTab] = useState<AdminTab>('overview');
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [autoRefresh, setAutoRefresh] = useState(true);
  const [streamStatus, setStreamStatus] = useState<'sse' | 'polling' | 'paused'>('sse');
  const [actionBusy, setActionBusy] = useState<string | null>(null);
  const [banner, setBanner] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);

  // Governance datasets
  const [users, setUsers] = useState<UserProfile[]>([]);
  const [requests, setRequests] = useState<AccessRequestRecord[]>([]);
  const [idsAlerts, setIdsAlerts] = useState<IdsAlertRecord[]>([]);
  const [firewallEvents, setFirewallEvents] = useState<FirewallEventRecord[]>([]);
  const [blockedIps, setBlockedIps] = useState<BlockedIpRecord[]>([]);
  const [loginHistory, setLoginHistory] = useState<LoginHistoryRecord[]>([]);
  const [securityEvents, setSecurityEvents] = useState<SecurityEventRecord[]>([]);
  const [auditLogs, setAuditLogs] = useState<AdminAuditLogRecord[]>([]);
  const [adminPasskeys, setAdminPasskeys] = useState<WebAuthnCredentialRecord[]>([]);
  const [idsAnalysis, setIdsAnalysis] = useState<RealIdsAnalysisSnapshot | null>(null);
  const [aiIdsReport, setAiIdsReport] = useState<AdminIdsAnalysisResult | null>(null);
  const [analyzingIds, setAnalyzingIds] = useState(false);
  const [systemLockdown, setSystemLockdown] = useState<SystemSecurityState>({
    emergency_lockdown: false,
    lockdown_reason: null,
    activated_by_email: null,
    activated_at: null,
  });
  const [securityConfig, setSecurityConfig] = useState<SystemSecurityConfig>({
    firewall_enabled: true,
    ids_enabled: true,
    firewall_rules: {
      sqli: true,
      xss: true,
      path_traversal: true,
      command_injection: true,
      null_byte: true,
      rate_limiting: true,
      scanner_block: true,
    },
    rate_limit_general: 120,
    rate_limit_sensitive: 25,
  });
  const [trafficSummary, setTrafficSummary] = useState<TrafficSummarySnapshot | null>(null);
  const [healthStatus, setHealthStatus] = useState<HealthStatus | null>(null);
  const [aiProviders, setAiProviders] = useState<AiProviderHealthStatus[]>([]);
  const [aiProposals, setAiProposals] = useState<AiActionProposalRecord[]>([]);
  const [recentErrors, setRecentErrors] = useState<SystemErrorRecord[]>([]);
  const [errorSummary, setErrorSummary] = useState<{
    lastHourCount: number;
    criticalLastHour: number;
    bySourceLastHour: Record<string, number>;
  } | null>(null);

  // Filters & Forms
  const [userSearch, setUserSearch] = useState('');
  const [userStatusFilter, setUserStatusFilter] = useState<
    'all' | 'pending' | 'approved' | 'restricted' | 'soft_deleted'
  >('all');
  const [trafficDirectionFilter, setTrafficDirectionFilter] = useState<'all' | 'incoming' | 'outgoing'>('all');
  const [trafficActionFilter, setTrafficActionFilter] = useState<'all' | 'allowed' | 'blocked' | 'throttled' | 'error'>('all');
  const [idsAlertFilter, setIdsAlertFilter] = useState<'all' | 'open' | 'confirmed_incident' | 'suspicious_activity' | 'test'>('all');
  const [newBlockIp, setNewBlockIp] = useState('');
  const [newBlockReason, setNewBlockReason] = useState('');

  // Inactivity 30-second Auto-Lock
  const [isLocked, setIsLocked] = useState(false);
  const [lockReason, setLockReason] = useState('Admin Console locked automatically after 30 seconds of inactivity.');
  const lastActivityRef = useRef<number>(Date.now());
  const initialLoadedRef = useRef<boolean>(false);

  // Emergency Lockdown Confirmation Modal
  const [lockdownModalOpen, setLockdownModalOpen] = useState(false);
  const [lockdownTargetState, setLockdownTargetState] = useState<boolean>(false);
  const [lockdownReasonInput, setLockdownReasonInput] = useState('');

  // Add Authorized User Modal & Permanent Delete Modal
  const [createUserOpen, setCreateUserOpen] = useState(false);
  const [newUserUsername, setNewUserUsername] = useState('');
  const [newUserEmail, setNewUserEmail] = useState('');
  const [newUserPassword, setNewUserPassword] = useState('');
  const [newUserRole, setNewUserRole] = useState<'user' | 'admin'>('user');
  const [newUserStatus, setNewUserStatus] = useState<'approved' | 'pending'>('approved');
  const [permDeleteTarget, setPermDeleteTarget] = useState<UserProfile | null>(null);
  const [permDeleteConfirmText, setPermDeleteConfirmText] = useState('');

  // Admin AI Assistant + Run AI Intelligent 15-Section Audit + Voice Reporting + Confirmation Gate
  const [aiMessages, setAiMessages] = useState<AdminChatMessage[]>([
    {
      id: 'admin-ai-welcome',
      role: 'assistant',
      content:
        'Chakravyuh Admin Security Analyst active. Ask multi-turn questions about live IDS alerts, blocked IPs, system errors, AI provider health, or user approvals—or run the complete 15-section "Run AI Intelligent" audit. Any sensitive remediation will always ask for your explicit confirmation first.',
      timestamp: new Date().toLocaleTimeString(),
    },
  ]);
  const [aiInput, setAiInput] = useState('');
  const [aiBusy, setAiBusy] = useState(false);
  const [intelligentReport, setIntelligentReport] = useState<IntelligentSystemReport | null>(null);
  const [intelligentWindowHours, setIntelligentWindowHours] = useState<number>(24);
  const [runningIntelligent, setRunningIntelligent] = useState(false);
  const [findingSeverityFilter, setFindingSeverityFilter] = useState<
    'all' | IntelligentReportFinding['severity']
  >('all');
  const [speechState, setSpeechState] = useState<'idle' | 'speaking' | 'paused'>('idle');
  const [speechMode, setSpeechMode] = useState<'executive' | 'full'>('executive');
  const [confirmProposalTarget, setConfirmProposalTarget] = useState<AiActionProposalRecord | null>(null);

  // Owner Passkey & PIN / Step-Up Management
  const [platformSupported, setPlatformSupported] = useState<boolean | null>(null);
  const [passkeyLabel, setPasskeyLabel] = useState('Owner Admin Biometric Passkey');
  const [currentPin, setCurrentPin] = useState('');
  const [newPin, setNewPin] = useState('');
  const [confirmPin, setConfirmPin] = useState('');
  const [cachedStepUpToken, setCachedStepUpToken] = useState<string | null>(null);
  const [stepUpModalOpen, setStepUpModalOpen] = useState(false);
  const [stepUpInput, setStepUpInput] = useState('');
  const [stepUpMode, setStepUpMode] = useState<'pin' | 'recovery'>('pin');
  const [stepUpError, setStepUpError] = useState('');

  const speechSupported =
    typeof window !== 'undefined' && 'speechSynthesis' in window && typeof SpeechSynthesisUtterance !== 'undefined';

  useEffect(() => {
    return () => {
      if (typeof window !== 'undefined' && 'speechSynthesis' in window) {
        window.speechSynthesis.cancel();
      }
    };
  }, []);

  const loadGovernanceData = useCallback(
    async (options?: { silent?: boolean }) => {
      const silent = Boolean(options?.silent);
      if (!initialLoadedRef.current) {
        setLoading(true);
      } else if (!silent) {
        setRefreshing(true);
      }

      try {
        const [apiRes, healthRes, passkeyRes] = await Promise.all([
          apiRequest<{
            users: UserProfile[];
            requests: AccessRequestRecord[];
            idsAlerts: IdsAlertRecord[];
            firewallEvents: FirewallEventRecord[];
            blockedIps: BlockedIpRecord[];
            loginHistory: LoginHistoryRecord[];
            auditLogs: AdminAuditLogRecord[];
            securityEvents: SecurityEventRecord[];
            aiProposals?: AiActionProposalRecord[];
            systemLockdown: SystemSecurityState;
            systemSecurityConfig?: SystemSecurityConfig;
            idsAnalysis?: RealIdsAnalysisSnapshot;
            trafficSummary?: TrafficSummarySnapshot;
            aiProviders?: AiProviderHealthStatus[];
            errorSummary?: {
              lastHourCount: number;
              criticalLastHour: number;
              bySourceLastHour: Record<string, number>;
            };
            recentErrors?: SystemErrorRecord[];
          }>('/api/admin/overview'),
          apiRequest<HealthStatus>('/api/health'),
          supabase
            .from('webauthn_credentials')
            .select('*')
            .eq('user_id', adminProfile.id)
            .order('created_at', { ascending: false }),
        ]);

        if (healthRes.ok && healthRes.data) {
          setHealthStatus(healthRes.data);
          if (healthRes.data.aiProviders) {
            setAiProviders(healthRes.data.aiProviders);
          }
          if (!apiRes.ok || !apiRes.data?.systemSecurityConfig) {
            setSecurityConfig((prev) => ({
              firewall_enabled:
                typeof healthRes.data?.firewallEnabled === 'boolean'
                  ? healthRes.data.firewallEnabled
                  : prev.firewall_enabled,
              ids_enabled:
                typeof healthRes.data?.idsEnabled === 'boolean'
                  ? healthRes.data.idsEnabled
                  : prev.ids_enabled,
              firewall_rules: healthRes.data?.firewallRules || prev.firewall_rules,
              rate_limit_general: healthRes.data?.rateLimitGeneral || prev.rate_limit_general,
              rate_limit_sensitive: healthRes.data?.rateLimitSensitive || prev.rate_limit_sensitive,
            }));
          }
        }

        if (passkeyRes.data) {
          setAdminPasskeys(passkeyRes.data as WebAuthnCredentialRecord[]);
        }

        if (apiRes.ok && apiRes.data) {
          setUsers(apiRes.data.users || []);
          setRequests(apiRes.data.requests || []);
          setIdsAlerts(apiRes.data.idsAlerts || []);
          setFirewallEvents(apiRes.data.firewallEvents || []);
          setBlockedIps(apiRes.data.blockedIps || []);
          setLoginHistory(apiRes.data.loginHistory || []);
          setAuditLogs(apiRes.data.auditLogs || []);
          setSecurityEvents(apiRes.data.securityEvents || []);
          if (apiRes.data.systemLockdown) {
            setSystemLockdown(apiRes.data.systemLockdown);
          }
          if (apiRes.data.systemSecurityConfig) {
            setSecurityConfig(apiRes.data.systemSecurityConfig);
          }
          if (apiRes.data.idsAnalysis) {
            setIdsAnalysis(apiRes.data.idsAnalysis);
          }
          if (apiRes.data.trafficSummary) {
            setTrafficSummary(apiRes.data.trafficSummary);
          }
          if (apiRes.data.aiProposals) {
            setAiProposals(apiRes.data.aiProposals);
          }
          if (apiRes.data.aiProviders) {
            setAiProviders(apiRes.data.aiProviders);
          }
          if (apiRes.data.errorSummary) {
            setErrorSummary(apiRes.data.errorSummary);
          }
          if (apiRes.data.recentErrors) {
            setRecentErrors(apiRes.data.recentErrors);
          }
          return;
        }

        if (apiRes.status !== 0 && apiRes.status !== 503 && apiRes.error && !silent) {
          setBanner({ type: 'err', text: apiRes.error });
        }

        // Direct RLS-authenticated fallback if backend API is unavailable
        const [
          { data: uData },
          { data: rData },
          { data: iData },
          { data: fData },
          { data: bData },
          { data: lData },
          { data: sData },
          { data: aData },
        ] = await Promise.all([
          supabase.from('profiles').select('*').order('created_at', { ascending: false }),
          supabase.from('access_requests').select('*').order('created_at', { ascending: false }).limit(150),
          supabase.from('ids_alerts').select('*').order('created_at', { ascending: false }).limit(150),
          supabase.from('firewall_events').select('*').order('created_at', { ascending: false }).limit(150),
          supabase.from('blocked_ips').select('*').order('created_at', { ascending: false }).limit(100),
          supabase.from('login_history').select('*').order('created_at', { ascending: false }).limit(120),
          supabase.from('security_events').select('*').order('created_at', { ascending: false }).limit(120),
          supabase.from('admin_audit_logs').select('*').order('created_at', { ascending: false }).limit(100),
        ]);

        setUsers((uData || []) as UserProfile[]);
        setRequests((rData || []) as AccessRequestRecord[]);
        setIdsAlerts((iData || []) as IdsAlertRecord[]);
        setFirewallEvents((fData || []) as FirewallEventRecord[]);
        setBlockedIps((bData || []) as BlockedIpRecord[]);
        setLoginHistory((lData || []) as LoginHistoryRecord[]);
        setSecurityEvents((sData || []) as SecurityEventRecord[]);
        setAuditLogs((aData || []) as AdminAuditLogRecord[]);
      } finally {
        initialLoadedRef.current = true;
        setLoading(false);
        setRefreshing(false);
      }
    },
    [adminProfile.id]
  );

  useEffect(() => {
    loadGovernanceData();
    isPlatformAuthenticatorAvailable().then(setPlatformSupported);
  }, [loadGovernanceData]);

  // Real-time authenticated Server-Sent Events (SSE) stream for live IDS & governance updates
  useEffect(() => {
    if (!autoRefresh || isLocked) {
      setStreamStatus('paused');
      return;
    }

    let cancelled = false;
    let controller: AbortController | null = null;
    let reconnectTimer: number | null = null;
    let idsRefreshTimer: number | null = null;
    let reconnectDelay = 3000;

    const scheduleIdsAnalysisRefresh = () => {
      if (idsRefreshTimer) window.clearTimeout(idsRefreshTimer);
      idsRefreshTimer = window.setTimeout(async () => {
        if (cancelled) return;
        const res = await apiRequest<RealIdsAnalysisSnapshot>('/api/admin/ids/analysis?windowHours=24');
        if (res.ok && res.data && !cancelled) {
          setIdsAnalysis(res.data);
        }
      }, 1200);
    };

    const handleSseMessage = (eventType: string, rawJson: string) => {
      try {
        const parsed = JSON.parse(rawJson) as {
          kind?: string;
          type?: string;
          payload?: Record<string, unknown>;
          data?: Record<string, unknown>;
        };
        const payload = parsed.payload || parsed.data || {};
        const effectiveType = parsed.kind || parsed.type || eventType;

        if (effectiveType === 'connected') {
          setStreamStatus('sse');
          if (payload.lockdown) {
            setSystemLockdown(payload.lockdown as unknown as SystemSecurityState);
          }
          return;
        }
        if (effectiveType === 'ids_alert') {
          setIdsAlerts((prev) => upsertById(prev, payload as unknown as IdsAlertRecord));
          scheduleIdsAnalysisRefresh();
          return;
        }
        if (effectiveType === 'ids_alert_resolved') {
          setIdsAlerts((prev) => upsertById(prev, payload as unknown as IdsAlertRecord));
          scheduleIdsAnalysisRefresh();
          return;
        }
        if (effectiveType === 'firewall_event') {
          setFirewallEvents((prev) => upsertById(prev, payload as unknown as FirewallEventRecord));
          scheduleIdsAnalysisRefresh();
          return;
        }
        if (effectiveType === 'security_event') {
          setSecurityEvents((prev) => upsertById(prev, payload as unknown as SecurityEventRecord));
          return;
        }
        if (effectiveType === 'login_event') {
          setLoginHistory((prev) => upsertById(prev, payload as unknown as LoginHistoryRecord));
          scheduleIdsAnalysisRefresh();
          return;
        }
        if (effectiveType === 'access_request') {
          setRequests((prev) => upsertById(prev, payload as unknown as AccessRequestRecord));
          return;
        }
        if (effectiveType === 'user_updated') {
          if (payload.action === 'deleted' && typeof payload.userId === 'string') {
            setUsers((prev) => prev.filter((u) => u.id !== payload.userId));
          } else if (payload.profile) {
            setUsers((prev) => upsertById(prev, payload.profile as unknown as UserProfile, 300));
          }
          return;
        }
        if (effectiveType === 'system_error') {
          const errRec = payload as unknown as SystemErrorRecord;
          setRecentErrors((prev) => [errRec, ...prev].slice(0, 60));
          setErrorSummary((prev) => ({
            lastHourCount: (prev?.lastHourCount || 0) + 1,
            criticalLastHour: (prev?.criticalLastHour || 0) + (errRec.severity === 'critical' ? 1 : 0),
            bySourceLastHour: {
              ...(prev?.bySourceLastHour || {}),
              [errRec.source]: ((prev?.bySourceLastHour || {})[errRec.source] || 0) + 1,
            },
          }));
          return;
        }
        if (effectiveType === 'ai_proposal_updated' && payload.proposal) {
          setAiProposals((prev) =>
            upsertById(prev, payload.proposal as unknown as AiActionProposalRecord, 80)
          );
          return;
        }
        if (effectiveType === 'lockdown_updated') {
          setSystemLockdown(payload as unknown as SystemSecurityState);
          return;
        }
        if (effectiveType === 'security_config_updated') {
          setSecurityConfig(payload as unknown as SystemSecurityConfig);
          return;
        }
        if (effectiveType === 'traffic_event') {
          const entry = payload as unknown as TrafficLogEntry;
          setTrafficSummary((prev) => {
            const base: TrafficSummarySnapshot = prev || {
              collectedSince: entry.created_at || new Date().toISOString(),
              lastEventCollectedAt: entry.created_at || null,
              totalIncoming: 0,
              totalOutgoing: 0,
              failedRequests: 0,
              blockedOrThrottledRequests: 0,
              avgLatencyMs: 0,
              recentLogs: [],
            };
            const deduped = [entry, ...base.recentLogs.filter((l) => l.id !== entry.id)].slice(0, 150);
            const totalCount = base.totalIncoming + base.totalOutgoing + 1;
            const weightedLatency =
              Math.round(((base.avgLatencyMs * Math.max(0, totalCount - 1) + (entry.latency_ms || 0)) / totalCount) * 10) / 10;
            return {
              ...base,
              lastEventCollectedAt: entry.created_at || base.lastEventCollectedAt,
              totalIncoming: base.totalIncoming + (entry.direction === 'incoming' ? 1 : 0),
              totalOutgoing: base.totalOutgoing + (entry.direction === 'outgoing' ? 1 : 0),
              failedRequests: base.failedRequests + (entry.status_code >= 400 ? 1 : 0),
              blockedOrThrottledRequests:
                base.blockedOrThrottledRequests +
                (entry.action === 'blocked' || entry.action === 'throttled' ? 1 : 0),
              avgLatencyMs: weightedLatency,
              recentLogs: deduped,
            };
          });
          return;
        }
        if (effectiveType === 'blocked_ip_updated') {
          const rec = payload.record as BlockedIpRecord | null | undefined;
          const ipAddr = typeof payload.ipAddress === 'string' ? payload.ipAddress : rec?.ip_address;
          if (rec) {
            setBlockedIps((prev) => upsertById(prev, rec));
          } else if (ipAddr && payload.action === 'unblocked') {
            setBlockedIps((prev) =>
              prev.map((b) => (b.ip_address === ipAddr ? { ...b, is_active: false } : b))
            );
          }
          scheduleIdsAnalysisRefresh();
        }
      } catch {
        // Ignore malformed frame
      }
    };

    const connectStream = async () => {
      if (cancelled) return;
      const built = buildApiUrl(apiBaseUrl, '/api/admin/events/stream');
      if (!built.url || built.error) {
        setStreamStatus('polling');
        return;
      }

      const { data: sessionData } = await supabase.auth.getSession();
      const token = sessionData.session?.access_token;
      if (!token || cancelled) {
        setStreamStatus('polling');
        return;
      }

      controller = new AbortController();
      try {
        const response = await fetch(built.url, {
          method: 'GET',
          headers: {
            Authorization: `Bearer ${token}`,
            Accept: 'text/event-stream',
          },
          signal: controller.signal,
        });

        if (!response.ok || !response.body) {
          throw new Error(`SSE unavailable (${response.status})`);
        }

        reconnectDelay = 3000;
        setStreamStatus('sse');

        const reader = response.body.getReader();
        const decoder = new TextDecoder();
        let buffer = '';

        while (!cancelled) {
          const { value, done } = await reader.read();
          if (done) break;
          buffer += decoder.decode(value, { stream: true });

          const frames = buffer.split('\n\n');
          buffer = frames.pop() || '';

          for (const frame of frames) {
            if (!frame.trim() || frame.startsWith(':')) continue;
            let eventType = 'message';
            const dataLines: string[] = [];
            for (const line of frame.split('\n')) {
              if (line.startsWith('event:')) {
                eventType = line.slice(6).trim();
              } else if (line.startsWith('data:')) {
                dataLines.push(line.slice(5).trim());
              }
            }
            if (dataLines.length > 0) {
              handleSseMessage(eventType, dataLines.join('\n'));
            }
          }
        }
      } catch {
        if (!cancelled) {
          setStreamStatus('polling');
        }
      }

      if (!cancelled) {
        const waitMs = reconnectDelay;
        reconnectDelay = Math.min(reconnectDelay * 2, 15_000);
        reconnectTimer = window.setTimeout(connectStream, waitMs);
      }
    };

    void connectStream();

    return () => {
      cancelled = true;
      if (controller) controller.abort();
      if (reconnectTimer) window.clearTimeout(reconnectTimer);
      if (idsRefreshTimer) window.clearTimeout(idsRefreshTimer);
    };
  }, [autoRefresh, isLocked]);

  // Lightweight polling fallback only when SSE stream is unavailable
  useEffect(() => {
    if (!autoRefresh || isLocked || streamStatus !== 'polling') return;
    const timer = window.setInterval(() => {
      void loadGovernanceData({ silent: true });
    }, 15_000);
    return () => window.clearInterval(timer);
  }, [autoRefresh, isLocked, streamStatus, loadGovernanceData]);

  // Mandatory 30-second inactivity auto-lock for Admin Console
  useEffect(() => {
    const timeoutMs = Math.min(Math.max(adminProfile.app_lock_timeout_sec || 30, 15), 30) * 1000;
    const markActive = () => {
      lastActivityRef.current = Date.now();
    };
    const events = ['mousemove', 'mousedown', 'keydown', 'touchstart', 'scroll'];
    events.forEach((evt) => window.addEventListener(evt, markActive, { passive: true }));

    const interval = window.setInterval(() => {
      if (!isLocked && Date.now() - lastActivityRef.current >= timeoutMs) {
        setLockReason('Admin Console automatically locked after 30 seconds of inactivity.');
        setIsLocked(true);
      }
    }, 1000);

    return () => {
      events.forEach((evt) => window.removeEventListener(evt, markActive));
      window.clearInterval(interval);
    };
  }, [adminProfile.app_lock_timeout_sec, isLocked]);

  const handleUpdateUserStatus = async (
    targetUser: { id: string; username: string },
    status: 'approved' | 'rejected' | 'revoked' | 'suspended',
    requestId?: string
  ) => {
    setBanner(null);
    setActionBusy(targetUser.id);
    try {
      const res = await apiRequest<{
        ok?: boolean;
        profile?: UserProfile;
        request?: AccessRequestRecord | null;
      }>(`/api/admin/users/${encodeURIComponent(targetUser.id)}/status`, {
        method: 'POST',
        body: JSON.stringify({ status, requestId }),
      });

      let confirmedProfile = res.data?.profile || null;
      let confirmedRequest = res.data?.request || null;

      if (!res.ok) {
        if (res.status !== 0 && res.status !== 503) {
          setBanner({ type: 'err', text: res.error || 'Failed to update account status.' });
          return;
        }
        const nowIso = new Date().toISOString();
        const updatePayload: Record<string, unknown> = { status };
        if (status === 'approved') {
          updatePayload.approved_at = nowIso;
          updatePayload.revoked_at = null;
        } else if (status === 'revoked' || status === 'suspended') {
          updatePayload.revoked_at = nowIso;
        }

        const { data: updatedProfRow, error } = await supabase
          .from('profiles')
          .update(updatePayload)
          .eq('id', targetUser.id)
          .select('*')
          .maybeSingle();

        if (error) {
          setBanner({ type: 'err', text: error.message });
          return;
        }
        confirmedProfile = (updatedProfRow as UserProfile | null) || null;

        if (requestId && (status === 'approved' || status === 'rejected')) {
          const { data: updatedReqRow } = await supabase
            .from('access_requests')
            .update({
              status,
              reviewed_by: adminProfile.id,
              reviewed_at: nowIso,
            })
            .eq('id', requestId)
            .select('*')
            .maybeSingle();
          confirmedRequest = (updatedReqRow as AccessRequestRecord | null) || null;
        }

        await supabase.from('admin_audit_logs').insert({
          admin_id: adminProfile.id,
          admin_email: adminProfile.email,
          action: `USER_STATUS_${status.toUpperCase()}`,
          target_user_id: targetUser.id,
          target_username: targetUser.username,
          details: `Administrator ${adminProfile.email} set @${targetUser.username} status to ${status}.`,
        });
      }

      // Immediately update UI state so Users list, Users(N) count, and Approvals(N) stay synced
      if (confirmedProfile) {
        setUsers((prev) => upsertById(prev, confirmedProfile!, 300));
      } else {
        setUsers((prev) => {
          const exists = prev.some((u) => u.id === targetUser.id);
          if (exists) {
            return prev.map((u) => (u.id === targetUser.id ? { ...u, status } : u));
          }
          const matchedReq = requests.find((r) => r.user_id === targetUser.id);
          if (!matchedReq) return prev;
          const synthesized: UserProfile = {
            id: targetUser.id,
            username: matchedReq.username,
            email: matchedReq.email,
            role: 'user',
            status,
            webauthn_enabled: false,
            app_lock_enabled: false,
            app_lock_pin_hash: null,
            app_lock_salt: null,
            app_lock_timeout_sec: 300,
            vault_kdf_salt: null,
            vault_kdf_iterations: 310000,
            vault_verifier_ciphertext: null,
            vault_verifier_iv: null,
            created_at: matchedReq.created_at,
            approved_at: status === 'approved' ? new Date().toISOString() : null,
            revoked_at: status === 'revoked' || status === 'suspended' ? new Date().toISOString() : null,
          };
          return [synthesized, ...prev];
        });
      }

      if (confirmedRequest) {
        setRequests((prev) => upsertById(prev, confirmedRequest!));
      } else if (status === 'approved' || status === 'rejected') {
        setRequests((prev) =>
          prev.map((r) =>
            r.id === requestId || (r.user_id === targetUser.id && r.status === 'pending')
              ? { ...r, status }
              : r
          )
        );
      }

      setBanner({
        type: 'ok',
        text: `Updated @${targetUser.username} status to ${status.toUpperCase()}.`,
      });

      // Refresh full overview silently in the background without blocking button responsiveness
      void loadGovernanceData({ silent: true });
    } finally {
      setActionBusy(null);
    }
  };

  const handleResolveAlert = async (alertId: string) => {
    setActionBusy(alertId);
    setBanner(null);
    try {
      const res = await apiRequest<{ ok?: boolean; alert?: IdsAlertRecord }>(
        `/api/admin/ids-alerts/${encodeURIComponent(alertId)}/resolve`,
        {
          method: 'POST',
        }
      );
      if (!res.ok) {
        if (res.status !== 0 && res.status !== 503) {
          setBanner({ type: 'err', text: res.error || 'Failed to resolve IDS alert.' });
          return;
        }
        const { error: dbErr } = await supabase
          .from('ids_alerts')
          .update({
            resolved: true,
            resolved_by: adminProfile.id,
            resolved_at: new Date().toISOString(),
          })
          .eq('id', alertId);
        if (dbErr) {
          setBanner({ type: 'err', text: `Unable to resolve IDS alert: ${dbErr.message}` });
          return;
        }
      }
      setIdsAlerts((prev) =>
        prev.map((a) =>
          a.id === alertId
            ? res.data?.alert || { ...a, resolved: true, resolved_at: new Date().toISOString() }
            : a
        )
      );
      setBanner({ type: 'ok', text: 'IDS alert marked as resolved.' });
      void loadGovernanceData({ silent: true });
    } finally {
      setActionBusy(null);
    }
  };

  const handleQuickBlockIp = async (ipAddress: string, reason?: string) => {
    const cleanIp = ipAddress.trim();
    if (!cleanIp || cleanIp === 'unknown') return;
    setActionBusy(`block:${cleanIp}`);
    setBanner(null);
    try {
      const finalReason = reason || 'Blocked from Intelligent IDS Threat Console';
      const res = await apiRequest<{ ok?: boolean; record?: BlockedIpRecord }>('/api/admin/blocked-ips', {
        method: 'POST',
        body: JSON.stringify({ ipAddress: cleanIp, reason: finalReason }),
      });
      if (!res.ok) {
        if (res.status !== 0 && res.status !== 503) {
          setBanner({ type: 'err', text: res.error || 'Failed to block IP.' });
          return;
        }
        const { error: dbErr } = await supabase.from('blocked_ips').upsert(
          {
            ip_address: cleanIp,
            reason: finalReason,
            blocked_by: adminProfile.email,
            is_active: true,
          },
          { onConflict: 'ip_address' }
        );
        if (dbErr) {
          setBanner({ type: 'err', text: `Failed to persist blocked IP ${cleanIp}: ${dbErr.message}` });
          return;
        }
      }
      if (res.data?.record) {
        setBlockedIps((prev) => upsertById(prev, res.data!.record!));
      }
      setBanner({ type: 'ok', text: `IP ${cleanIp} blocked at Layer 1 Firewall.` });
      void loadGovernanceData({ silent: true });
    } finally {
      setActionBusy(null);
    }
  };

  const handleRunIdsAnalysis = async () => {
    setAnalyzingIds(true);
    setBanner(null);
    try {
      const res = await apiRequest<AdminIdsAnalysisResult>('/api/admin/ids/analyze', {
        method: 'POST',
        body: JSON.stringify({ windowHours: 24 }),
      });
      if (!res.ok || !res.data) {
        setBanner({ type: 'err', text: res.error || 'Unable to run Intelligent IDS analysis.' });
        return;
      }
      setAiIdsReport(res.data);
      setIdsAnalysis(res.data.snapshot);
    } finally {
      setAnalyzingIds(false);
    }
  };

  const handleRefreshTraffic = async () => {
    setActionBusy('refresh-traffic');
    try {
      const [trafficRes, healthRes] = await Promise.all([
        apiRequest<TrafficSummarySnapshot>('/api/admin/traffic?limit=120'),
        apiRequest<HealthStatus>('/api/health'),
      ]);
      if (trafficRes.ok && trafficRes.data) {
        setTrafficSummary(trafficRes.data);
      } else if (trafficRes.error) {
        setBanner({ type: 'err', text: trafficRes.error });
      }
      if (healthRes.ok && healthRes.data) {
        setHealthStatus(healthRes.data);
      }
    } finally {
      setActionBusy(null);
    }
  };

  const handleSaveSecurityConfig = async (overrideConfig?: Partial<SystemSecurityConfig>) => {
    const nextConfig: SystemSecurityConfig = {
      ...securityConfig,
      ...overrideConfig,
      firewall_rules: {
        ...securityConfig.firewall_rules,
        ...(overrideConfig?.firewall_rules || {}),
      },
      rate_limit_general: Math.min(
        1000,
        Math.max(10, Number(overrideConfig?.rate_limit_general ?? securityConfig.rate_limit_general) || 120)
      ),
      rate_limit_sensitive: Math.min(
        300,
        Math.max(3, Number(overrideConfig?.rate_limit_sensitive ?? securityConfig.rate_limit_sensitive) || 25)
      ),
    };

    setActionBusy('save-firewall-config');
    setBanner(null);
    try {
      const res = await apiRequest<{
        ok: boolean;
        config: SystemSecurityConfig;
        persistedToDb: boolean;
        dbWarning?: string | null;
      }>('/api/admin/firewall/config', {
        method: 'POST',
        body: JSON.stringify(nextConfig),
      });

      if (!res.ok || !res.data) {
        setBanner({ type: 'err', text: res.error || 'Failed to update gateway security rules.' });
        return;
      }

      setSecurityConfig(res.data.config);
      setBanner({
        type: 'ok',
        text: res.data.dbWarning
          ? `Security configuration active in gateway memory (${res.data.dbWarning})`
          : `Gateway security configuration saved (Firewall: ${res.data.config.firewall_enabled ? 'ON' : 'OFF'}, IDS: ${res.data.config.ids_enabled ? 'ON' : 'OFF'}).`,
      });
      void loadGovernanceData({ silent: true });
    } finally {
      setActionBusy(null);
    }
  };

  const handleControlledIdsTest = async () => {
    setActionBusy('ids-controlled-test');
    setBanner(null);
    try {
      const res = await apiRequest<{ ok: boolean; alert?: IdsAlertRecord }>(
        '/api/admin/ids/controlled-test',
        { method: 'POST' }
      );
      if (!res.ok || !res.data) {
        setBanner({ type: 'err', text: res.error || 'Unable to execute controlled IDS diagnostic test.' });
        return;
      }
      if (res.data.alert) {
        setIdsAlerts((prev) => upsertById(prev, res.data!.alert!));
      }
      setBanner({
        type: 'ok',
        text: 'Controlled IDS diagnostic test event logged and tagged (is_test_event=true). This does not count as a real intrusion.',
      });
      void loadGovernanceData({ silent: true });
    } finally {
      setActionBusy(null);
    }
  };

  const handleAddBlockedIp = async (e: React.FormEvent) => {
    e.preventDefault();
    const ip = newBlockIp.trim();
    const reason = newBlockReason.trim() || 'Blocked via Administrator Governance Console';
    if (!ip) return;

    setActionBusy('block-ip');
    setBanner(null);
    try {
      const res = await apiRequest<{ ok?: boolean; record?: BlockedIpRecord }>('/api/admin/blocked-ips', {
        method: 'POST',
        body: JSON.stringify({ ipAddress: ip, reason }),
      });
      if (!res.ok) {
        if (res.status !== 0 && res.status !== 503) {
          setBanner({ type: 'err', text: res.error || 'Failed to block IP.' });
          return;
        }
        const { error: dbErr } = await supabase.from('blocked_ips').upsert(
          {
            ip_address: ip,
            reason,
            blocked_by: adminProfile.email,
            is_active: true,
          },
          { onConflict: 'ip_address' }
        );
        if (dbErr) {
          setBanner({ type: 'err', text: `Failed to block IP ${ip}: ${dbErr.message}` });
          return;
        }
      }
      if (res.data?.record) {
        setBlockedIps((prev) => upsertById(prev, res.data!.record!));
      }
      setNewBlockIp('');
      setNewBlockReason('');
      setBanner({ type: 'ok', text: `IP ${ip} added to active firewall blocklist.` });
      void loadGovernanceData({ silent: true });
    } finally {
      setActionBusy(null);
    }
  };

  const handleUnblockIp = async (ipAddress: string) => {
    setActionBusy(ipAddress);
    setBanner(null);
    try {
      const res = await apiRequest('/api/admin/blocked-ips/unblock', {
        method: 'POST',
        body: JSON.stringify({ ipAddress }),
      });
      if (!res.ok) {
        if (res.status !== 0 && res.status !== 503) {
          setBanner({ type: 'err', text: res.error || 'Failed to unblock IP.' });
          return;
        }
        const { error: dbErr } = await supabase
          .from('blocked_ips')
          .update({ is_active: false })
          .eq('ip_address', ipAddress);
        if (dbErr) {
          setBanner({ type: 'err', text: `Failed to unblock IP ${ipAddress}: ${dbErr.message}` });
          return;
        }
      }
      setBlockedIps((prev) =>
        prev.map((b) => (b.ip_address === ipAddress ? { ...b, is_active: false } : b))
      );
      setBanner({ type: 'ok', text: `Unblocked IP ${ipAddress}.` });
      void loadGovernanceData({ silent: true });
    } finally {
      setActionBusy(null);
    }
  };

  const handleConfirmLockdown = async () => {
    setActionBusy('lockdown');
    setBanner(null);
    try {
      const res = await apiRequest<{ ok: boolean; systemLockdown: SystemSecurityState }>(
        '/api/admin/lockdown',
        {
          method: 'POST',
          body: JSON.stringify({
            enabled: lockdownTargetState,
            reason: lockdownReasonInput.trim(),
            confirmed: true,
          }),
        }
      );

      if (!res.ok || !res.data) {
        setBanner({ type: 'err', text: res.error || 'Unable to toggle Emergency Security Lockdown.' });
        return;
      }

      setSystemLockdown(res.data.systemLockdown);
      setLockdownModalOpen(false);
      setLockdownReasonInput('');
      setBanner({
        type: 'ok',
        text: lockdownTargetState
          ? 'Emergency Security Lockdown ACTIVATED. Non-admin API access blocked and non-admin sessions revoked.'
          : 'Emergency Security Lockdown LIFTED. Normal gateway operations resumed.',
      });
      void loadGovernanceData({ silent: true });
    } finally {
      setActionBusy(null);
    }
  };

  const handleSendAiQuestion = async (promptText?: string) => {
    const q = (promptText ?? aiInput).trim();
    if (!q || aiBusy) return;

    const userMsg: AdminChatMessage = {
      id: `u-${Date.now()}`,
      role: 'user',
      content: q,
      timestamp: new Date().toLocaleTimeString(),
    };
    const nextHistory = [...aiMessages, userMsg];
    setAiMessages(nextHistory);
    if (!promptText) setAiInput('');
    setAiBusy(true);

    try {
      const res = await apiRequest<{
        reply: string;
        aiAvailable?: boolean;
        engineMode:
          | 'groq'
          | 'gemini'
          | 'openai'
          | 'deterministic_baseline'
          | 'groq_llm'
          | 'openai_llm'
          | 'deterministic_rule_engine';
        modelUsed: string;
        aiError?: string | null;
        proposedActions?: AiActionProposalRecord[];
      }>('/api/admin/ai-assistant', {
        method: 'POST',
        body: JSON.stringify({
          question: q,
          history: nextHistory.slice(-8).map((m) => ({ role: m.role, content: m.content })),
        }),
      });

      const replyText =
        res.ok && res.data?.reply
          ? res.data.reply
          : `Security Gateway unreachable (${res.error || 'offline'}). Non-LLM metrics: ${pendingRequests.length} pending approvals, ${openAlerts.length} open IDS alerts, ${blockedIps.filter((b) => b.is_active).length} active blocked IPs.`;

      const mode = res.data?.engineMode;
      const engineLabel =
        res.ok && res.data
          ? mode === 'groq' || mode === 'groq_llm'
            ? `Groq AI (${res.data.modelUsed})`
            : mode === 'gemini'
            ? `Gemini AI (${res.data.modelUsed})`
            : mode === 'openai' || mode === 'openai_llm'
            ? `OpenAI (${res.data.modelUsed})`
            : 'Non-LLM Baseline Telemetry'
          : 'Gateway Unreachable';

      const queuedProposals = res.data?.proposedActions || [];
      if (queuedProposals.length > 0) {
        setAiProposals((prev) => {
          let next = [...prev];
          for (const p of queuedProposals) {
            next = upsertById(next, p, 80);
          }
          return next;
        });
      }

      setAiMessages((prev) => [
        ...prev,
        {
          id: `a-${Date.now()}`,
          role: 'assistant',
          content: replyText,
          engine: engineLabel,
          aiAvailable: res.ok ? res.data?.aiAvailable : false,
          aiError: res.ok ? res.data?.aiError : res.error || null,
          proposedActions: queuedProposals,
          timestamp: new Date().toLocaleTimeString(),
        },
      ]);
    } finally {
      setAiBusy(false);
    }
  };

  const handleRunIntelligentAnalysis = async () => {
    setRunningIntelligent(true);
    setBanner(null);
    try {
      const res = await apiRequest<IntelligentSystemReport>('/api/admin/ai/intelligent-report', {
        method: 'POST',
        body: JSON.stringify({ windowHours: intelligentWindowHours }),
      });
      if (!res.ok || !res.data) {
        setBanner({ type: 'err', text: res.error || 'Failed to execute AI Intelligent system audit.' });
        return;
      }
      setIntelligentReport(res.data);
      if (res.data.providerHealthSnapshot) {
        setAiProviders(res.data.providerHealthSnapshot);
      }
      if (res.data.proposedActions && res.data.proposedActions.length > 0) {
        setAiProposals((prev) => {
          let next = [...prev];
          for (const p of res.data!.proposedActions) {
            next = upsertById(next, p, 80);
          }
          return next;
        });
      }
      setBanner({
        type: res.data.aiAvailable ? 'ok' : 'err',
        text: res.data.aiAvailable
          ? `15-Section AI Intelligent Audit completed via ${res.data.engineMode.toUpperCase()} (${res.data.modelUsed}).`
          : `AI Intelligent Audit fell back to Non-LLM Baseline Telemetry: ${res.data.aiError || 'AI provider unavailable.'}`,
      });
    } finally {
      setRunningIntelligent(false);
    }
  };

  const handleRefreshAiHealth = async () => {
    setActionBusy('refresh-ai-health');
    try {
      const [hRes, eRes, pRes] = await Promise.all([
        apiRequest<{
          providers: AiProviderHealthStatus[];
          errorSummary: { lastHourCount: number; criticalLastHour: number; bySourceLastHour: Record<string, number> };
        }>('/api/admin/ai/health'),
        apiRequest<{ errors: SystemErrorRecord[] }>('/api/admin/errors?limit=40'),
        apiRequest<{ proposals: AiActionProposalRecord[] }>('/api/admin/ai/proposals'),
      ]);
      if (hRes.ok && hRes.data) {
        setAiProviders(hRes.data.providers || []);
        setErrorSummary(hRes.data.errorSummary || null);
      }
      if (eRes.ok && eRes.data) {
        setRecentErrors(eRes.data.errors || []);
      }
      if (pRes.ok && pRes.data) {
        setAiProposals(pRes.data.proposals || []);
      }
    } finally {
      setActionBusy(null);
    }
  };

  const handleSpeakReport = (mode: 'executive' | 'full') => {
    if (!speechSupported || !intelligentReport) return;
    window.speechSynthesis.cancel();
    setSpeechMode(mode);

    const text =
      mode === 'executive'
        ? `Chakravyuh AI System Audit Report. Overall status: ${intelligentReport.overallStatus.replace(/_/g, ' ')}. ${intelligentReport.spokenSummary || intelligentReport.executiveSummary}`
        : [
            `Chakravyuh AI Complete 15-Section System Audit. Overall status: ${intelligentReport.overallStatus.replace(/_/g, ' ')}.`,
            intelligentReport.executiveSummary,
            ...intelligentReport.sections.map(
              (s) => `Section ${s.id}, ${s.title}. Status ${s.status}. ${s.summary}`
            ),
          ].join(' ');

    const utterance = new SpeechSynthesisUtterance(text);
    utterance.rate = 1;
    utterance.onend = () => setSpeechState('idle');
    utterance.onerror = () => setSpeechState('idle');
    setSpeechState('speaking');
    window.speechSynthesis.speak(utterance);
  };

  const handlePauseResumeSpeech = () => {
    if (!speechSupported) return;
    if (speechState === 'speaking') {
      window.speechSynthesis.pause();
      setSpeechState('paused');
    } else if (speechState === 'paused') {
      window.speechSynthesis.resume();
      setSpeechState('speaking');
    }
  };

  const handleStopSpeech = () => {
    if (!speechSupported) return;
    window.speechSynthesis.cancel();
    setSpeechState('idle');
  };

  const handleApproveProposal = async (proposal: AiActionProposalRecord) => {
    setActionBusy(`prop:${proposal.id}`);
    setBanner(null);
    try {
      const res = await apiRequest<{
        ok: boolean;
        executionResult: string;
        proposal?: AiActionProposalRecord;
      }>(`/api/admin/ai/proposals/${encodeURIComponent(proposal.id)}/approve`, {
        method: 'POST',
        body: JSON.stringify({ confirmed: true }),
      });
      if (!res.ok || !res.data) {
        setBanner({ type: 'err', text: res.error || 'Failed to execute AI action proposal.' });
        return;
      }
      if (res.data.proposal) {
        setAiProposals((prev) => upsertById(prev, res.data!.proposal!, 80));
      }
      setConfirmProposalTarget(null);
      setBanner({
        type: 'ok',
        text: `Executed approved AI proposal: ${res.data.executionResult}`,
      });
      void loadGovernanceData({ silent: true });
    } finally {
      setActionBusy(null);
    }
  };

  const handleRejectProposal = async (proposal: AiActionProposalRecord) => {
    setActionBusy(`prop:${proposal.id}`);
    setBanner(null);
    try {
      const res = await apiRequest<{ ok: boolean; proposal?: AiActionProposalRecord }>(
        `/api/admin/ai/proposals/${encodeURIComponent(proposal.id)}/reject`,
        { method: 'POST' }
      );
      if (!res.ok) {
        setBanner({ type: 'err', text: res.error || 'Failed to reject proposal.' });
        return;
      }
      if (res.data?.proposal) {
        setAiProposals((prev) => upsertById(prev, res.data!.proposal!, 80));
      }
      setBanner({ type: 'ok', text: `Rejected AI proposal: ${proposal.target_label}` });
    } finally {
      setActionBusy(null);
    }
  };

  const handleCreateAuthorizedUser = async (e: React.FormEvent) => {
    e.preventDefault();
    setActionBusy('create-user');
    setBanner(null);
    try {
      const res = await apiRequest<{ ok: boolean; profile?: UserProfile }>('/api/admin/users/create', {
        method: 'POST',
        body: JSON.stringify({
          username: newUserUsername.trim().toLowerCase(),
          email: newUserEmail.trim().toLowerCase(),
          password: newUserPassword,
          role: newUserRole,
          status: newUserStatus,
        }),
      });
      if (!res.ok || !res.data?.profile) {
        setBanner({ type: 'err', text: res.error || 'Unable to provision authorized user.' });
        return;
      }
      setUsers((prev) => upsertById(prev, res.data!.profile!, 300));
      setCreateUserOpen(false);
      setNewUserUsername('');
      setNewUserEmail('');
      setNewUserPassword('');
      setNewUserRole('user');
      setNewUserStatus('approved');
      setBanner({
        type: 'ok',
        text: `Provisioned @${res.data.profile.username} (${res.data.profile.role.toUpperCase()} / ${res.data.profile.status.toUpperCase()}).`,
      });
      void loadGovernanceData({ silent: true });
    } finally {
      setActionBusy(null);
    }
  };

  const handleChangeUserRole = async (targetUser: UserProfile, nextRole: 'user' | 'admin') => {
    setActionBusy(`role:${targetUser.id}`);
    setBanner(null);
    try {
      const res = await apiRequest<{ ok: boolean; profile?: UserProfile }>(
        `/api/admin/users/${encodeURIComponent(targetUser.id)}/role`,
        {
          method: 'POST',
          body: JSON.stringify({ role: nextRole }),
        }
      );
      if (!res.ok || !res.data?.profile) {
        setBanner({ type: 'err', text: res.error || 'Failed to update user role.' });
        return;
      }
      setUsers((prev) => upsertById(prev, res.data!.profile!, 300));
      setBanner({
        type: 'ok',
        text: `Updated @${targetUser.username} role to ${nextRole.toUpperCase()}.`,
      });
    } finally {
      setActionBusy(null);
    }
  };

  const handleSoftDeleteUser = async (targetUser: UserProfile) => {
    setActionBusy(`soft:${targetUser.id}`);
    setBanner(null);
    try {
      const res = await apiRequest<{ ok: boolean; profile?: UserProfile }>(
        `/api/admin/users/${encodeURIComponent(targetUser.id)}/soft-delete`,
        { method: 'POST' }
      );
      if (!res.ok || !res.data?.profile) {
        setBanner({ type: 'err', text: res.error || 'Failed to deactivate user.' });
        return;
      }
      setUsers((prev) => upsertById(prev, res.data!.profile!, 300));
      setBanner({ type: 'ok', text: `Deactivated (soft-deleted) @${targetUser.username}.` });
    } finally {
      setActionBusy(null);
    }
  };

  const handleRestoreSoftDeletedUser = async (targetUser: UserProfile) => {
    setActionBusy(`restore:${targetUser.id}`);
    setBanner(null);
    try {
      const res = await apiRequest<{ ok: boolean; profile?: UserProfile }>(
        `/api/admin/users/${encodeURIComponent(targetUser.id)}/restore`,
        { method: 'POST' }
      );
      if (!res.ok || !res.data?.profile) {
        setBanner({ type: 'err', text: res.error || 'Failed to restore user.' });
        return;
      }
      setUsers((prev) => upsertById(prev, res.data!.profile!, 300));
      setBanner({ type: 'ok', text: `Restored @${targetUser.username} to APPROVED status.` });
    } finally {
      setActionBusy(null);
    }
  };

  const handleConfirmPermanentDelete = async () => {
    if (!permDeleteTarget) return;
    if (permDeleteConfirmText.trim().toLowerCase() !== permDeleteTarget.username.toLowerCase()) {
      setBanner({
        type: 'err',
        text: `Type exact username "${permDeleteTarget.username}" to confirm permanent deletion.`,
      });
      return;
    }
    setActionBusy(`perm:${permDeleteTarget.id}`);
    setBanner(null);
    try {
      const res = await apiRequest<{ ok: boolean; userId: string }>(
        `/api/admin/users/${encodeURIComponent(permDeleteTarget.id)}`,
        {
          method: 'DELETE',
          body: JSON.stringify({ confirmed: true }),
        }
      );
      if (!res.ok) {
        setBanner({ type: 'err', text: res.error || 'Permanent deletion failed.' });
        return;
      }
      const deletedUsername = permDeleteTarget.username;
      setUsers((prev) => prev.filter((u) => u.id !== permDeleteTarget.id));
      setPermDeleteTarget(null);
      setPermDeleteConfirmText('');
      setBanner({ type: 'ok', text: `Permanently deleted account @${deletedUsername}.` });
      void loadGovernanceData({ silent: true });
    } finally {
      setActionBusy(null);
    }
  };

  const handleEnrollAdminPasskey = async (explicitStepUpToken?: string) => {
    const tokenToUse = explicitStepUpToken || cachedStepUpToken || undefined;
    if (adminPasskeys.length > 0 && !tokenToUse) {
      setStepUpError('');
      setStepUpInput('');
      setStepUpModalOpen(true);
      return;
    }

    setActionBusy('enroll-passkey');
    setBanner(null);
    try {
      const res = await registerServerVerifiedPasskey(
        passkeyLabel.trim() || 'Owner Admin Passkey',
        tokenToUse
      );
      setCachedStepUpToken(null);
      setAdminProfile((prev) => ({ ...prev, webauthn_enabled: true }));
      setBanner({ type: 'ok', text: `Owner biometric passkey enrolled: ${res.deviceLabel}` });
      await loadGovernanceData();
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Passkey enrollment failed.';
      if (/step-up/i.test(msg)) {
        setCachedStepUpToken(null);
        setStepUpError(msg);
        setStepUpModalOpen(true);
      } else {
        setBanner({ type: 'err', text: msg });
      }
    } finally {
      setActionBusy(null);
    }
  };

  const handleVerifyStepUpWithExistingPasskey = async () => {
    setActionBusy('stepup-verify');
    setStepUpError('');
    try {
      const verified = await verifyServerPasskeyAssertion({ adminOnly: true });
      if (!verified.stepUpToken) {
        setStepUpError('Server did not return a step-up token.');
        return;
      }
      setCachedStepUpToken(verified.stepUpToken);
      setStepUpModalOpen(false);
      await handleEnrollAdminPasskey(verified.stepUpToken);
    } catch (err) {
      setStepUpError(err instanceof Error ? err.message : 'Passkey step-up verification failed.');
    } finally {
      setActionBusy(null);
    }
  };

  const handleVerifyStepUpWithPinOrRecovery = async (e: React.FormEvent) => {
    e.preventDefault();
    setActionBusy('stepup-verify');
    setStepUpError('');
    try {
      const body =
        stepUpMode === 'pin'
          ? { pin: stepUpInput.trim() }
          : { recoveryCode: stepUpInput.trim() };
      const res = await apiRequest<{ ok: boolean; stepUpToken?: string }>(
        '/api/auth/verify-recovery-code',
        {
          method: 'POST',
          body: JSON.stringify(body),
        }
      );
      if (!res.ok || !res.data?.stepUpToken) {
        setStepUpError(res.error || 'Step-up verification rejected.');
        return;
      }
      setCachedStepUpToken(res.data.stepUpToken);
      setStepUpModalOpen(false);
      setStepUpInput('');
      await handleEnrollAdminPasskey(res.data.stepUpToken);
    } finally {
      setActionBusy(null);
    }
  };

  const handleTestAdminPasskey = async () => {
    setActionBusy('test-passkey');
    setBanner(null);
    try {
      const res = await verifyServerPasskeyAssertion({ adminOnly: true });
      setBanner({ type: 'ok', text: `Owner passkey verified by server: ${res.deviceLabel}` });
    } catch (err) {
      setBanner({ type: 'err', text: err instanceof Error ? err.message : 'Passkey test failed.' });
    } finally {
      setActionBusy(null);
    }
  };

  const handleDeleteAdminPasskey = async (id: string) => {
    setActionBusy(id);
    setBanner(null);
    try {
      const res = await apiRequest<{ ok: boolean; remaining: number }>(
        `/api/webauthn/credentials/${encodeURIComponent(id)}`,
        {
          method: 'DELETE',
        }
      );
      if (res.ok && res.data) {
        setAdminProfile((prev) => ({ ...prev, webauthn_enabled: res.data!.remaining > 0 }));
      } else if (res.status === 0 || res.status === 503) {
        const { error: dbErr } = await supabase.from('webauthn_credentials').delete().eq('id', id);
        if (dbErr) {
          setBanner({ type: 'err', text: dbErr.message });
          return;
        }
      } else if (res.error) {
        setBanner({ type: 'err', text: res.error });
        return;
      }
      await loadGovernanceData();
    } finally {
      setActionBusy(null);
    }
  };

  const handleSaveAdminPin = async (e: React.FormEvent) => {
    e.preventDefault();
    setBanner(null);
    const hasExistingPin = Boolean(
      adminProfile.app_lock_enabled && adminProfile.app_lock_pin_hash && adminProfile.app_lock_salt
    );

    if (hasExistingPin) {
      const valid = await verifyAppLockPin(
        currentPin,
        adminProfile.app_lock_pin_hash!,
        adminProfile.app_lock_salt!
      );
      if (!valid) {
        setBanner({ type: 'err', text: 'Current Admin App-Lock PIN does not match.' });
        return;
      }
    }

    if (!/^\d{4,8}$/.test(newPin)) {
      setBanner({ type: 'err', text: 'Admin PIN must be 4–8 digits.' });
      return;
    }
    if (newPin !== confirmPin) {
      setBanner({ type: 'err', text: 'New PIN and confirmation PIN do not match.' });
      return;
    }

    setActionBusy('save-pin');
    try {
      const { hash, salt } = await hashAppLockPin(newPin);
      const { data, error } = await supabase
        .from('profiles')
        .update({
          app_lock_enabled: true,
          app_lock_pin_hash: hash,
          app_lock_salt: salt,
          app_lock_timeout_sec: 30,
        })
        .eq('id', adminProfile.id)
        .select('*')
        .single();

      if (error || !data) {
        setBanner({ type: 'err', text: error?.message || 'Unable to save Admin PIN.' });
        return;
      }
      setAdminProfile(data as UserProfile);
      setCurrentPin('');
      setNewPin('');
      setConfirmPin('');
      setBanner({ type: 'ok', text: 'Admin App-Lock PIN updated and 30-second auto-lock enforced.' });
    } finally {
      setActionBusy(null);
    }
  };

  const pendingRequests = requests.filter((r) => r.status === 'pending');
  const openAlerts = idsAlerts.filter((a) => !a.resolved && a.metadata?.is_test_event !== true);
  const filteredUsers = useMemo(() => {
    const q = userSearch.trim().toLowerCase();
    return users.filter((u) => {
      const isSoftDeleted = Boolean(u.deleted_at);
      if (userStatusFilter === 'soft_deleted') {
        if (!isSoftDeleted) return false;
      } else if (userStatusFilter === 'pending') {
        if (isSoftDeleted || u.status !== 'pending') return false;
      } else if (userStatusFilter === 'approved') {
        if (isSoftDeleted || u.status !== 'approved') return false;
      } else if (userStatusFilter === 'restricted') {
        if (
          isSoftDeleted ||
          (u.status !== 'suspended' && u.status !== 'revoked' && u.status !== 'rejected')
        ) {
          return false;
        }
      }
      if (!q) return true;
      return (
        u.username.toLowerCase().includes(q) ||
        u.email.toLowerCase().includes(q) ||
        u.status.toLowerCase().includes(q) ||
        u.role.toLowerCase().includes(q)
      );
    });
  }, [users, userSearch, userStatusFilter]);

  const filteredTrafficLogs = useMemo(() => {
    const list = trafficSummary?.recentLogs || [];
    return list.filter((entry) => {
      if (trafficDirectionFilter !== 'all' && entry.direction !== trafficDirectionFilter) return false;
      if (trafficActionFilter !== 'all' && entry.action !== trafficActionFilter) return false;
      return true;
    });
  }, [trafficSummary, trafficDirectionFilter, trafficActionFilter]);

  const activeBlockedIpSet = useMemo(
    () => new Set(blockedIps.filter((b) => b.is_active).map((b) => b.ip_address)),
    [blockedIps]
  );

  const getThreeTierStatus = (alert: IdsAlertRecord): ThreeTierThreatStatus => {
    const metaTier = alert.metadata?.three_tier_status;
    if (
      metaTier === 'normal_activity' ||
      metaTier === 'suspicious_activity' ||
      metaTier === 'confirmed_incident'
    ) {
      return metaTier;
    }
    if (alert.metadata?.is_test_event === true) return 'normal_activity';
    if (alert.severity === 'critical' || alert.severity === 'high') return 'confirmed_incident';
    return 'suspicious_activity';
  };

  const filteredIdsAlerts = useMemo(() => {
    return idsAlerts.filter((alert) => {
      const isTest = alert.metadata?.is_test_event === true;
      const tier = getThreeTierStatus(alert);
      if (idsAlertFilter === 'open') return !alert.resolved && !isTest;
      if (idsAlertFilter === 'confirmed_incident') return tier === 'confirmed_incident' && !isTest;
      if (idsAlertFilter === 'suspicious_activity') return tier === 'suspicious_activity' && !isTest;
      if (idsAlertFilter === 'test') return isTest;
      return true;
    });
  }, [idsAlerts, idsAlertFilter]);

  const telemetryChartData = useMemo(
    () => [
      {
        name: 'FW Allowed',
        count: firewallEvents.filter((f) => f.action === 'allowed').length,
      },
      {
        name: 'FW Blocked',
        count: firewallEvents.filter((f) => f.action === 'blocked').length,
      },
      {
        name: 'FW Throttled',
        count: firewallEvents.filter((f) => f.action === 'throttled').length,
      },
      {
        name: 'Auth Success',
        count: loginHistory.filter((l) => l.success).length,
      },
      {
        name: 'Auth Failed',
        count: loginHistory.filter((l) => !l.success).length,
      },
      {
        name: 'Open IDS',
        count: openAlerts.length,
      },
    ],
    [firewallEvents, loginHistory, openAlerts.length]
  );

  const hasTelemetryData = telemetryChartData.some((d) => d.count > 0);

  const handleExportGovernanceReport = (format: 'csv' | 'pdf') => {
    const adminScore = Math.max(
      0,
      100 -
        openAlerts.length * 10 -
        firewallEvents.filter((f) => f.action === 'blocked').length * 2 -
        (systemLockdown.emergency_lockdown ? 15 : 0)
    );
    const payload = {
      profile: adminProfile,
      risk: {
        riskScore: Math.min(100, openAlerts.length * 15),
        riskLevel:
          openAlerts.length >= 4
            ? ('critical' as const)
            : openAlerts.length > 0
            ? ('medium' as const)
            : ('low' as const),
        engineType: healthStatus?.aiEngineMode || ('deterministic_rule_engine' as const),
        factors: [
          {
            code: 'OPEN_IDS_ALERTS',
            label: `${openAlerts.length} open system IDS alerts`,
            points: openAlerts.length * 10,
            detail: 'System-wide unresolved intrusion alerts',
          },
        ],
        recommendations: [
          `System accounts: ${users.length}, Pending requests: ${pendingRequests.length}, Active blocked IPs: ${blockedIps.filter((b) => b.is_active).length}.`,
        ],
        summary: `Governance posture snapshot: ${adminScore}/100 across ${users.length} accounts and ${firewallEvents.length} recorded firewall events.`,
        assessedAt: new Date().toISOString(),
      },
      loginHistory,
      idsAlerts,
      firewallEvents,
      sessions: [],
      vaultCount: 0,
      passkeyCount: adminPasskeys.length,
    };

    if (format === 'csv') {
      exportSecurityReportCsv(payload);
    } else {
      exportSecurityReportPdf(payload);
    }
  };

  return (
    <div className="min-h-screen bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100">
      {isLocked && (
        <AppLockModal
          profile={adminProfile}
          lockReason={lockReason}
          onUnlock={() => {
            lastActivityRef.current = Date.now();
            setIsLocked(false);
          }}
          onSignOut={onSignOut}
          onProfileUpdated={setAdminProfile}
        />
      )}

      {lockdownModalOpen && (
        <div className="fixed inset-0 z-50 bg-slate-950/80 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="max-w-md w-full rounded-2xl bg-white dark:bg-slate-900 border border-red-500/40 p-6 shadow-2xl">
            <div className="flex items-center gap-3 mb-4">
              <div className="p-2.5 rounded-xl bg-red-500/15 text-red-500">
                <AlertTriangle className="w-6 h-6" />
              </div>
              <div>
                <h3 className="font-bold text-base">
                  {lockdownTargetState
                    ? 'Confirm Emergency Security Lockdown'
                    : 'Confirm Lifting Emergency Lockdown'}
                </h3>
                <p className="text-xs text-slate-500">Recorded to Immutable Admin Audit Log</p>
              </div>
            </div>

            <p className="text-xs text-slate-600 dark:text-slate-300 mb-4 leading-relaxed">
              {lockdownTargetState
                ? 'Activating Emergency Security Lockdown immediately blocks non-admin API traffic with HTTP 423 and revokes all active non-admin sessions. Administrator endpoints remain accessible.'
                : 'Lifting Emergency Security Lockdown restores normal API gateway routing for approved user accounts.'}
            </p>

            <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
              Audit Reason (Required)
            </label>
            <input
              type="text"
              value={lockdownReasonInput}
              onChange={(e) => setLockdownReasonInput(e.target.value)}
              placeholder={
                lockdownTargetState
                  ? 'e.g. Active brute-force incident containment'
                  : 'e.g. Incident mitigated and verified safe'
              }
              className="w-full px-3 py-2.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-xs mb-5 focus:outline-none focus:border-red-500"
            />

            <div className="flex items-center justify-end gap-2">
              <button
                type="button"
                disabled={actionBusy === 'lockdown'}
                onClick={() => setLockdownModalOpen(false)}
                className="px-4 py-2 rounded-xl border border-slate-300 dark:border-slate-700 text-xs font-medium"
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={actionBusy === 'lockdown'}
                onClick={handleConfirmLockdown}
                className={`px-4 py-2 rounded-xl text-white text-xs font-semibold inline-flex items-center gap-1.5 ${
                  lockdownTargetState ? 'bg-red-600 hover:bg-red-500' : 'bg-emerald-600 hover:bg-emerald-500'
                }`}
              >
                {actionBusy === 'lockdown' && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
                {lockdownTargetState ? 'Activate Lockdown Now' : 'Lift Lockdown'}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* + Add Authorized User Modal */}
      {createUserOpen && (
        <div className="fixed inset-0 z-50 bg-slate-950/80 backdrop-blur-sm flex items-center justify-center p-4">
          <form
            onSubmit={handleCreateAuthorizedUser}
            className="max-w-md w-full rounded-2xl bg-white dark:bg-slate-900 border border-purple-500/35 p-6 shadow-2xl space-y-4"
          >
            <div className="flex items-center gap-3">
              <div className="p-2.5 rounded-xl bg-purple-500/15 text-purple-500">
                <UserPlus className="w-5 h-5" />
              </div>
              <div>
                <h3 className="font-bold text-base">Provision Authorized User</h3>
                <p className="text-xs text-slate-500">Create a verified user or administrator account</p>
              </div>
            </div>
            <div className="space-y-3 text-xs">
              <div>
                <label className="block font-medium mb-1">Username</label>
                <input
                  type="text"
                  required
                  value={newUserUsername}
                  onChange={(e) => setNewUserUsername(e.target.value)}
                  placeholder="e.g. sec_analyst_1"
                  className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700"
                />
              </div>
              <div>
                <label className="block font-medium mb-1">Email Address</label>
                <input
                  type="email"
                  required
                  value={newUserEmail}
                  onChange={(e) => setNewUserEmail(e.target.value)}
                  placeholder="analyst@company.com"
                  className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700"
                />
              </div>
              <div>
                <label className="block font-medium mb-1">Initial Password (min 8 chars)</label>
                <input
                  type="password"
                  required
                  minLength={8}
                  value={newUserPassword}
                  onChange={(e) => setNewUserPassword(e.target.value)}
                  placeholder="Strong temporary password"
                  className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700"
                />
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block font-medium mb-1">Role</label>
                  <select
                    value={newUserRole}
                    onChange={(e) => setNewUserRole(e.target.value as 'user' | 'admin')}
                    className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700"
                  >
                    <option value="user">User</option>
                    <option value="admin">Admin</option>
                  </select>
                </div>
                <div>
                  <label className="block font-medium mb-1">Initial Status</label>
                  <select
                    value={newUserStatus}
                    onChange={(e) => setNewUserStatus(e.target.value as 'approved' | 'pending')}
                    className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700"
                  >
                    <option value="approved">Approved</option>
                    <option value="pending">Pending</option>
                  </select>
                </div>
              </div>
            </div>
            <div className="flex justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={() => setCreateUserOpen(false)}
                className="px-4 py-2 rounded-xl border border-slate-300 dark:border-slate-700 text-xs font-medium"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={actionBusy === 'create-user'}
                className="px-4 py-2 rounded-xl bg-purple-600 hover:bg-purple-500 text-white text-xs font-semibold inline-flex items-center gap-1.5"
              >
                {actionBusy === 'create-user' && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
                Create Account
              </button>
            </div>
          </form>
        </div>
      )}

      {/* Permanent Delete User Confirmation Modal */}
      {permDeleteTarget && (
        <div className="fixed inset-0 z-50 bg-slate-950/80 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="max-w-md w-full rounded-2xl bg-white dark:bg-slate-900 border border-red-500/40 p-6 shadow-2xl space-y-4">
            <div className="flex items-center gap-3">
              <div className="p-2.5 rounded-xl bg-red-500/15 text-red-500">
                <Trash2 className="w-5 h-5" />
              </div>
              <div>
                <h3 className="font-bold text-base text-red-600 dark:text-red-400">
                  Permanently Delete @{permDeleteTarget.username}?
                </h3>
                <p className="text-xs text-slate-500">Irreversible Auth, Profile, Vault &amp; Album Purge</p>
              </div>
            </div>
            <p className="text-xs text-slate-600 dark:text-slate-300 leading-relaxed">
              This permanently deletes <strong>{permDeleteTarget.email}</strong> from Supabase Auth, removes all sessions/vault/album data, and logs the purge to the immutable Audit Trail. Type{' '}
              <code className="font-mono font-bold">{permDeleteTarget.username}</code> below to confirm.
            </p>
            <input
              type="text"
              value={permDeleteConfirmText}
              onChange={(e) => setPermDeleteConfirmText(e.target.value)}
              placeholder={`Type ${permDeleteTarget.username}`}
              className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-red-400/50 text-xs font-mono"
            />
            <div className="flex justify-end gap-2">
              <button
                type="button"
                onClick={() => {
                  setPermDeleteTarget(null);
                  setPermDeleteConfirmText('');
                }}
                className="px-4 py-2 rounded-xl border border-slate-300 dark:border-slate-700 text-xs font-medium"
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={
                  actionBusy === `perm:${permDeleteTarget.id}` ||
                  permDeleteConfirmText.trim().toLowerCase() !== permDeleteTarget.username.toLowerCase()
                }
                onClick={handleConfirmPermanentDelete}
                className="px-4 py-2 rounded-xl bg-red-600 hover:bg-red-500 disabled:opacity-50 text-white text-xs font-semibold inline-flex items-center gap-1.5"
              >
                {actionBusy === `perm:${permDeleteTarget.id}` && (
                  <Loader2 className="w-3.5 h-3.5 animate-spin" />
                )}
                Confirm Permanent Delete
              </button>
            </div>
          </div>
        </div>
      )}

      {/* AI Action Proposal Explicit Confirmation Gate Modal */}
      {confirmProposalTarget && (
        <div className="fixed inset-0 z-50 bg-slate-950/80 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="max-w-lg w-full rounded-2xl bg-white dark:bg-slate-900 border border-amber-500/40 p-6 shadow-2xl space-y-4">
            <div className="flex items-center gap-3">
              <div className="p-2.5 rounded-xl bg-amber-500/15 text-amber-500">
                <ShieldAlert className="w-5 h-5" />
              </div>
              <div>
                <h3 className="font-bold text-base">Confirm AI-Recommended Security Action</h3>
                <p className="text-xs text-slate-500">
                  Zero automatic mutations — explicit admin confirmation required
                </p>
              </div>
            </div>
            <div className="p-3.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 space-y-2 text-xs">
              <div>
                <span className="font-semibold text-slate-500">Action:</span>{' '}
                <span className="font-mono font-bold text-purple-600 dark:text-purple-400">
                  {confirmProposalTarget.action_type}
                </span>
              </div>
              <div>
                <span className="font-semibold text-slate-500">Target:</span>{' '}
                <span className="font-semibold">{confirmProposalTarget.target_label}</span>
              </div>
              <div>
                <span className="font-semibold text-slate-500">Purpose:</span>{' '}
                {confirmProposalTarget.purpose}
              </div>
              <div>
                <span className="font-semibold text-slate-500">Expected Impact:</span>{' '}
                {confirmProposalTarget.impact_summary}
              </div>
              <div className="font-mono text-[11px] text-slate-500 break-all">
                Payload: {JSON.stringify(confirmProposalTarget.proposed_payload)}
              </div>
            </div>
            <div className="flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setConfirmProposalTarget(null)}
                className="px-4 py-2 rounded-xl border border-slate-300 dark:border-slate-700 text-xs font-medium"
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={actionBusy === `prop:${confirmProposalTarget.id}`}
                onClick={() => handleApproveProposal(confirmProposalTarget)}
                className="px-4 py-2 rounded-xl bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-semibold inline-flex items-center gap-1.5"
              >
                {actionBusy === `prop:${confirmProposalTarget.id}` && (
                  <Loader2 className="w-3.5 h-3.5 animate-spin" />
                )}
                <Check className="w-3.5 h-3.5" />
                Approve &amp; Execute
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Owner Multi-Device Passkey Step-Up Modal */}
      {stepUpModalOpen && (
        <div className="fixed inset-0 z-50 bg-slate-950/80 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="max-w-md w-full rounded-2xl bg-white dark:bg-slate-900 border border-emerald-500/40 p-6 shadow-2xl space-y-4">
            <div className="flex items-center gap-3">
              <div className="p-2.5 rounded-xl bg-emerald-500/15 text-emerald-500">
                <KeyRound className="w-5 h-5" />
              </div>
              <div>
                <h3 className="font-bold text-base">Step-Up Authorization Required</h3>
                <p className="text-xs text-slate-500">
                  Authorize new device passkey enrollment for {adminProfile.email}
                </p>
              </div>
            </div>

            {stepUpError && (
              <div className="p-2.5 rounded-xl bg-red-500/10 border border-red-500/30 text-red-600 dark:text-red-300 text-xs">
                {stepUpError}
              </div>
            )}

            <button
              type="button"
              disabled={actionBusy === 'stepup-verify'}
              onClick={handleVerifyStepUpWithExistingPasskey}
              className="w-full py-2.5 rounded-xl bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-semibold inline-flex items-center justify-center gap-2"
            >
              <Fingerprint className="w-4 h-4" />
              Verify Using Existing Enrolled Passkey
            </button>

            <div className="text-center text-[11px] text-slate-400">OR verify with Admin PIN / Recovery Code</div>

            <div className="flex gap-2 text-xs">
              <button
                type="button"
                onClick={() => setStepUpMode('pin')}
                className={`flex-1 py-1.5 rounded-lg border font-medium ${
                  stepUpMode === 'pin'
                    ? 'bg-purple-600 text-white border-purple-600'
                    : 'border-slate-300 dark:border-slate-700'
                }`}
              >
                Admin PIN
              </button>
              <button
                type="button"
                onClick={() => setStepUpMode('recovery')}
                className={`flex-1 py-1.5 rounded-lg border font-medium ${
                  stepUpMode === 'recovery'
                    ? 'bg-purple-600 text-white border-purple-600'
                    : 'border-slate-300 dark:border-slate-700'
                }`}
              >
                Recovery Code
              </button>
            </div>

            <form onSubmit={handleVerifyStepUpWithPinOrRecovery} className="space-y-3">
              <input
                type={stepUpMode === 'pin' ? 'password' : 'text'}
                required
                value={stepUpInput}
                onChange={(e) => setStepUpInput(e.target.value)}
                placeholder={
                  stepUpMode === 'pin' ? 'Enter 4-8 digit Admin PIN' : 'Enter single-use recovery code'
                }
                className="w-full px-3 py-2.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-xs font-mono"
              />
              <div className="flex justify-end gap-2">
                <button
                  type="button"
                  onClick={() => setStepUpModalOpen(false)}
                  className="px-4 py-2 rounded-xl border border-slate-300 dark:border-slate-700 text-xs font-medium"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={actionBusy === 'stepup-verify'}
                  className="px-4 py-2 rounded-xl bg-purple-600 hover:bg-purple-500 text-white text-xs font-semibold inline-flex items-center gap-1.5"
                >
                  {actionBusy === 'stepup-verify' && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
                  Verify &amp; Enroll Passkey
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      <header className="sticky top-0 z-30 border-b border-purple-500/25 bg-white/85 dark:bg-slate-950/85 backdrop-blur-md">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 h-16 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <div className="p-2 rounded-xl bg-purple-500/10 border border-purple-500/30">
              <ShieldAlert className="w-5 h-5 text-purple-600 dark:text-purple-400" />
            </div>
            <div>
              <div className="font-bold text-sm sm:text-base flex items-center gap-2">
                <span>Chakravyuh Governance Console</span>
                <span className="text-[11px] px-2 py-0.5 rounded-full bg-purple-500/10 text-purple-600 dark:text-purple-400 border border-purple-500/25 font-medium">
                  ADMIN &bull; 30s AUTO-LOCK
                </span>
              </div>
              <div className="text-xs text-slate-500">{adminProfile.email}</div>
            </div>
          </div>

          <div className="flex items-center gap-2">
            {/* Independent Admin Theme Selector */}
            <div
              className="hidden md:inline-flex items-center rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-100/80 dark:bg-slate-900 p-0.5"
              title="Independent Admin Portal Theme (does not affect User Portal theme)"
            >
              {(
                [
                  { id: 'light', label: 'Light', icon: Sun },
                  { id: 'system', label: 'Auto', icon: Monitor },
                  { id: 'dark', label: 'Dark', icon: Moon },
                ] as const
              ).map((opt) => {
                const Icon = opt.icon;
                return (
                  <button
                    key={opt.id}
                    type="button"
                    onClick={() => onChangeTheme(opt.id)}
                    className={`px-2 py-1 rounded-md text-[11px] font-medium inline-flex items-center gap-1 transition-colors ${
                      themePreference === opt.id
                        ? 'bg-purple-600 text-white'
                        : 'text-slate-500 hover:text-slate-800 dark:hover:text-slate-200'
                    }`}
                  >
                    <Icon className="w-3 h-3" />
                    {opt.label}
                  </button>
                );
              })}
            </div>

            <button
              type="button"
              onClick={() => setAutoRefresh((v) => !v)}
              className={`hidden sm:inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border text-xs font-medium ${
                autoRefresh
                  ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400'
                  : 'border-slate-200 dark:border-slate-800 text-slate-500'
              }`}
              title="Toggle live SSE telemetry streaming"
            >
              <Radio className={`w-3.5 h-3.5 ${autoRefresh ? 'animate-pulse' : ''}`} />
              {autoRefresh
                ? streamStatus === 'sse'
                  ? 'Live: SSE'
                  : 'Live: Polling'
                : 'Live: OFF'}
            </button>
            <button
              type="button"
              onClick={() => loadGovernanceData({ silent: false })}
              className="p-2 rounded-lg border border-slate-200 dark:border-slate-800 hover:bg-slate-100 dark:hover:bg-slate-900 text-slate-500"
              title="Refresh Governance Data"
            >
              <RefreshCw className={`w-4 h-4 ${loading || refreshing ? 'animate-spin' : ''}`} />
            </button>
            <button
              type="button"
              onClick={() => {
                setLockReason('Governance Console locked manually by administrator.');
                setIsLocked(true);
              }}
              className="px-3 py-1.5 rounded-lg border border-purple-500/30 bg-purple-500/10 hover:bg-purple-500/20 text-purple-600 dark:text-purple-400 text-xs font-medium inline-flex items-center gap-1.5"
            >
              <Lock className="w-3.5 h-3.5" />
              <span className="hidden sm:inline">Lock</span>
            </button>
            <button
              type="button"
              onClick={onSignOut}
              className="px-3 py-1.5 rounded-lg bg-slate-900 dark:bg-slate-800 hover:bg-red-600 text-white text-xs font-medium inline-flex items-center gap-1.5"
            >
              <LogOut className="w-3.5 h-3.5" />
              <span className="hidden sm:inline">Sign Out</span>
            </button>
          </div>
        </div>
      </header>

      <main className="max-w-7xl mx-auto px-4 sm:px-6 py-6 space-y-6">
        {systemLockdown.emergency_lockdown && (
          <div className="p-4 rounded-2xl bg-red-600/15 border border-red-500/40 text-red-900 dark:text-red-100 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div className="flex items-start gap-3">
              <AlertTriangle className="w-5 h-5 text-red-500 shrink-0 mt-0.5" />
              <div className="text-xs">
                <div className="font-bold text-sm text-red-600 dark:text-red-400">
                  EMERGENCY SECURITY LOCKDOWN ACTIVE
                </div>
                <div className="mt-0.5">
                  Reason: {systemLockdown.lockdown_reason || 'Administrator containment'} &bull; Activated by{' '}
                  {systemLockdown.activated_by_email || 'admin'}
                </div>
              </div>
            </div>
            <button
              type="button"
              onClick={() => {
                setLockdownTargetState(false);
                setLockdownModalOpen(true);
              }}
              className="px-3.5 py-2 rounded-xl bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-semibold inline-flex items-center gap-1.5 shrink-0"
            >
              <Unlock className="w-3.5 h-3.5" />
              Lift Lockdown
            </button>
          </div>
        )}

        <div className="p-4 rounded-2xl bg-purple-500/10 border border-purple-500/25 text-xs text-purple-950 dark:text-purple-100 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="flex items-start gap-3">
            <Lock className="w-5 h-5 text-purple-600 dark:text-purple-400 shrink-0 mt-0.5" />
            <div>
              <strong>Zero-Knowledge Privacy Boundary Enforced:</strong> This Governance Console monitors real backend traffic, IDS events, account approvals, and audit trails. User encrypted vault items (<code className="font-mono">vault_items</code>) and passkey private keys are strictly inaccessible here.
            </div>
          </div>
          {!systemLockdown.emergency_lockdown && (
            <button
              type="button"
              onClick={() => {
                setLockdownTargetState(true);
                setLockdownModalOpen(true);
              }}
              className="px-3.5 py-2 rounded-xl bg-red-600 hover:bg-red-500 text-white text-xs font-semibold inline-flex items-center gap-1.5 shrink-0"
            >
              <AlertTriangle className="w-3.5 h-3.5" />
              Emergency Lockdown
            </button>
          )}
        </div>

        {banner && (
          <div
            className={`p-3.5 rounded-xl border text-xs ${
              banner.type === 'ok'
                ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-700 dark:text-emerald-300'
                : 'bg-red-500/10 border-red-500/30 text-red-700 dark:text-red-300'
            }`}
          >
            {banner.text}
          </div>
        )}

        <div className="grid grid-cols-2 lg:grid-cols-5 gap-4">
          <div className="rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-4">
            <div className="text-xs text-slate-500">Pending Approvals</div>
            <div className="text-2xl font-extrabold text-amber-600 dark:text-amber-400 mt-1">
              {pendingRequests.length}
            </div>
          </div>
          <div className="rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-4">
            <div className="text-xs text-slate-500">Registered Accounts</div>
            <div className="text-2xl font-extrabold mt-1">{users.length}</div>
          </div>
          <div className="rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-4">
            <div className="text-xs text-slate-500">Open IDS Alerts</div>
            <div className="text-2xl font-extrabold text-red-600 dark:text-red-400 mt-1">
              {openAlerts.length}
            </div>
          </div>
          <div className="rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-4">
            <div className="text-xs text-slate-500">Active Blocked IPs</div>
            <div className="text-2xl font-extrabold text-cyan-600 dark:text-cyan-400 mt-1">
              {blockedIps.filter((b) => b.is_active).length}
            </div>
          </div>
          <div className="rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-4 col-span-2 lg:col-span-1">
            <div className="text-xs text-slate-500">Owner Biometric</div>
            <div className="text-sm font-bold mt-2 flex items-center gap-1.5">
              <Fingerprint
                className={`w-4 h-4 ${
                  adminPasskeys.length > 0 ? 'text-emerald-500' : 'text-amber-500'
                }`}
              />
              {adminPasskeys.length > 0 ? `${adminPasskeys.length} Enrolled` : 'Not Enrolled'}
            </div>
          </div>
        </div>

        <div className="flex flex-wrap gap-2 border-b border-slate-200 dark:border-slate-800 pb-3">
          {(
            [
              { id: 'overview', label: 'Overview & Health', icon: Activity },
              {
                id: 'traffic',
                label: `Traffic Monitor (${
                  trafficSummary ? trafficSummary.totalIncoming + trafficSummary.totalOutgoing : 0
                })`,
                icon: Network,
              },
              { id: 'approvals', label: `Approvals (${pendingRequests.length})`, icon: UserCheck },
              { id: 'users', label: `Users (${users.length})`, icon: Users },
              { id: 'threats', label: `IDS Alerts (${openAlerts.length})`, icon: Eye },
              { id: 'firewall', label: 'Firewall & Rules', icon: Shield },
              { id: 'ai', label: 'Admin AI Analyst', icon: Bot },
              { id: 'audit', label: 'Audit Trail', icon: FileText },
              { id: 'owner-auth', label: 'Owner Security', icon: Fingerprint },
            ] as const
          ).map((tab) => {
            const Icon = tab.icon;
            return (
              <button
                key={tab.id}
                type="button"
                onClick={() => setActiveTab(tab.id)}
                className={`px-3.5 py-2 rounded-xl text-xs font-medium inline-flex items-center gap-1.5 transition-colors ${
                  activeTab === tab.id
                    ? 'bg-purple-600 text-white shadow-sm'
                    : 'bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-300'
                }`}
              >
                <Icon className="w-3.5 h-3.5" />
                {tab.label}
              </button>
            );
          })}
        </div>

        {activeTab === 'overview' && (
          <div className="space-y-6">
            <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
              <div className="lg:col-span-7 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-6">
                <div className="flex items-center justify-between mb-4">
                  <div>
                    <h3 className="font-bold text-base">Real-Time Security Event Distribution</h3>
                    <p className="text-xs text-slate-500">
                      Counts reflect actual logged PostgreSQL firewall, auth, and IDS records only
                    </p>
                  </div>
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={() => handleExportGovernanceReport('csv')}
                      className="px-2.5 py-1.5 rounded-lg border border-slate-200 dark:border-slate-700 text-xs inline-flex items-center gap-1 hover:bg-slate-100 dark:hover:bg-slate-800"
                    >
                      <FileSpreadsheet className="w-3.5 h-3.5" />
                      CSV
                    </button>
                    <button
                      type="button"
                      onClick={() => handleExportGovernanceReport('pdf')}
                      className="px-2.5 py-1.5 rounded-lg border border-slate-200 dark:border-slate-700 text-xs inline-flex items-center gap-1 hover:bg-slate-100 dark:hover:bg-slate-800"
                    >
                      <FileText className="w-3.5 h-3.5" />
                      PDF
                    </button>
                  </div>
                </div>

                {!hasTelemetryData ? (
                  <div className="h-60 rounded-xl bg-slate-50 dark:bg-slate-950 border border-dashed border-slate-300 dark:border-slate-800 flex flex-col items-center justify-center text-center p-6">
                    <Activity className="w-8 h-8 text-slate-400 mb-2" />
                    <div className="text-sm font-semibold">No Security Telemetry Recorded Yet</div>
                    <p className="text-xs text-slate-500 mt-1 max-w-sm">
                      Chakravyuh AI never fabricates monitoring statistics. Real authentication attempts, firewall checks, and IDS alerts will chart here as they occur.
                    </p>
                  </div>
                ) : (
                  <TelemetryBarChart data={telemetryChartData} />
                )}
              </div>

              <div className="lg:col-span-5 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-6 space-y-3">
                <div className="flex items-center justify-between">
                  <h3 className="font-bold text-base flex items-center gap-2">
                    <Server className="w-4 h-4 text-purple-500" />
                    Real-Time System Health Monitor
                  </h3>
                  <span className="text-[11px] font-mono text-slate-500">
                    {typeof healthStatus?.latencyMs === 'number' ? `${healthStatus.latencyMs}ms probe` : 'Live'}
                  </span>
                </div>
                <div className="space-y-2 text-xs">
                  <div className="flex items-center justify-between p-2.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800">
                    <span className="text-slate-500">Backend Security Gateway</span>
                    <span
                      className={`font-semibold ${
                        healthStatus?.ok ? 'text-emerald-600 dark:text-emerald-400' : 'text-red-500'
                      }`}
                    >
                      {healthStatus?.ok
                        ? `Online (${healthStatus.uptimeSeconds ?? 0}s uptime)`
                        : 'Unreachable'}
                    </span>
                  </div>
                  <div className="flex items-center justify-between p-2.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800">
                    <span className="text-slate-500 flex items-center gap-1.5">
                      <Database className="w-3.5 h-3.5" />
                      PostgreSQL DB Connectivity
                    </span>
                    <span
                      className={`font-semibold ${
                        healthStatus?.supabaseConnected
                          ? 'text-emerald-600 dark:text-emerald-400'
                          : healthStatus?.supabaseConfigured
                          ? 'text-amber-500'
                          : 'text-slate-500'
                      }`}
                    >
                      {healthStatus?.supabaseConnected
                        ? `Connected (${healthStatus.supabaseDbLatencyMs ?? '—'}ms ping)`
                        : healthStatus?.supabaseConfigured
                        ? 'Configured / Ping Degraded'
                        : 'Not Configured'}
                    </span>
                  </div>
                  <div className="flex items-center justify-between p-2.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800">
                    <span className="text-slate-500">Supabase Auth Service</span>
                    <span
                      className={`font-semibold uppercase text-[11px] ${
                        healthStatus?.authServiceStatus === 'healthy'
                          ? 'text-emerald-600 dark:text-emerald-400'
                          : healthStatus?.authServiceStatus === 'degraded'
                          ? 'text-amber-500'
                          : 'text-slate-500'
                      }`}
                    >
                      {healthStatus?.authServiceStatus || 'unknown'}
                    </span>
                  </div>
                  <div className="flex items-center justify-between p-2.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800">
                    <span className="text-slate-500">Layer 1 Firewall &amp; Layer 2 IDS</span>
                    <span className="font-semibold">
                      <span className={securityConfig.firewall_enabled ? 'text-emerald-500' : 'text-red-500'}>
                        FW: {securityConfig.firewall_enabled ? 'ON' : 'OFF'}
                      </span>{' '}
                      &bull;{' '}
                      <span className={securityConfig.ids_enabled ? 'text-emerald-500' : 'text-amber-500'}>
                        IDS: {securityConfig.ids_enabled ? 'ON' : 'OFF'}
                      </span>
                    </span>
                  </div>
                  <div className="flex items-center justify-between p-2.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800">
                    <span className="text-slate-500">AI Intelligence Providers</span>
                    <span className="font-semibold">
                      {aiProviders.filter((p) => p.configured).length > 0
                        ? aiProviders
                            .filter((p) => p.configured)
                            .map((p) => p.provider.toUpperCase())
                            .join(' -> ')
                        : healthStatus?.groqConfigured
                        ? 'GROQ -> Rules'
                        : healthStatus?.geminiConfigured
                        ? 'GEMINI -> Rules'
                        : healthStatus?.openAiConfigured
                        ? 'OPENAI -> Rules'
                        : 'Unconfigured (Rules Only)'}
                    </span>
                  </div>
                  <div className="flex items-center justify-between p-2.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800">
                    <span className="text-slate-500">Last Event Collected</span>
                    <span className="font-mono text-[11px]">
                      {trafficSummary?.lastEventCollectedAt || healthStatus?.lastEventCollectedAt
                        ? new Date(
                            (trafficSummary?.lastEventCollectedAt || healthStatus?.lastEventCollectedAt)!
                          ).toLocaleTimeString()
                        : 'Awaiting traffic'}
                    </span>
                  </div>
                  <div className="flex items-center justify-between p-2.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800">
                    <span className="text-slate-500">Security Lockdown Mode</span>
                    <span
                      className={`font-bold ${
                        systemLockdown.emergency_lockdown
                          ? 'text-red-500'
                          : 'text-emerald-600 dark:text-emerald-400'
                      }`}
                    >
                      {systemLockdown.emergency_lockdown ? 'LOCKDOWN ACTIVE' : 'Normal Enforcing'}
                    </span>
                  </div>
                </div>
              </div>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
              <div className="rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-6">
                <h3 className="font-bold text-base mb-3">Recent Authentication Events</h3>
                {loginHistory.length === 0 ? (
                  <p className="text-xs text-slate-500">No authentication records logged yet.</p>
                ) : (
                  <div className="space-y-2 max-h-72 overflow-y-auto pr-1">
                    {loginHistory.slice(0, 20).map((entry) => (
                      <div
                        key={entry.id}
                        className="p-3 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-xs flex items-center justify-between gap-2"
                      >
                        <div>
                          <div className="font-semibold">
                            {entry.username ? `@${entry.username}` : entry.email}{' '}
                            <span className="font-mono text-[10px] text-slate-500">
                              ({entry.auth_method})
                            </span>
                          </div>
                          <div className="text-[11px] text-slate-500">
                            IP: {entry.ip_address || 'unknown'} &bull;{' '}
                            {new Date(entry.created_at).toLocaleString()}
                          </div>
                        </div>
                        <span
                          className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase ${
                            entry.success
                              ? 'bg-emerald-500/10 text-emerald-600 dark:text-emerald-400'
                              : 'bg-red-500/10 text-red-600 dark:text-red-400'
                          }`}
                        >
                          {entry.success ? 'Success' : 'Failed'}
                        </span>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              <div className="rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-6">
                <h3 className="font-bold text-base mb-3">Recent System Security Events</h3>
                {securityEvents.length === 0 ? (
                  <p className="text-xs text-slate-500">No security events logged yet.</p>
                ) : (
                  <div className="space-y-2 max-h-72 overflow-y-auto pr-1">
                    {securityEvents.slice(0, 20).map((ev) => (
                      <div
                        key={ev.id}
                        className="p-3 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-xs"
                      >
                        <div className="flex items-center justify-between mb-1">
                          <span className="font-mono font-semibold text-purple-600 dark:text-purple-400">
                            {ev.event_type}
                          </span>
                          <span className="text-[11px] text-slate-500">
                            {new Date(ev.created_at).toLocaleString()}
                          </span>
                        </div>
                        <p className="text-slate-600 dark:text-slate-300">{ev.details}</p>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>

            {/* Real-Time AI Provider Health & Application Error Logs */}
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
              <div className="rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-6 space-y-3">
                <div className="flex items-center justify-between">
                  <h3 className="font-bold text-base flex items-center gap-2">
                    <Bot className="w-4 h-4 text-purple-500" />
                    Multi-Provider AI Routing Health
                  </h3>
                  <button
                    type="button"
                    onClick={handleRefreshAiHealth}
                    disabled={actionBusy === 'refresh-ai-health'}
                    className="text-xs px-2.5 py-1 rounded-lg border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 inline-flex items-center gap-1"
                  >
                    <RefreshCw
                      className={`w-3 h-3 ${actionBusy === 'refresh-ai-health' ? 'animate-spin' : ''}`}
                    />
                    Probe
                  </button>
                </div>
                {aiProviders.length === 0 ? (
                  <p className="text-xs text-slate-500">Awaiting AI provider telemetry from gateway.</p>
                ) : (
                  <div className="space-y-2 text-xs">
                    {aiProviders.map((prov) => (
                      <div
                        key={prov.provider}
                        className="p-3 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 flex items-center justify-between gap-3"
                      >
                        <div>
                          <div className="font-semibold flex items-center gap-2">
                            <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-slate-200 dark:bg-slate-800">
                              #{prov.priorityOrder}
                            </span>
                            <span className="uppercase">{prov.provider}</span>
                            <span className="font-mono text-[11px] text-slate-500">{prov.model}</span>
                          </div>
                          <div className="text-[11px] text-slate-500 mt-0.5">
                            Requests: {prov.totalRequests} &bull; Failures: {prov.totalFailures}
                            {prov.lastLatencyMs !== null ? ` • ${prov.lastLatencyMs}ms` : ''}
                            {prov.lastErrorMessage ? ` • Last error: ${prov.lastErrorMessage}` : ''}
                          </div>
                        </div>
                        <span
                          className={`px-2 py-0.5 rounded-full text-[10px] font-bold uppercase shrink-0 ${
                            !prov.configured
                              ? 'bg-slate-200 dark:bg-slate-800 text-slate-500'
                              : prov.healthy
                              ? 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-400'
                              : 'bg-red-500/15 text-red-600 dark:text-red-400'
                          }`}
                        >
                          {!prov.configured ? 'Unconfigured' : prov.healthy ? 'Healthy' : 'Degraded'}
                        </span>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              <div className="rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-6 space-y-3">
                <div className="flex items-center justify-between">
                  <h3 className="font-bold text-base flex items-center gap-2">
                    <AlertTriangle className="w-4 h-4 text-amber-500" />
                    Real-Time Application &amp; System Errors
                  </h3>
                  <span className="text-[11px] font-mono text-slate-500">
                    1h Total: {errorSummary?.lastHourCount ?? recentErrors.length}
                  </span>
                </div>
                {recentErrors.length === 0 ? (
                  <p className="text-xs text-slate-500">
                    No runtime, database, AI provider, or storage errors captured since gateway start.
                  </p>
                ) : (
                  <div className="space-y-2 max-h-64 overflow-y-auto pr-1 text-xs">
                    {recentErrors.slice(0, 20).map((err) => (
                      <div
                        key={err.id}
                        className="p-3 rounded-xl bg-slate-50 dark:bg-slate-950 border border-red-500/20"
                      >
                        <div className="flex items-center justify-between gap-2 mb-1">
                          <span className="font-mono font-bold uppercase text-[10px] px-2 py-0.5 rounded bg-red-500/10 text-red-600 dark:text-red-400">
                            {err.source} &bull; {err.severity}
                          </span>
                          <span className="text-[11px] text-slate-400">
                            {new Date(err.created_at).toLocaleString()}
                          </span>
                        </div>
                        <div className="text-slate-700 dark:text-slate-200 break-words">{err.message}</div>
                        {err.endpoint && (
                          <div className="text-[11px] font-mono text-slate-500 mt-0.5">{err.endpoint}</div>
                        )}
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          </div>
        )}

        {activeTab === 'traffic' && (
          <div className="space-y-6">
            <div className="rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-6 space-y-5">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                <div>
                  <h3 className="font-bold text-base flex items-center gap-2">
                    <Network className="w-4 h-4 text-cyan-500" />
                    Real-Time Application &amp; Backend Traffic Monitor
                  </h3>
                  <p className="text-xs text-slate-500 mt-0.5">
                    Actual incoming HTTP/API requests and measurable outgoing backend service calls (Supabase DB, LLM providers, Resend email). Never fabricated.
                  </p>
                </div>
                <button
                  type="button"
                  disabled={actionBusy === 'refresh-traffic'}
                  onClick={handleRefreshTraffic}
                  className="px-3.5 py-2 rounded-xl border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 text-xs font-semibold inline-flex items-center gap-1.5 shrink-0"
                >
                  <RefreshCw
                    className={`w-3.5 h-3.5 ${actionBusy === 'refresh-traffic' ? 'animate-spin' : ''}`}
                  />
                  Refresh Traffic Snapshot
                </button>
              </div>

              <div className="grid grid-cols-2 md:grid-cols-5 gap-3 text-xs">
                <div className="p-3.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800">
                  <div className="text-slate-500">Incoming API Requests</div>
                  <div className="text-xl font-extrabold text-cyan-600 dark:text-cyan-400 mt-1">
                    {trafficSummary?.totalIncoming ?? 0}
                  </div>
                </div>
                <div className="p-3.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800">
                  <div className="text-slate-500">Outgoing Service Calls</div>
                  <div className="text-xl font-extrabold text-purple-600 dark:text-purple-400 mt-1">
                    {trafficSummary?.totalOutgoing ?? 0}
                  </div>
                </div>
                <div className="p-3.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800">
                  <div className="text-slate-500">Avg Latency</div>
                  <div className="text-xl font-extrabold mt-1">
                    {trafficSummary?.avgLatencyMs ?? 0} ms
                  </div>
                </div>
                <div className="p-3.5 rounded-xl bg-amber-500/10 border border-amber-500/25">
                  <div className="text-amber-700 dark:text-amber-300">Failed (4xx/5xx)</div>
                  <div className="text-xl font-extrabold text-amber-600 dark:text-amber-400 mt-1">
                    {trafficSummary?.failedRequests ?? 0}
                  </div>
                </div>
                <div className="p-3.5 rounded-xl bg-red-500/10 border border-red-500/25 col-span-2 md:col-span-1">
                  <div className="text-red-700 dark:text-red-300">Blocked / Throttled</div>
                  <div className="text-xl font-extrabold text-red-600 dark:text-red-400 mt-1">
                    {trafficSummary?.blockedOrThrottledRequests ?? 0}
                  </div>
                </div>
              </div>

              <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
                <div className="flex flex-wrap gap-1.5 text-xs">
                  {(['all', 'incoming', 'outgoing'] as const).map((dir) => (
                    <button
                      key={dir}
                      type="button"
                      onClick={() => setTrafficDirectionFilter(dir)}
                      className={`px-3 py-1.5 rounded-lg border font-medium capitalize ${
                        trafficDirectionFilter === dir
                          ? 'bg-purple-600 text-white border-purple-600'
                          : 'bg-slate-50 dark:bg-slate-950 border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-300'
                      }`}
                    >
                      {dir === 'all' ? 'All Directions' : dir}
                    </button>
                  ))}
                  {(['all', 'allowed', 'blocked', 'throttled', 'error'] as const).map((act) => (
                    <button
                      key={act}
                      type="button"
                      onClick={() => setTrafficActionFilter(act)}
                      className={`px-3 py-1.5 rounded-lg border font-medium capitalize ${
                        trafficActionFilter === act
                          ? 'bg-cyan-600 text-white border-cyan-600'
                          : 'bg-slate-50 dark:bg-slate-950 border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-300'
                      }`}
                    >
                      {act === 'all' ? 'All Outcomes' : act}
                    </button>
                  ))}
                </div>
                <div className="text-[11px] text-slate-500 font-mono">
                  {trafficSummary?.lastEventCollectedAt
                    ? `Last event: ${new Date(trafficSummary.lastEventCollectedAt).toLocaleString()}`
                    : 'No traffic collected since gateway start'}
                </div>
              </div>

              <div className="overflow-x-auto">
                {filteredTrafficLogs.length === 0 ? (
                  <div className="p-6 rounded-xl bg-slate-50 dark:bg-slate-950 border border-dashed border-slate-300 dark:border-slate-800 text-center text-xs text-slate-500">
                    No matching real-time API traffic events in buffer yet. Trigger login, vault, URL check, or AI requests to observe live telemetry.
                  </div>
                ) : (
                  <table className="w-full text-left border-collapse text-xs">
                    <thead>
                      <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500">
                        <th className="py-2 pr-3">Time</th>
                        <th className="py-2 pr-3">Dir</th>
                        <th className="py-2 pr-3">Method &amp; Endpoint</th>
                        <th className="py-2 pr-3">Target</th>
                        <th className="py-2 pr-3">Status</th>
                        <th className="py-2 pr-3">Latency</th>
                        <th className="py-2 pr-3">Source IP</th>
                        <th className="py-2 text-right">Action</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                      {filteredTrafficLogs.slice(0, 80).map((log) => (
                        <tr key={log.id} className="hover:bg-slate-50/70 dark:hover:bg-slate-950/60">
                          <td className="py-2 pr-3 whitespace-nowrap font-mono text-[11px] text-slate-500">
                            {new Date(log.created_at).toLocaleTimeString()}
                          </td>
                          <td className="py-2 pr-3 whitespace-nowrap">
                            <span
                              className={`inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-bold uppercase ${
                                log.direction === 'incoming'
                                  ? 'bg-cyan-500/10 text-cyan-600 dark:text-cyan-400'
                                  : 'bg-purple-500/10 text-purple-600 dark:text-purple-400'
                              }`}
                            >
                              {log.direction === 'incoming' ? (
                                <ArrowDownLeft className="w-3 h-3" />
                              ) : (
                                <ArrowUpRight className="w-3 h-3" />
                              )}
                              {log.direction === 'incoming' ? 'IN' : 'OUT'}
                            </span>
                          </td>
                          <td className="py-2 pr-3 font-mono max-w-xs truncate" title={log.endpoint}>
                            <span className="font-bold mr-1.5">{log.method}</span>
                            {log.endpoint}
                          </td>
                          <td className="py-2 pr-3 font-mono text-[11px] text-slate-500">
                            {log.service_target}
                          </td>
                          <td className="py-2 pr-3 font-mono font-bold">
                            <span
                              className={
                                log.status_code >= 500
                                  ? 'text-red-500'
                                  : log.status_code >= 400
                                  ? 'text-amber-500'
                                  : 'text-emerald-600 dark:text-emerald-400'
                              }
                            >
                              {log.status_code}
                            </span>
                          </td>
                          <td className="py-2 pr-3 font-mono whitespace-nowrap">{log.latency_ms} ms</td>
                          <td className="py-2 pr-3 font-mono text-[11px] text-slate-500">
                            {log.source_ip || 'internal'}
                          </td>
                          <td className="py-2 text-right">
                            <span
                              className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase ${
                                log.action === 'allowed'
                                  ? 'bg-emerald-500/10 text-emerald-600 dark:text-emerald-400'
                                  : log.action === 'throttled'
                                  ? 'bg-amber-500/10 text-amber-600 dark:text-amber-400'
                                  : 'bg-red-500/10 text-red-600 dark:text-red-400'
                              }`}
                            >
                              {log.action}
                            </span>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
              </div>
            </div>
          </div>
        )}

        {activeTab === 'approvals' && (
          <div className="rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-6">
            <h3 className="font-bold text-base mb-4">Registration Approval Queue</h3>
            {pendingRequests.length === 0 ? (
              <p className="text-xs text-slate-500">No pending registration requests.</p>
            ) : (
              <div className="space-y-3">
                {pendingRequests.map((req) => (
                  <div
                    key={req.id}
                    className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 p-4 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800"
                  >
                    <div>
                      <div className="flex items-center gap-2">
                        <span className="font-bold text-sm">@{req.username}</span>
                        <span className="text-xs font-mono px-2 py-0.5 rounded bg-amber-500/10 text-amber-600 dark:text-amber-400">
                          {req.request_code}
                        </span>
                      </div>
                      <div className="text-xs text-slate-500 mt-1">
                        {req.email} &bull; Requested {new Date(req.created_at).toLocaleString()}
                      </div>
                    </div>
                    <div className="flex items-center gap-2">
                      <button
                        type="button"
                        disabled={actionBusy === req.user_id}
                        onClick={() =>
                          handleUpdateUserStatus(
                            { id: req.user_id, username: req.username },
                            'approved',
                            req.id
                          )
                        }
                        className="px-3.5 py-2 rounded-xl bg-emerald-600 hover:bg-emerald-500 disabled:opacity-60 text-white text-xs font-semibold inline-flex items-center gap-1.5"
                      >
                        {actionBusy === req.user_id ? (
                          <Loader2 className="w-3.5 h-3.5 animate-spin" />
                        ) : (
                          <UserCheck className="w-3.5 h-3.5" />
                        )}
                        Approve
                      </button>
                      <button
                        type="button"
                        disabled={actionBusy === req.user_id}
                        onClick={() =>
                          handleUpdateUserStatus(
                            { id: req.user_id, username: req.username },
                            'rejected',
                            req.id
                          )
                        }
                        className="px-3.5 py-2 rounded-xl bg-red-600 hover:bg-red-500 disabled:opacity-60 text-white text-xs font-semibold inline-flex items-center gap-1.5"
                      >
                        <UserX className="w-3.5 h-3.5" />
                        Reject
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}

        {activeTab === 'users' && (
          <div className="rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-6 overflow-x-auto space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div>
                <h3 className="font-bold text-base">All Registered Accounts</h3>
                <p className="text-xs text-slate-500">
                  Full user lifecycle, role governance, soft deactivation &amp; permanent deletion. Private Vault and Album data remain strictly unreadable to administrators.
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <div className="relative w-full sm:w-60">
                  <Search className="w-4 h-4 text-slate-400 absolute left-3 top-2.5" />
                  <input
                    type="text"
                    value={userSearch}
                    onChange={(e) => setUserSearch(e.target.value)}
                    placeholder="Search username, email, role..."
                    className="w-full pl-9 pr-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-xs focus:outline-none focus:border-purple-500"
                  />
                </div>
                <button
                  type="button"
                  onClick={() => setCreateUserOpen(true)}
                  className="px-3.5 py-2 rounded-xl bg-purple-600 hover:bg-purple-500 text-white text-xs font-semibold inline-flex items-center gap-1.5 shrink-0"
                >
                  <UserPlus className="w-3.5 h-3.5" />
                  + Add Authorized User
                </button>
              </div>
            </div>

            <div className="flex flex-wrap gap-1.5 text-xs">
              {(
                [
                  { id: 'all', label: `All (${users.length})` },
                  {
                    id: 'pending',
                    label: `Pending (${users.filter((u) => !u.deleted_at && u.status === 'pending').length})`,
                  },
                  {
                    id: 'approved',
                    label: `Approved (${users.filter((u) => !u.deleted_at && u.status === 'approved').length})`,
                  },
                  {
                    id: 'restricted',
                    label: `Suspended / Revoked (${
                      users.filter(
                        (u) =>
                          !u.deleted_at &&
                          (u.status === 'suspended' || u.status === 'revoked' || u.status === 'rejected')
                      ).length
                    })`,
                  },
                  {
                    id: 'soft_deleted',
                    label: `Deactivated (${users.filter((u) => Boolean(u.deleted_at)).length})`,
                  },
                ] as const
              ).map((flt) => (
                <button
                  key={flt.id}
                  type="button"
                  onClick={() => setUserStatusFilter(flt.id)}
                  className={`px-3 py-1.5 rounded-lg border font-medium ${
                    userStatusFilter === flt.id
                      ? 'bg-purple-600 text-white border-purple-600'
                      : 'bg-slate-50 dark:bg-slate-950 border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-300'
                  }`}
                >
                  {flt.label}
                </button>
              ))}
            </div>

            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500">
                  <th className="py-2.5 pr-4">User</th>
                  <th className="py-2.5 pr-4">Role</th>
                  <th className="py-2.5 pr-4">Status</th>
                  <th className="py-2.5 pr-4">Hardening</th>
                  <th className="py-2.5 text-right">Governance Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                {filteredUsers.map((u) => {
                  const isSoftDeleted = Boolean(u.deleted_at);
                  return (
                    <tr key={u.id} className={isSoftDeleted ? 'opacity-70' : ''}>
                      <td className="py-3 pr-4">
                        <div className="font-semibold flex items-center gap-1.5">
                          @{u.username}
                          {isSoftDeleted && (
                            <span className="px-1.5 py-0.5 rounded bg-slate-200 dark:bg-slate-800 text-[10px] font-mono text-slate-500">
                              DEACTIVATED
                            </span>
                          )}
                        </div>
                        <div className="text-slate-500">{u.email}</div>
                      </td>
                      <td className="py-3 pr-4">
                        <span
                          className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase font-mono ${
                            u.role === 'admin'
                              ? 'bg-purple-500/15 text-purple-600 dark:text-purple-400'
                              : 'bg-slate-200 dark:bg-slate-800 text-slate-600 dark:text-slate-300'
                          }`}
                        >
                          {u.role}
                        </span>
                      </td>
                      <td className="py-3 pr-4">
                        <span
                          className={`px-2 py-0.5 rounded-full text-[10px] font-bold uppercase ${
                            u.status === 'approved' && !isSoftDeleted
                              ? 'bg-emerald-500/10 text-emerald-600 dark:text-emerald-400'
                              : u.status === 'pending'
                              ? 'bg-amber-500/10 text-amber-600 dark:text-amber-400'
                              : 'bg-red-500/10 text-red-600 dark:text-red-400'
                          }`}
                        >
                          {isSoftDeleted ? 'soft_deleted' : u.status}
                        </span>
                      </td>
                      <td className="py-3 pr-4 text-slate-500">
                        Passkey: {u.webauthn_enabled ? 'Yes' : 'No'} &bull; PIN:{' '}
                        {u.app_lock_enabled ? 'Yes' : 'No'}
                      </td>
                      <td className="py-3 text-right">
                        {u.id === adminProfile.id ? (
                          <span className="text-slate-400 italic">Current Admin</span>
                        ) : (
                          <div className="inline-flex flex-wrap justify-end items-center gap-1.5">
                            {isSoftDeleted ? (
                              <button
                                type="button"
                                disabled={actionBusy === `restore:${u.id}`}
                                onClick={() => handleRestoreSoftDeletedUser(u)}
                                className="px-2.5 py-1 rounded-lg bg-emerald-600 hover:bg-emerald-500 disabled:opacity-60 text-white font-semibold inline-flex items-center gap-1"
                              >
                                <RotateCw className="w-3 h-3" />
                                Restore
                              </button>
                            ) : (
                              <>
                                {u.status !== 'approved' && (
                                  <button
                                    type="button"
                                    disabled={actionBusy === u.id}
                                    onClick={() => handleUpdateUserStatus(u, 'approved')}
                                    className="px-2.5 py-1 rounded-lg bg-emerald-600 hover:bg-emerald-500 disabled:opacity-60 text-white font-semibold inline-flex items-center gap-1"
                                  >
                                    {actionBusy === u.id && <Loader2 className="w-3 h-3 animate-spin" />}
                                    {u.status === 'suspended' || u.status === 'revoked'
                                      ? 'Restore'
                                      : 'Approve'}
                                  </button>
                                )}
                                {u.status === 'pending' && (
                                  <button
                                    type="button"
                                    disabled={actionBusy === u.id}
                                    onClick={() => handleUpdateUserStatus(u, 'rejected')}
                                    className="px-2.5 py-1 rounded-lg bg-red-600 hover:bg-red-500 disabled:opacity-60 text-white font-semibold"
                                  >
                                    Reject
                                  </button>
                                )}
                                {u.status === 'approved' && (
                                  <>
                                    <button
                                      type="button"
                                      disabled={actionBusy === u.id}
                                      onClick={() => handleUpdateUserStatus(u, 'suspended')}
                                      className="px-2.5 py-1 rounded-lg bg-amber-600 hover:bg-amber-500 disabled:opacity-60 text-white font-semibold inline-flex items-center gap-1"
                                    >
                                      Suspend
                                    </button>
                                    <button
                                      type="button"
                                      disabled={actionBusy === u.id}
                                      onClick={() => handleUpdateUserStatus(u, 'revoked')}
                                      className="px-2.5 py-1 rounded-lg bg-red-600 hover:bg-red-500 disabled:opacity-60 text-white font-semibold inline-flex items-center gap-1"
                                    >
                                      <Ban className="w-3 h-3" />
                                      Revoke
                                    </button>
                                  </>
                                )}
                                <button
                                  type="button"
                                  disabled={actionBusy === `role:${u.id}`}
                                  onClick={() =>
                                    handleChangeUserRole(u, u.role === 'admin' ? 'user' : 'admin')
                                  }
                                  className="px-2.5 py-1 rounded-lg border border-purple-500/40 bg-purple-500/10 hover:bg-purple-500/20 text-purple-700 dark:text-purple-300 font-semibold inline-flex items-center gap-1"
                                  title={u.role === 'admin' ? 'Demote to User' : 'Promote to Admin'}
                                >
                                  <ArrowUpDown className="w-3 h-3" />
                                  {u.role === 'admin' ? 'Demote' : 'Make Admin'}
                                </button>
                                <button
                                  type="button"
                                  disabled={actionBusy === `soft:${u.id}`}
                                  onClick={() => handleSoftDeleteUser(u)}
                                  className="px-2.5 py-1 rounded-lg border border-slate-300 dark:border-slate-700 hover:bg-slate-200 dark:hover:bg-slate-800 text-slate-700 dark:text-slate-300 font-semibold"
                                >
                                  Deactivate
                                </button>
                              </>
                            )}
                            <button
                              type="button"
                              onClick={() => {
                                setPermDeleteConfirmText('');
                                setPermDeleteTarget(u);
                              }}
                              className="p-1.5 rounded-lg text-slate-400 hover:text-red-500 hover:bg-red-500/10"
                              title="Permanently Delete Account"
                            >
                              <Trash2 className="w-3.5 h-3.5" />
                            </button>
                          </div>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}

        {activeTab === 'threats' && (
          <div className="space-y-6">
            {/* Intelligent IDS Real-Time Correlation & Classification */}
            <div className="rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-6 space-y-5">
              <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
                <div>
                  <div className="flex flex-wrap items-center gap-2">
                    <h3 className="font-bold text-base">Intelligent IDS Threat Intelligence</h3>
                    <span
                      className={`px-2.5 py-0.5 rounded-full text-[10px] font-bold uppercase ${
                        securityConfig.ids_enabled
                          ? 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-400'
                          : 'bg-amber-500/15 text-amber-600 dark:text-amber-400'
                      }`}
                    >
                      IDS: {securityConfig.ids_enabled ? 'Enabled' : 'Paused'}
                    </span>
                    {idsAnalysis && (
                      <span
                        className={`px-2.5 py-0.5 rounded-full text-[10px] font-bold uppercase ${
                          idsAnalysis.threatLevel === 'critical'
                            ? 'bg-red-500/15 text-red-600 dark:text-red-400'
                            : idsAnalysis.threatLevel === 'high'
                            ? 'bg-orange-500/15 text-orange-600 dark:text-orange-400'
                            : idsAnalysis.threatLevel === 'elevated'
                            ? 'bg-amber-500/15 text-amber-600 dark:text-amber-400'
                            : 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-400'
                        }`}
                      >
                        Threat Level: {idsAnalysis.threatLevel}
                      </span>
                    )}
                  </div>
                  <p className="text-xs text-slate-500 mt-0.5">
                    3-tier classification (Normal Activity, Suspicious Activity, Confirmed Incident) backed strictly by real gateway telemetry
                  </p>
                </div>

                <div className="flex flex-wrap items-center gap-2 shrink-0">
                  <button
                    type="button"
                    disabled={actionBusy === 'save-firewall-config'}
                    onClick={() => handleSaveSecurityConfig({ ids_enabled: !securityConfig.ids_enabled })}
                    className={`px-3 py-2 rounded-xl border text-xs font-semibold inline-flex items-center gap-1.5 ${
                      securityConfig.ids_enabled
                        ? 'border-amber-500/40 bg-amber-500/10 text-amber-700 dark:text-amber-300'
                        : 'border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
                    }`}
                  >
                    {securityConfig.ids_enabled ? 'Pause IDS Monitoring' : 'Enable IDS Monitoring'}
                  </button>
                  <button
                    type="button"
                    disabled={actionBusy === 'ids-controlled-test'}
                    onClick={handleControlledIdsTest}
                    className="px-3 py-2 rounded-xl border border-cyan-500/40 bg-cyan-500/10 hover:bg-cyan-500/20 text-cyan-700 dark:text-cyan-300 text-xs font-semibold inline-flex items-center gap-1.5"
                    title="Triggers a labeled diagnostic self-test alert (is_test_event=true) to verify live IDS logging & SSE without fabricating threats"
                  >
                    {actionBusy === 'ids-controlled-test' ? (
                      <Loader2 className="w-3.5 h-3.5 animate-spin" />
                    ) : (
                      <FlaskConical className="w-3.5 h-3.5" />
                    )}
                    Controlled IDS Self-Test
                  </button>
                  <button
                    type="button"
                    disabled={analyzingIds}
                    onClick={handleRunIdsAnalysis}
                    className="px-3.5 py-2 rounded-xl bg-purple-600 hover:bg-purple-500 disabled:opacity-60 text-white text-xs font-semibold inline-flex items-center gap-1.5"
                  >
                    {analyzingIds ? (
                      <Loader2 className="w-3.5 h-3.5 animate-spin" />
                    ) : (
                      <Sparkles className="w-3.5 h-3.5" />
                    )}
                    {analyzingIds ? 'Analyzing...' : 'Run Intelligent IDS Analysis'}
                  </button>
                </div>
              </div>

              {idsAnalysis && (
                <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 text-xs">
                  <div className="p-3.5 rounded-xl bg-red-500/10 border border-red-500/25">
                    <div className="text-red-700 dark:text-red-300 font-medium">Confirmed Incidents</div>
                    <div className="text-xl font-extrabold text-red-600 dark:text-red-400 mt-1">
                      {idsAnalysis.confirmedThreatsCount}
                    </div>
                  </div>
                  <div className="p-3.5 rounded-xl bg-amber-500/10 border border-amber-500/25">
                    <div className="text-amber-700 dark:text-amber-300 font-medium">Suspicious Activity</div>
                    <div className="text-xl font-extrabold text-amber-600 dark:text-amber-400 mt-1">
                      {idsAnalysis.potentialThreatsCount}
                    </div>
                  </div>
                  <div className="p-3.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800">
                    <div className="text-slate-500 font-medium">Blocked Gateway Requests</div>
                    <div className="text-xl font-extrabold mt-1">{idsAnalysis.blockedRequestsCount}</div>
                  </div>
                  <div className="p-3.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800">
                    <div className="text-slate-500 font-medium">Failed Logins (24h)</div>
                    <div className="text-xl font-extrabold mt-1">{idsAnalysis.failedLoginsCount}</div>
                  </div>
                </div>
              )}

              {aiIdsReport && (
                <div className="p-4 rounded-xl bg-purple-500/10 border border-purple-500/30 space-y-2.5 text-xs">
                  <div className="flex items-center justify-between">
                    <span className="font-bold text-purple-700 dark:text-purple-300 flex items-center gap-1.5">
                      <Bot className="w-4 h-4" />
                      Intelligent IDS Executive Assessment
                    </span>
                    <span className="text-[11px] font-mono text-slate-500">
                      {aiIdsReport.modelUsed}
                    </span>
                  </div>
                  <p className="text-slate-700 dark:text-slate-200 leading-relaxed">
                    {aiIdsReport.summary}
                  </p>
                  {aiIdsReport.recommendations.length > 0 && (
                    <ul className="space-y-1 text-[11px] text-slate-600 dark:text-slate-300 list-disc pl-4">
                      {aiIdsReport.recommendations.map((rec) => (
                        <li key={rec}>{rec}</li>
                      ))}
                    </ul>
                  )}
                </div>
              )}

              {idsAnalysis && idsAnalysis.topSuspiciousIps.length > 0 && (
                <div>
                  <h4 className="text-xs font-bold mb-2">Top Active Source IPs (Real Gateway Telemetry)</h4>
                  <div className="space-y-2">
                    {idsAnalysis.topSuspiciousIps.map((ip) => (
                      <div
                        key={ip.ipAddress}
                        className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 p-3 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-xs"
                      >
                        <div>
                          <div className="flex items-center gap-2">
                            <span className="font-mono font-bold">{ip.ipAddress}</span>
                            <span className="uppercase px-2 py-0.5 rounded bg-slate-200 dark:bg-slate-800 text-[10px] font-semibold">
                              {ip.highestSeverity}
                            </span>
                            {ip.isCurrentlyBlocked && (
                              <span className="px-2 py-0.5 rounded bg-red-500/10 text-red-600 dark:text-red-400 text-[10px] font-bold">
                                BLOCKED
                              </span>
                            )}
                          </div>
                          <div className="text-[11px] text-slate-500 mt-0.5">
                            {ip.totalEvents} events &bull; {ip.openIdsAlerts} open IDS &bull;{' '}
                            {ip.blockedFirewallCount} firewall blocks &bull; {ip.failedLoginCount} failed logins &bull; Last seen{' '}
                            {new Date(ip.lastSeen).toLocaleString()}
                          </div>
                        </div>
                        {!ip.isCurrentlyBlocked && (
                          <button
                            type="button"
                            disabled={actionBusy === `block:${ip.ipAddress}`}
                            onClick={() => handleQuickBlockIp(ip.ipAddress)}
                            className="px-3 py-1.5 rounded-lg bg-red-600 hover:bg-red-500 disabled:opacity-60 text-white text-xs font-semibold inline-flex items-center gap-1 shrink-0"
                          >
                            {actionBusy === `block:${ip.ipAddress}` ? (
                              <Loader2 className="w-3.5 h-3.5 animate-spin" />
                            ) : (
                              <Ban className="w-3.5 h-3.5" />
                            )}
                            Block IP
                          </button>
                        )}
                      </div>
                    ))}
                  </div>
                </div>
              )}

              <div className="p-4 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-[11px] text-slate-600 dark:text-slate-400 space-y-2">
                <div className="flex items-center gap-2 font-bold text-slate-800 dark:text-slate-200">
                  <Info className="w-4 h-4 text-cyan-500 shrink-0" />
                  Monitoring Layer Boundary &amp; Honest Capabilities
                </div>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
                  <div>
                    <span className="font-semibold text-emerald-600 dark:text-emerald-400">Application &amp; Backend/API Levels:</span>{' '}
                    Live inspection of HTTP requests, SQLi/XSS/injection signatures, rate limits, auth failures, sessions, and outbound service latency.
                  </div>
                  <div>
                    <span className="font-semibold text-amber-600 dark:text-amber-400">Limited Device &amp; Unavailable Network Levels:</span>{' '}
                    Only browser user-agent &amp; session metadata are observable. Raw L2–L4 packet capture (PCAP), Wi-Fi/Bluetooth scans, and host OS process inspection are not accessible.
                  </div>
                </div>
              </div>
            </div>

            {/* System-Wide IDS Alerts List */}
            <div className="rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-6 space-y-4">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                <h3 className="font-bold text-base">System-Wide Intrusion Detection (IDS) Alerts</h3>
                <div className="flex flex-wrap gap-1.5 text-xs">
                  {(
                    [
                      { id: 'all', label: `All (${idsAlerts.length})` },
                      { id: 'open', label: `Open Incidents (${openAlerts.length})` },
                      { id: 'confirmed_incident', label: 'Confirmed Incidents' },
                      { id: 'suspicious_activity', label: 'Suspicious Activity' },
                      { id: 'test', label: 'Controlled Tests' },
                    ] as const
                  ).map((flt) => (
                    <button
                      key={flt.id}
                      type="button"
                      onClick={() => setIdsAlertFilter(flt.id)}
                      className={`px-2.5 py-1 rounded-lg border font-medium ${
                        idsAlertFilter === flt.id
                          ? 'bg-purple-600 text-white border-purple-600'
                          : 'bg-slate-50 dark:bg-slate-950 border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-300'
                      }`}
                    >
                      {flt.label}
                    </button>
                  ))}
                </div>
              </div>

              {filteredIdsAlerts.length === 0 ? (
                <p className="text-xs text-slate-500">No matching IDS alerts recorded.</p>
              ) : (
                <div className="space-y-3">
                  {filteredIdsAlerts.map((alert) => {
                    const tier = getThreeTierStatus(alert);
                    const isTest = alert.metadata?.is_test_event === true;
                    const category =
                      alert.category ||
                      (typeof alert.metadata?.category === 'string' ? alert.metadata.category : null) ||
                      'Gateway Security Telemetry';
                    const requestRef =
                      alert.request_ref ||
                      (typeof alert.metadata?.request_ref === 'string' ? alert.metadata.request_ref : null);
                    const recommendedResponse =
                      alert.recommended_response ||
                      (typeof alert.metadata?.recommended_response === 'string'
                        ? alert.metadata.recommended_response
                        : null);

                    return (
                      <div
                        key={alert.id}
                        className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 p-4 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-xs"
                      >
                        <div className="space-y-1.5">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="font-bold">{alert.alert_type}</span>
                            <span className="px-2 py-0.5 rounded bg-slate-200 dark:bg-slate-800 text-slate-700 dark:text-slate-300 text-[10px] font-medium">
                              {category}
                            </span>
                            <span className="uppercase px-2 py-0.5 rounded bg-red-500/10 text-red-600 dark:text-red-400 font-semibold text-[10px]">
                              {alert.severity}
                            </span>
                            <span
                              className={`uppercase px-2 py-0.5 rounded font-semibold text-[10px] ${
                                tier === 'confirmed_incident'
                                  ? 'bg-red-500/15 text-red-700 dark:text-red-300'
                                  : tier === 'suspicious_activity'
                                  ? 'bg-amber-500/15 text-amber-700 dark:text-amber-300'
                                  : 'bg-cyan-500/15 text-cyan-700 dark:text-cyan-300'
                              }`}
                            >
                              {tier === 'confirmed_incident'
                                ? 'Confirmed Incident'
                                : tier === 'suspicious_activity'
                                ? 'Suspicious Activity'
                                : 'Normal Activity'}
                            </span>
                            {isTest && (
                              <span className="uppercase px-2 py-0.5 rounded bg-cyan-500/15 text-cyan-600 dark:text-cyan-400 font-bold text-[10px]">
                                DIAGNOSTIC TEST
                              </span>
                            )}
                            <span
                              className={`uppercase px-2 py-0.5 rounded font-semibold text-[10px] ${
                                alert.resolved
                                  ? 'bg-emerald-500/10 text-emerald-600 dark:text-emerald-400'
                                  : 'bg-slate-200 dark:bg-slate-800 text-slate-600 dark:text-slate-300'
                              }`}
                            >
                              {alert.resolved ? 'Resolved' : 'Open'}
                            </span>
                          </div>
                          <p className="text-slate-600 dark:text-slate-300">{alert.description}</p>
                          <div className="text-[11px] text-slate-500 flex flex-wrap gap-x-3 gap-y-0.5">
                            <span className="font-mono">ID: {alert.id.slice(0, 8)}</span>
                            <span>Source IP: {alert.source_ip || 'unknown'}</span>
                            {requestRef && <span className="font-mono">Ref: {requestRef}</span>}
                            <span>{new Date(alert.created_at).toLocaleString()}</span>
                          </div>
                          {recommendedResponse && (
                            <div className="text-[11px] text-purple-600 dark:text-purple-400">
                              Recommended Response: {recommendedResponse}
                            </div>
                          )}
                        </div>
                        <div className="flex flex-wrap items-center gap-2 shrink-0">
                          {alert.source_ip &&
                            alert.source_ip !== 'unknown' &&
                            !isTest &&
                            !activeBlockedIpSet.has(alert.source_ip) && (
                              <button
                                type="button"
                                disabled={actionBusy === `block:${alert.source_ip}`}
                                onClick={() =>
                                  handleQuickBlockIp(alert.source_ip!, `Blocked from IDS alert ${alert.alert_type}`)
                                }
                                className="px-3 py-1.5 rounded-lg bg-red-600 hover:bg-red-500 disabled:opacity-60 text-white font-semibold inline-flex items-center gap-1"
                              >
                                <Ban className="w-3.5 h-3.5" />
                                Block IP
                              </button>
                            )}
                          {!alert.resolved && (
                            <button
                              type="button"
                              disabled={actionBusy === alert.id}
                              onClick={() => handleResolveAlert(alert.id)}
                              className="px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 disabled:opacity-60 text-white font-semibold inline-flex items-center gap-1.5"
                            >
                              {actionBusy === alert.id ? (
                                <Loader2 className="w-3.5 h-3.5 animate-spin" />
                              ) : (
                                <CheckCircle2 className="w-3.5 h-3.5" />
                              )}
                              Mark Resolved
                            </button>
                          )}
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          </div>
        )}

        {activeTab === 'firewall' && (
          <div className="space-y-6">
            {/* Active Firewall Rule Switches & Dynamic Rate Limits */}
            <div className="rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-6 space-y-5">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                <div>
                  <h3 className="font-bold text-base flex items-center gap-2">
                    <Sliders className="w-4 h-4 text-purple-500" />
                    Layer 1 Active Firewall &amp; Rate-Limit Enforcement
                  </h3>
                  <p className="text-xs text-slate-500 mt-0.5">
                    Configure real gateway protection rules enforced on incoming HTTP requests. Emergency Lockdown always takes precedence.
                  </p>
                </div>
                <button
                  type="button"
                  disabled={actionBusy === 'save-firewall-config'}
                  onClick={() => handleSaveSecurityConfig()}
                  className="px-4 py-2 rounded-xl bg-purple-600 hover:bg-purple-500 disabled:opacity-60 text-white text-xs font-semibold inline-flex items-center gap-1.5 shrink-0"
                >
                  {actionBusy === 'save-firewall-config' && (
                    <Loader2 className="w-3.5 h-3.5 animate-spin" />
                  )}
                  Save Firewall &amp; Rate-Limit Policy
                </button>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
                <label className="flex items-center justify-between p-4 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 cursor-pointer">
                  <div>
                    <div className="font-bold">Master Gateway Firewall</div>
                    <div className="text-slate-500 text-[11px]">
                      Enforces payload signature inspection, scanner blocking, and IP blocklist
                    </div>
                  </div>
                  <input
                    type="checkbox"
                    checked={securityConfig.firewall_enabled}
                    onChange={(e) =>
                      setSecurityConfig((prev) => ({ ...prev, firewall_enabled: e.target.checked }))
                    }
                    className="h-4 w-4 accent-purple-600"
                  />
                </label>

                <label className="flex items-center justify-between p-4 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 cursor-pointer">
                  <div>
                    <div className="font-bold">Intelligent IDS Correlation</div>
                    <div className="text-slate-500 text-[11px]">
                      Logs &amp; classifies attack alerts, credential stuffing bursts, and anomalies
                    </div>
                  </div>
                  <input
                    type="checkbox"
                    checked={securityConfig.ids_enabled}
                    onChange={(e) =>
                      setSecurityConfig((prev) => ({ ...prev, ids_enabled: e.target.checked }))
                    }
                    className="h-4 w-4 accent-purple-600"
                  />
                </label>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 text-xs">
                {(
                  [
                    { key: 'sqli', label: 'SQL Injection (SQLi)', desc: 'UNION/SELECT/boolean probe detection' },
                    { key: 'xss', label: 'Cross-Site Scripting (XSS)', desc: 'Script tags & DOM event payloads' },
                    { key: 'path_traversal', label: 'Path Traversal (LFI)', desc: '../ and /etc/passwd traversal guards' },
                    { key: 'command_injection', label: 'Command Injection', desc: 'Shell pipe & subshell metacharacters' },
                    { key: 'null_byte', label: 'Null Byte / CRLF', desc: 'Null byte & header injection blocking' },
                    { key: 'scanner_block', label: 'Automated Scanner UA', desc: 'Block sqlmap, nikto, nuclei, nmap' },
                    { key: 'rate_limiting', label: 'Dynamic Rate Limiting', desc: 'Per-IP sliding window throttling' },
                  ] as Array<{ key: keyof FirewallRulesConfig; label: string; desc: string }>
                ).map((rule) => (
                  <label
                    key={rule.key}
                    className="flex items-start justify-between gap-2 p-3 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 cursor-pointer"
                  >
                    <div>
                      <div className="font-semibold">{rule.label}</div>
                      <div className="text-[11px] text-slate-500 mt-0.5">{rule.desc}</div>
                    </div>
                    <input
                      type="checkbox"
                      checked={securityConfig.firewall_rules[rule.key]}
                      onChange={(e) =>
                        setSecurityConfig((prev) => ({
                          ...prev,
                          firewall_rules: {
                            ...prev.firewall_rules,
                            [rule.key]: e.target.checked,
                          },
                        }))
                      }
                      className="h-4 w-4 mt-0.5 accent-purple-600"
                    />
                  </label>
                ))}
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 text-xs">
                <div>
                  <label className="block font-medium text-slate-600 dark:text-slate-300 mb-1">
                    General API Rate Limit (requests / minute / IP)
                  </label>
                  <input
                    type="number"
                    min={10}
                    max={1000}
                    value={securityConfig.rate_limit_general}
                    onChange={(e) =>
                      setSecurityConfig((prev) => ({
                        ...prev,
                        rate_limit_general: Number(e.target.value) || 120,
                      }))
                    }
                    className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 font-mono"
                  />
                </div>
                <div>
                  <label className="block font-medium text-slate-600 dark:text-slate-300 mb-1">
                    Sensitive Auth &amp; Admin Rate Limit (requests / minute / IP)
                  </label>
                  <input
                    type="number"
                    min={3}
                    max={300}
                    value={securityConfig.rate_limit_sensitive}
                    onChange={(e) =>
                      setSecurityConfig((prev) => ({
                        ...prev,
                        rate_limit_sensitive: Number(e.target.value) || 25,
                      }))
                    }
                    className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 font-mono"
                  />
                </div>
              </div>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
              <div className="lg:col-span-5 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-6">
                <h3 className="font-bold text-base mb-4">Active IP Blocklist</h3>
                <form onSubmit={handleAddBlockedIp} className="space-y-3 mb-5">
                  <input
                    type="text"
                    required
                    value={newBlockIp}
                    onChange={(e) => setNewBlockIp(e.target.value)}
                    placeholder="IPv4 or IPv6 address (e.g. 203.0.113.42)"
                    className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-xs font-mono"
                  />
                  <input
                    type="text"
                    value={newBlockReason}
                    onChange={(e) => setNewBlockReason(e.target.value)}
                    placeholder="Reason for blocking"
                    className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-xs"
                  />
                  <button
                    type="submit"
                    disabled={actionBusy === 'block-ip'}
                    className="w-full py-2 rounded-xl bg-red-600 hover:bg-red-500 disabled:opacity-60 text-white text-xs font-semibold inline-flex items-center justify-center gap-1.5"
                  >
                    <Plus className="w-3.5 h-3.5" />
                    Block IP Address
                  </button>
                </form>

                <div className="space-y-2">
                  {blockedIps.filter((b) => b.is_active).length === 0 ? (
                    <p className="text-xs text-slate-500">No IPs currently blocked.</p>
                  ) : (
                    blockedIps
                      .filter((b) => b.is_active)
                      .map((b) => (
                        <div
                          key={b.id}
                          className="flex items-center justify-between p-3 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-xs"
                        >
                          <div>
                            <div className="font-mono font-bold">{b.ip_address}</div>
                            <div className="text-[11px] text-slate-500">{b.reason}</div>
                          </div>
                          <button
                            type="button"
                            disabled={actionBusy === b.ip_address}
                            onClick={() => handleUnblockIp(b.ip_address)}
                            className="p-1.5 rounded-lg text-slate-500 hover:text-emerald-500 disabled:opacity-50"
                            title="Unblock IP"
                          >
                            {actionBusy === b.ip_address ? (
                              <Loader2 className="w-4 h-4 animate-spin" />
                            ) : (
                              <Trash2 className="w-4 h-4" />
                            )}
                          </button>
                        </div>
                      ))
                  )}
                </div>
              </div>

              <div className="lg:col-span-7 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-6">
                <h3 className="font-bold text-base mb-4">Recent Firewall Interceptions &amp; Probes</h3>
                <div className="space-y-2.5 max-h-96 overflow-y-auto pr-1">
                  {firewallEvents.length === 0 ? (
                    <p className="text-xs text-slate-500">No firewall telemetry logged yet.</p>
                  ) : (
                    firewallEvents.map((fw) => (
                      <div
                        key={fw.id}
                        className="p-3 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-xs"
                      >
                        <div className="flex items-center justify-between mb-1">
                          <span className="font-mono font-semibold">{fw.rule_triggered}</span>
                          <span
                            className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase ${
                              fw.action === 'allowed'
                                ? 'bg-emerald-500/10 text-emerald-600 dark:text-emerald-400'
                                : 'bg-red-500/10 text-red-600 dark:text-red-400'
                            }`}
                          >
                            {fw.action}
                          </span>
                        </div>
                        <div className="text-[11px] text-slate-500">
                          {fw.method} {fw.endpoint} &bull; IP: {fw.source_ip} &bull;{' '}
                          {new Date(fw.created_at).toLocaleString()}
                        </div>
                      </div>
                    ))
                  )}
                </div>
              </div>
            </div>
          </div>
        )}

        {activeTab === 'ai' && (
          <div className="space-y-6">
            {/* 1. Multi-Provider AI Health Status + Run AI Intelligent Trigger */}
            <div className="rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-6 space-y-5">
              <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
                <div>
                  <h3 className="font-bold text-base flex items-center gap-2">
                    <Sparkles className="w-5 h-5 text-purple-500" />
                    Run AI Intelligent &mdash; Complete 15-Section System Audit
                  </h3>
                  <p className="text-xs text-slate-500 mt-0.5">
                    Deep multi-provider LLM inspection across authentication, firewall, IDS, traffic, database, error logs, AI health, and isolation boundaries. Zero fabricated findings &amp; spoken voice summary included.
                  </p>
                </div>
                <div className="flex flex-wrap items-center gap-2 shrink-0">
                  <select
                    value={intelligentWindowHours}
                    onChange={(e) => setIntelligentWindowHours(Number(e.target.value) || 24)}
                    className="px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-xs font-medium"
                  >
                    <option value={6}>Last 6 Hours</option>
                    <option value={24}>Last 24 Hours</option>
                    <option value={72}>Last 72 Hours</option>
                    <option value={168}>Last 7 Days</option>
                  </select>
                  <button
                    type="button"
                    disabled={actionBusy === 'refresh-ai-health'}
                    onClick={handleRefreshAiHealth}
                    className="px-3 py-2 rounded-xl border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 text-xs font-medium inline-flex items-center gap-1.5"
                  >
                    <RefreshCw
                      className={`w-3.5 h-3.5 ${actionBusy === 'refresh-ai-health' ? 'animate-spin' : ''}`}
                    />
                    AI Health
                  </button>
                  <button
                    type="button"
                    disabled={runningIntelligent}
                    onClick={handleRunIntelligentAnalysis}
                    className="px-4 py-2 rounded-xl bg-purple-600 hover:bg-purple-500 disabled:opacity-60 text-white text-xs font-semibold inline-flex items-center gap-2"
                  >
                    {runningIntelligent ? (
                      <Loader2 className="w-4 h-4 animate-spin" />
                    ) : (
                      <Sparkles className="w-4 h-4" />
                    )}
                    {runningIntelligent ? 'Running 15-Section Audit...' : 'Run AI Intelligent'}
                  </button>
                </div>
              </div>

              {/* Provider Badges */}
              <div className="flex flex-wrap gap-2 text-xs">
                {aiProviders.map((prov) => (
                  <div
                    key={prov.provider}
                    className={`px-3 py-1.5 rounded-xl border inline-flex items-center gap-2 ${
                      !prov.configured
                        ? 'bg-slate-50 dark:bg-slate-950 border-slate-200 dark:border-slate-800 text-slate-500'
                        : prov.healthy
                        ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-700 dark:text-emerald-300'
                        : 'bg-red-500/10 border-red-500/30 text-red-700 dark:text-red-300'
                    }`}
                  >
                    <span className="font-mono font-bold uppercase">
                      #{prov.priorityOrder} {prov.provider}
                    </span>
                    <span className="text-[11px] opacity-80">{prov.model}</span>
                    <span className="text-[10px] font-bold uppercase">
                      {!prov.configured ? 'UNSET' : prov.healthy ? 'READY' : 'ERROR'}
                    </span>
                  </div>
                ))}
              </div>

              {/* 15-Section Intelligent Report Output */}
              {intelligentReport && (
                <div className="space-y-5 pt-2 border-t border-slate-200 dark:border-slate-800">
                  {!intelligentReport.aiAvailable && (
                    <div className="p-3.5 rounded-xl bg-amber-500/10 border border-amber-500/30 text-amber-800 dark:text-amber-200 text-xs flex items-start gap-2.5">
                      <AlertTriangle className="w-4 h-4 text-amber-500 shrink-0 mt-0.5" />
                      <div>
                        <strong>AI Generative Engine Unavailable:</strong>{' '}
                        {intelligentReport.aiError || 'Configured AI providers failed.'} Displaying verified deterministic telemetry only.
                      </div>
                    </div>
                  )}

                  {/* Executive Summary + Voice Controls */}
                  <div className="p-5 rounded-2xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 space-y-3">
                    <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                      <div className="flex flex-wrap items-center gap-2">
                        <span
                          className={`px-2.5 py-0.5 rounded-full text-[11px] font-bold uppercase ${
                            intelligentReport.overallStatus === 'critical'
                              ? 'bg-red-500/15 text-red-600 dark:text-red-400'
                              : intelligentReport.overallStatus === 'high_risk'
                              ? 'bg-orange-500/15 text-orange-600 dark:text-orange-400'
                              : intelligentReport.overallStatus === 'elevated'
                              ? 'bg-amber-500/15 text-amber-600 dark:text-amber-400'
                              : 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-400'
                          }`}
                        >
                          Overall: {intelligentReport.overallStatus.replace(/_/g, ' ')}
                        </span>
                        <span className="text-[11px] font-mono text-slate-500">
                          {intelligentReport.engineMode.toUpperCase()} ({intelligentReport.modelUsed}) &bull;{' '}
                          {new Date(intelligentReport.generatedAt).toLocaleString()}
                        </span>
                      </div>

                      {/* Voice Report Controls */}
                      <div className="flex flex-wrap items-center gap-1.5 text-xs">
                        {!speechSupported ? (
                          <span className="text-[11px] text-slate-400">
                            Voice synthesis unsupported in this browser
                          </span>
                        ) : (
                          <>
                            <button
                              type="button"
                              onClick={() => handleSpeakReport('executive')}
                              className="px-2.5 py-1.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white font-semibold inline-flex items-center gap-1"
                            >
                              <Volume2 className="w-3.5 h-3.5" />
                              Listen Summary
                            </button>
                            <button
                              type="button"
                              onClick={() => handleSpeakReport('full')}
                              className="px-2.5 py-1.5 rounded-lg border border-cyan-500/40 bg-cyan-500/10 text-cyan-700 dark:text-cyan-300 font-semibold inline-flex items-center gap-1"
                            >
                              <Volume2 className="w-3.5 h-3.5" />
                              Full 15-Section Voice
                            </button>
                            {speechState !== 'idle' && (
                              <>
                                <button
                                  type="button"
                                  onClick={handlePauseResumeSpeech}
                                  className="px-2.5 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 font-medium inline-flex items-center gap-1"
                                >
                                  {speechState === 'speaking' ? (
                                    <>
                                      <Pause className="w-3.5 h-3.5" />
                                      Pause
                                    </>
                                  ) : (
                                    <>
                                      <Play className="w-3.5 h-3.5" />
                                      Resume
                                    </>
                                  )}
                                </button>
                                <button
                                  type="button"
                                  onClick={() => handleSpeakReport(speechMode)}
                                  className="px-2.5 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 font-medium inline-flex items-center gap-1"
                                  title="Replay voice report"
                                >
                                  <RotateCcw className="w-3.5 h-3.5" />
                                </button>
                                <button
                                  type="button"
                                  onClick={handleStopSpeech}
                                  className="px-2.5 py-1.5 rounded-lg bg-red-600 hover:bg-red-500 text-white font-medium inline-flex items-center gap-1"
                                  title="Stop playback"
                                >
                                  <Square className="w-3.5 h-3.5" />
                                  Stop
                                </button>
                              </>
                            )}
                          </>
                        )}
                      </div>
                    </div>

                    <p className="text-xs text-slate-700 dark:text-slate-200 leading-relaxed">
                      {intelligentReport.executiveSummary}
                    </p>
                  </div>

                  {/* Findings Filter + Grid */}
                  <div className="space-y-3">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <h4 className="font-bold text-sm">
                        Verified Security Findings ({intelligentReport.findings.length})
                      </h4>
                      <div className="flex flex-wrap gap-1.5 text-[11px]">
                        {(['all', 'critical', 'high', 'medium', 'low', 'informational'] as const).map(
                          (sev) => (
                            <button
                              key={sev}
                              type="button"
                              onClick={() => setFindingSeverityFilter(sev)}
                              className={`px-2.5 py-1 rounded-lg border font-medium capitalize ${
                                findingSeverityFilter === sev
                                  ? 'bg-purple-600 text-white border-purple-600'
                                  : 'bg-slate-50 dark:bg-slate-950 border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-300'
                              }`}
                            >
                              {sev}
                            </button>
                          )
                        )}
                      </div>
                    </div>

                    <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
                      {intelligentReport.findings
                        .filter(
                          (f) => findingSeverityFilter === 'all' || f.severity === findingSeverityFilter
                        )
                        .map((f) => (
                          <div
                            key={f.id}
                            className="p-3.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 space-y-1.5"
                          >
                            <div className="flex items-center justify-between gap-2">
                              <span className="font-bold">{f.title}</span>
                              <span
                                className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase ${
                                  f.severity === 'critical'
                                    ? 'bg-red-500/15 text-red-600 dark:text-red-400'
                                    : f.severity === 'high'
                                    ? 'bg-orange-500/15 text-orange-600 dark:text-orange-400'
                                    : f.severity === 'medium'
                                    ? 'bg-amber-500/15 text-amber-600 dark:text-amber-400'
                                    : 'bg-slate-200 dark:bg-slate-800 text-slate-600 dark:text-slate-300'
                                }`}
                              >
                                {f.severity}
                              </span>
                            </div>
                            <div className="text-[11px] text-slate-500">
                              Component: {f.affectedComponent} &bull; Confidence: {f.confidence}
                            </div>
                            <p className="text-slate-600 dark:text-slate-300">{f.evidence}</p>
                            <p className="text-[11px] text-purple-600 dark:text-purple-400">
                              Recommendation: {f.recommendation}
                            </p>
                          </div>
                        ))}
                    </div>
                  </div>

                  {/* All 15 Structured Audit Sections */}
                  <div className="space-y-3">
                    <h4 className="font-bold text-sm">15-Section Deep Inspection Matrix</h4>
                    <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3 text-xs">
                      {intelligentReport.sections.map((sec) => (
                        <div
                          key={sec.id}
                          className="p-3.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 space-y-2"
                        >
                          <div className="flex items-start justify-between gap-2">
                            <span className="font-bold">
                              {sec.id}. {sec.title}
                            </span>
                            <span
                              className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase shrink-0 ${
                                sec.status === 'critical'
                                  ? 'bg-red-500/15 text-red-600 dark:text-red-400'
                                  : sec.status === 'attention'
                                  ? 'bg-amber-500/15 text-amber-600 dark:text-amber-400'
                                  : sec.status === 'unavailable'
                                  ? 'bg-slate-200 dark:bg-slate-800 text-slate-500'
                                  : 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-400'
                              }`}
                            >
                              {sec.status}
                            </span>
                          </div>
                          <p className="text-slate-600 dark:text-slate-300 leading-relaxed">{sec.summary}</p>
                          {sec.details && sec.details.length > 0 && (
                            <ul className="space-y-0.5 text-[11px] text-slate-500 list-disc pl-4">
                              {sec.details.slice(0, 4).map((d, i) => (
                                <li key={i}>{d}</li>
                              ))}
                            </ul>
                          )}
                        </div>
                      ))}
                    </div>
                  </div>
                </div>
              )}
            </div>

            {/* 2. AI Action Proposals — Explicit Admin Confirmation Gate */}
            <div className="rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-6 space-y-4">
              <div className="flex items-center justify-between gap-3">
                <div>
                  <h3 className="font-bold text-base flex items-center gap-2">
                    <ShieldAlert className="w-4 h-4 text-amber-500" />
                    AI Action Proposals (Explicit Admin Confirmation Gate)
                  </h3>
                  <p className="text-xs text-slate-500 mt-0.5">
                    AI suggestions never execute automatically. Review target, purpose, and impact before authorizing execution.
                  </p>
                </div>
                <span className="text-xs font-mono px-2.5 py-1 rounded-full bg-amber-500/10 text-amber-600 dark:text-amber-400">
                  {aiProposals.filter((p) => p.status === 'pending').length} Pending
                </span>
              </div>

              {aiProposals.length === 0 ? (
                <p className="text-xs text-slate-500">
                  No AI action proposals queued yet. Ask the AI Analyst or run &ldquo;Run AI Intelligent&rdquo; when remediation is warranted.
                </p>
              ) : (
                <div className="space-y-2.5 text-xs">
                  {aiProposals.slice(0, 20).map((prop) => (
                    <div
                      key={prop.id}
                      className="p-4 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 flex flex-col lg:flex-row lg:items-center justify-between gap-3"
                    >
                      <div className="space-y-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-mono font-bold text-purple-600 dark:text-purple-400">
                            {prop.action_type}
                          </span>
                          <span className="font-semibold">{prop.target_label}</span>
                          <span
                            className={`px-2 py-0.5 rounded-full text-[10px] font-bold uppercase ${
                              prop.status === 'pending'
                                ? 'bg-amber-500/15 text-amber-600 dark:text-amber-400'
                                : prop.status === 'executed'
                                ? 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-400'
                                : 'bg-slate-200 dark:bg-slate-800 text-slate-500'
                            }`}
                          >
                            {prop.status}
                          </span>
                        </div>
                        <p className="text-slate-600 dark:text-slate-300">
                          <strong>Purpose:</strong> {prop.purpose} &bull; <strong>Impact:</strong>{' '}
                          {prop.impact_summary}
                        </p>
                        {prop.execution_result && (
                          <div className="text-[11px] font-mono text-slate-500">
                            Outcome: {prop.execution_result}
                          </div>
                        )}
                      </div>

                      {prop.status === 'pending' && (
                        <div className="flex items-center gap-2 shrink-0">
                          <button
                            type="button"
                            disabled={actionBusy === `prop:${prop.id}`}
                            onClick={() => setConfirmProposalTarget(prop)}
                            className="px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white font-semibold inline-flex items-center gap-1"
                          >
                            <Check className="w-3.5 h-3.5" />
                            Review &amp; Approve
                          </button>
                          <button
                            type="button"
                            disabled={actionBusy === `prop:${prop.id}`}
                            onClick={() => handleRejectProposal(prop)}
                            className="px-3 py-1.5 rounded-lg border border-red-500/40 text-red-600 dark:text-red-400 hover:bg-red-500/10 font-semibold inline-flex items-center gap-1"
                          >
                            <XCircle className="w-3.5 h-3.5" />
                            Reject
                          </button>
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </div>

            {/* 3. Multi-Turn Admin-Only AI Security Analyst Chat */}
            <div className="rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 overflow-hidden flex flex-col h-[520px]">
              <div className="p-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
                <div className="flex items-center gap-3">
                  <div className="p-2 rounded-xl bg-purple-500/10 border border-purple-500/30">
                    <Bot className="w-5 h-5 text-purple-600 dark:text-purple-400" />
                  </div>
                  <div>
                    <h3 className="font-bold text-sm">Admin-Only AI Security Analyst</h3>
                    <p className="text-[11px] text-slate-500">
                      Multi-turn telemetry reasoning across Groq / Gemini / OpenAI &bull; Zero private Vault/Album access
                    </p>
                  </div>
                </div>
              </div>

              <div className="flex-1 overflow-y-auto p-4 space-y-3 bg-slate-50/50 dark:bg-slate-950/40">
                {aiMessages.map((msg) => (
                  <div
                    key={msg.id}
                    className={`flex ${msg.role === 'user' ? 'justify-end' : 'justify-start'}`}
                  >
                    <div
                      className={`max-w-[85%] rounded-2xl px-4 py-3 text-xs leading-relaxed whitespace-pre-wrap ${
                        msg.role === 'user'
                          ? 'bg-purple-600 text-white rounded-br-sm'
                          : 'bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-bl-sm'
                      }`}
                    >
                      {msg.aiAvailable === false && (
                        <div className="mb-2 px-2.5 py-1.5 rounded-lg bg-amber-500/10 border border-amber-500/30 text-amber-700 dark:text-amber-300 text-[11px]">
                          AI Unavailable: {msg.aiError || 'Factual telemetry baseline displayed'}
                        </div>
                      )}
                      {msg.content}
                      {msg.proposedActions && msg.proposedActions.length > 0 && (
                        <div className="mt-2 pt-2 border-t border-slate-200 dark:border-slate-800 text-[11px] text-amber-600 dark:text-amber-400 font-semibold">
                          Queued {msg.proposedActions.length} action proposal(s) above for your explicit approval.
                        </div>
                      )}
                      <div className="mt-1.5 text-[10px] opacity-70">
                        {msg.timestamp}
                        {msg.engine ? ` • ${msg.engine}` : ''}
                      </div>
                    </div>
                  </div>
                ))}
                {aiBusy && (
                  <div className="flex items-center gap-2 text-xs text-slate-500">
                    <Loader2 className="w-3.5 h-3.5 animate-spin text-purple-500" />
                    Analyzing real-time IDS, error logs, and governance telemetry...
                  </div>
                )}
              </div>

              <div className="p-3 border-t border-slate-200 dark:border-slate-800 space-y-2.5 bg-white dark:bg-slate-900">
                <div className="flex flex-wrap gap-1.5">
                  {[
                    'Summarize open IDS alerts, attacker IPs, and recent errors',
                    'Which accounts need approval or security review?',
                    'Propose blocking the highest-risk unblocked IP if justified',
                  ].map((prompt) => (
                    <button
                      key={prompt}
                      type="button"
                      disabled={aiBusy}
                      onClick={() => handleSendAiQuestion(prompt)}
                      className="text-[11px] px-2.5 py-1 rounded-lg bg-slate-100 dark:bg-slate-800 hover:bg-purple-500/10 hover:text-purple-600 dark:hover:text-purple-400"
                    >
                      {prompt}
                    </button>
                  ))}
                </div>
                <form
                  onSubmit={(e) => {
                    e.preventDefault();
                    handleSendAiQuestion();
                  }}
                  className="flex gap-2"
                >
                  <input
                    type="text"
                    value={aiInput}
                    onChange={(e) => setAiInput(e.target.value)}
                    placeholder="Ask follow-ups about threats, AI health, error spikes, or proposals..."
                    className="flex-1 px-3.5 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-xs focus:outline-none focus:border-purple-500"
                  />
                  <button
                    type="submit"
                    disabled={aiBusy || !aiInput.trim()}
                    className="px-4 py-2 rounded-xl bg-purple-600 hover:bg-purple-500 disabled:opacity-50 text-white text-xs font-semibold inline-flex items-center gap-1.5"
                  >
                    <Send className="w-3.5 h-3.5" />
                    Analyze
                  </button>
                </form>
              </div>
            </div>
          </div>
        )}

        {activeTab === 'audit' && (
          <div className="rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-6">
            <div className="flex items-center justify-between mb-4">
              <h3 className="font-bold text-base">Immutable Administrator Audit Log</h3>
              <button
                type="button"
                onClick={() => handleExportGovernanceReport('pdf')}
                className="px-3 py-1.5 rounded-xl bg-purple-600 hover:bg-purple-500 text-white text-xs font-semibold inline-flex items-center gap-1.5"
              >
                <FileText className="w-3.5 h-3.5" />
                Export Audit PDF
              </button>
            </div>
            <div className="space-y-2.5 max-h-96 overflow-y-auto pr-1">
              {auditLogs.length === 0 ? (
                <p className="text-xs text-slate-500">No audit entries recorded yet.</p>
              ) : (
                auditLogs.map((log) => (
                  <div
                    key={log.id}
                    className="p-3 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-xs"
                  >
                    <div className="flex items-center justify-between mb-1">
                      <span className="font-mono font-semibold text-purple-600 dark:text-purple-400">
                        {log.action}
                      </span>
                      <span className="text-[11px] text-slate-500">
                        {new Date(log.created_at).toLocaleString()}
                      </span>
                    </div>
                    <p className="text-slate-600 dark:text-slate-300">{log.details}</p>
                  </div>
                ))
              )}
            </div>
          </div>
        )}

        {activeTab === 'owner-auth' && (
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <div className="rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-6 space-y-4">
              <div className="flex items-center gap-2.5">
                <Fingerprint className="w-5 h-5 text-emerald-500" />
                <h3 className="font-bold text-base">Owner-Only Biometric Passkeys (WebAuthn)</h3>
              </div>
              <p className="text-xs text-slate-500">
                Enroll your device&apos;s hardware authenticator (Windows Hello, Face ID, Touch ID). Only cryptographic assertions matching credentials enrolled under your owner account (<code className="font-mono">{adminProfile.email}</code>) can authorize Admin Portal access.
              </p>

              <div className="flex gap-2">
                <input
                  type="text"
                  value={passkeyLabel}
                  onChange={(e) => setPasskeyLabel(e.target.value)}
                  placeholder="Passkey device label"
                  className="flex-1 px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-xs"
                />
                <button
                  type="button"
                  disabled={actionBusy === 'enroll-passkey' || platformSupported === false}
                  onClick={() => void handleEnrollAdminPasskey()}
                  className="px-4 py-2 rounded-xl bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white text-xs font-semibold inline-flex items-center gap-1.5"
                >
                  {actionBusy === 'enroll-passkey' ? (
                    <Loader2 className="w-3.5 h-3.5 animate-spin" />
                  ) : (
                    <Plus className="w-3.5 h-3.5" />
                  )}
                  {adminPasskeys.length > 0 ? 'Enroll New Device (Step-Up)' : 'Enroll Passkey'}
                </button>
              </div>
              {adminPasskeys.length > 0 && (
                <p className="text-[11px] text-slate-500">
                  Multi-device enrollment requires step-up verification via an existing Passkey, Admin App-Lock PIN, or Recovery Code before the server issues a WebAuthn challenge.
                </p>
              )}

              {adminPasskeys.length > 0 && (
                <button
                  type="button"
                  disabled={actionBusy === 'test-passkey'}
                  onClick={handleTestAdminPasskey}
                  className="px-3.5 py-2 rounded-xl border border-emerald-500/30 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 text-xs font-semibold inline-flex items-center gap-1.5"
                >
                  <Fingerprint className="w-3.5 h-3.5" />
                  Test Server Biometric Assertion
                </button>
              )}

              <div className="space-y-2 pt-2">
                {adminPasskeys.length === 0 ? (
                  <p className="text-xs text-slate-500">No owner biometric passkeys enrolled yet.</p>
                ) : (
                  adminPasskeys.map((pk) => (
                    <div
                      key={pk.id}
                      className="flex items-center justify-between p-3 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-xs"
                    >
                      <div>
                        <div className="font-semibold">{pk.device_label}</div>
                        <div className="text-[11px] text-slate-500">
                          Sign count: {pk.sign_count} &bull; Enrolled{' '}
                          {new Date(pk.created_at).toLocaleDateString()}
                        </div>
                      </div>
                      <button
                        type="button"
                        onClick={() => handleDeleteAdminPasskey(pk.id)}
                        className="p-1.5 rounded-lg text-slate-400 hover:text-red-500"
                        title="Remove Passkey"
                      >
                        <Trash2 className="w-4 h-4" />
                      </button>
                    </div>
                  ))
                )}
              </div>
            </div>

            <div className="rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-6 space-y-4">
              <div className="flex items-center gap-2.5">
                <KeyRound className="w-5 h-5 text-purple-500" />
                <h3 className="font-bold text-base">Admin App-Lock PIN &amp; Recovery</h3>
              </div>
              <p className="text-xs text-slate-500">
                Set a 4–8 digit fallback PIN used when unlocking the 30-second auto-lock or verifying on a new device without an enrolled passkey.
              </p>

              <form onSubmit={handleSaveAdminPin} className="space-y-3">
                {adminProfile.app_lock_enabled && adminProfile.app_lock_pin_hash && (
                  <input
                    type="password"
                    inputMode="numeric"
                    required
                    value={currentPin}
                    onChange={(e) => setCurrentPin(e.target.value)}
                    placeholder="Current Admin PIN"
                    className="w-full px-3.5 py-2.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-xs font-mono"
                  />
                )}
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <input
                    type="password"
                    inputMode="numeric"
                    required
                    value={newPin}
                    onChange={(e) => setNewPin(e.target.value)}
                    placeholder="New PIN (4–8 digits)"
                    className="w-full px-3.5 py-2.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-xs font-mono"
                  />
                  <input
                    type="password"
                    inputMode="numeric"
                    required
                    value={confirmPin}
                    onChange={(e) => setConfirmPin(e.target.value)}
                    placeholder="Confirm New PIN"
                    className="w-full px-3.5 py-2.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-xs font-mono"
                  />
                </div>
                <button
                  type="submit"
                  disabled={actionBusy === 'save-pin'}
                  className="px-4 py-2.5 rounded-xl bg-purple-600 hover:bg-purple-500 text-white text-xs font-semibold inline-flex items-center gap-1.5"
                >
                  {actionBusy === 'save-pin' && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
                  Save Admin PIN (30s Lock)
                </button>
              </form>
            </div>
          </div>
        )}
      </main>
    </div>
  );
}
