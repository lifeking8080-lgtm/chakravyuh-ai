import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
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
import { supabase, apiRequest } from '@/lib/supabase';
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
  HealthStatus,
} from '@/lib/types';

interface AdminDashboardProps {
  adminProfile: UserProfile;
  onSignOut: () => Promise<void>;
}

type AdminTab =
  | 'overview'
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
  timestamp: string;
}

export function AdminDashboard({ adminProfile: initialProfile, onSignOut }: AdminDashboardProps) {
  const [adminProfile, setAdminProfile] = useState<UserProfile>(initialProfile);
  const [activeTab, setActiveTab] = useState<AdminTab>('overview');
  const [loading, setLoading] = useState(true);
  const [autoRefresh, setAutoRefresh] = useState(true);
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
  const [systemLockdown, setSystemLockdown] = useState<SystemSecurityState>({
    emergency_lockdown: false,
    lockdown_reason: null,
    activated_by_email: null,
    activated_at: null,
  });
  const [healthStatus, setHealthStatus] = useState<HealthStatus | null>(null);

  // Filters & Forms
  const [userSearch, setUserSearch] = useState('');
  const [newBlockIp, setNewBlockIp] = useState('');
  const [newBlockReason, setNewBlockReason] = useState('');

  // Inactivity 30-second Auto-Lock
  const [isLocked, setIsLocked] = useState(false);
  const [lockReason, setLockReason] = useState('Admin Console locked automatically after 30 seconds of inactivity.');
  const lastActivityRef = useRef<number>(Date.now());

  // Emergency Lockdown Confirmation Modal
  const [lockdownModalOpen, setLockdownModalOpen] = useState(false);
  const [lockdownTargetState, setLockdownTargetState] = useState<boolean>(false);
  const [lockdownReasonInput, setLockdownReasonInput] = useState('');

  // Admin AI Assistant
  const [aiMessages, setAiMessages] = useState<AdminChatMessage[]>([
    {
      id: 'admin-ai-welcome',
      role: 'assistant',
      content:
        'Chakravyuh Admin Security Analyst active. I can triage open IDS alerts, analyze blocked firewall patterns, review pending user approvals, or advise on Emergency Lockdown posture without ever accessing user vault secrets.',
      timestamp: new Date().toLocaleTimeString(),
    },
  ]);
  const [aiInput, setAiInput] = useState('');
  const [aiBusy, setAiBusy] = useState(false);

  // Owner Passkey & PIN Management
  const [platformSupported, setPlatformSupported] = useState<boolean | null>(null);
  const [passkeyLabel, setPasskeyLabel] = useState('Owner Admin Biometric Passkey');
  const [currentPin, setCurrentPin] = useState('');
  const [newPin, setNewPin] = useState('');
  const [confirmPin, setConfirmPin] = useState('');

  const loadGovernanceData = useCallback(async () => {
    setLoading(true);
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
          systemLockdown: SystemSecurityState;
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
        return;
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
        supabase.from('access_requests').select('*').order('created_at', { ascending: false }).limit(100),
        supabase.from('ids_alerts').select('*').order('created_at', { ascending: false }).limit(100),
        supabase.from('firewall_events').select('*').order('created_at', { ascending: false }).limit(120),
        supabase.from('blocked_ips').select('*').order('created_at', { ascending: false }).limit(100),
        supabase.from('login_history').select('*').order('created_at', { ascending: false }).limit(100),
        supabase.from('security_events').select('*').order('created_at', { ascending: false }).limit(100),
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
      setLoading(false);
    }
  }, [adminProfile.id]);

  useEffect(() => {
    loadGovernanceData();
    isPlatformAuthenticatorAvailable().then(setPlatformSupported);
  }, [loadGovernanceData]);

  // Real-time polling when autoRefresh is enabled
  useEffect(() => {
    if (!autoRefresh || isLocked) return;
    const timer = window.setInterval(() => {
      loadGovernanceData();
    }, 10_000);
    return () => window.clearInterval(timer);
  }, [autoRefresh, isLocked, loadGovernanceData]);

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
      const res = await apiRequest(`/api/admin/users/${encodeURIComponent(targetUser.id)}/status`, {
        method: 'POST',
        body: JSON.stringify({ status, requestId }),
      });

      if (!res.ok) {
        if (res.status !== 0 && res.status !== 503) {
          setBanner({ type: 'err', text: res.error || 'Failed to update account status.' });
          return;
        }
        const updatePayload: Record<string, unknown> = { status };
        if (status === 'approved') {
          updatePayload.approved_at = new Date().toISOString();
          updatePayload.revoked_at = null;
        } else if (status === 'revoked' || status === 'suspended') {
          updatePayload.revoked_at = new Date().toISOString();
        }

        const { error } = await supabase
          .from('profiles')
          .update(updatePayload)
          .eq('id', targetUser.id);

        if (error) {
          setBanner({ type: 'err', text: error.message });
          return;
        }

        if (requestId && (status === 'approved' || status === 'rejected')) {
          await supabase
            .from('access_requests')
            .update({
              status,
              reviewed_by: adminProfile.id,
              reviewed_at: new Date().toISOString(),
            })
            .eq('id', requestId);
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

      setBanner({
        type: 'ok',
        text: `Updated @${targetUser.username} status to ${status.toUpperCase()}.`,
      });
      await loadGovernanceData();
    } finally {
      setActionBusy(null);
    }
  };

  const handleResolveAlert = async (alertId: string) => {
    setActionBusy(alertId);
    try {
      const res = await apiRequest(`/api/admin/ids-alerts/${encodeURIComponent(alertId)}/resolve`, {
        method: 'POST',
      });
      if (!res.ok && (res.status === 0 || res.status === 503)) {
        await supabase
          .from('ids_alerts')
          .update({
            resolved: true,
            resolved_by: adminProfile.id,
            resolved_at: new Date().toISOString(),
          })
          .eq('id', alertId);
      }
      await loadGovernanceData();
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
      const res = await apiRequest('/api/admin/blocked-ips', {
        method: 'POST',
        body: JSON.stringify({ ipAddress: ip, reason }),
      });
      if (!res.ok) {
        if (res.status !== 0 && res.status !== 503) {
          setBanner({ type: 'err', text: res.error || 'Failed to block IP.' });
          return;
        }
        await supabase.from('blocked_ips').upsert(
          {
            ip_address: ip,
            reason,
            blocked_by: adminProfile.email,
            is_active: true,
          },
          { onConflict: 'ip_address' }
        );
      }
      setNewBlockIp('');
      setNewBlockReason('');
      setBanner({ type: 'ok', text: `IP ${ip} added to active firewall blocklist.` });
      await loadGovernanceData();
    } finally {
      setActionBusy(null);
    }
  };

  const handleUnblockIp = async (ipAddress: string) => {
    setActionBusy(ipAddress);
    try {
      const res = await apiRequest('/api/admin/blocked-ips/unblock', {
        method: 'POST',
        body: JSON.stringify({ ipAddress }),
      });
      if (!res.ok && (res.status === 0 || res.status === 503)) {
        await supabase.from('blocked_ips').update({ is_active: false }).eq('ip_address', ipAddress);
      }
      await loadGovernanceData();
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
      await loadGovernanceData();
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
        engineMode: 'groq_llm' | 'openai_llm' | 'deterministic_rule_engine';
        modelUsed: string;
      }>('/api/admin/ai-assistant', {
        method: 'POST',
        body: JSON.stringify({
          question: q,
          history: nextHistory.slice(-6).map((m) => ({ role: m.role, content: m.content })),
        }),
      });

      const replyText =
        res.ok && res.data?.reply
          ? res.data.reply
          : `Unable to reach backend Admin AI service (${res.error || 'offline'}). Current console metrics: ${pendingRequests.length} pending approvals, ${openAlerts.length} open IDS alerts, ${blockedIps.filter((b) => b.is_active).length} active blocked IPs.`;

      const engineLabel = res.ok && res.data
        ? res.data.engineMode === 'groq_llm'
          ? `Groq AI (${res.data.modelUsed})`
          : res.data.engineMode === 'openai_llm'
          ? `OpenAI (${res.data.modelUsed})`
          : 'Deterministic Rule Engine'
        : undefined;

      setAiMessages((prev) => [
        ...prev,
        {
          id: `a-${Date.now()}`,
          role: 'assistant',
          content: replyText,
          engine: engineLabel,
          timestamp: new Date().toLocaleTimeString(),
        },
      ]);
    } finally {
      setAiBusy(false);
    }
  };

  const handleEnrollAdminPasskey = async () => {
    setActionBusy('enroll-passkey');
    setBanner(null);
    try {
      const res = await registerServerVerifiedPasskey(passkeyLabel.trim() || 'Owner Admin Passkey');
      setAdminProfile((prev) => ({ ...prev, webauthn_enabled: true }));
      setBanner({ type: 'ok', text: `Owner biometric passkey enrolled: ${res.deviceLabel}` });
      await loadGovernanceData();
    } catch (err) {
      setBanner({ type: 'err', text: err instanceof Error ? err.message : 'Passkey enrollment failed.' });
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
        await supabase.from('webauthn_credentials').delete().eq('id', id);
      } else if (res.error) {
        setBanner({ type: 'err', text: res.error });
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
  const openAlerts = idsAlerts.filter((a) => !a.resolved);
  const filteredUsers = useMemo(() => {
    const q = userSearch.trim().toLowerCase();
    if (!q) return users;
    return users.filter(
      (u) =>
        u.username.toLowerCase().includes(q) ||
        u.email.toLowerCase().includes(q) ||
        u.status.toLowerCase().includes(q)
    );
  }, [users, userSearch]);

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
            <button
              type="button"
              onClick={() => setAutoRefresh((v) => !v)}
              className={`hidden sm:inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border text-xs font-medium ${
                autoRefresh
                  ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400'
                  : 'border-slate-200 dark:border-slate-800 text-slate-500'
              }`}
              title="Toggle 10-second live telemetry refresh"
            >
              <Radio className={`w-3.5 h-3.5 ${autoRefresh ? 'animate-pulse' : ''}`} />
              Live: {autoRefresh ? 'ON' : 'OFF'}
            </button>
            <button
              type="button"
              onClick={loadGovernanceData}
              className="p-2 rounded-lg border border-slate-200 dark:border-slate-800 hover:bg-slate-100 dark:hover:bg-slate-900 text-slate-500"
              title="Refresh Governance Data"
            >
              <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin' : ''}`} />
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
              { id: 'overview', label: 'Live Telemetry', icon: Activity },
              { id: 'approvals', label: `Approvals (${pendingRequests.length})`, icon: UserCheck },
              { id: 'users', label: `Users (${users.length})`, icon: Users },
              { id: 'threats', label: `IDS Alerts (${openAlerts.length})`, icon: Eye },
              { id: 'firewall', label: 'Firewall & IPs', icon: Shield },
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
                  <div className="h-64 w-full">
                    <ResponsiveContainer width="100%" height="100%">
                      <BarChart data={telemetryChartData}>
                        <CartesianGrid strokeDasharray="3 3" stroke="#334155" opacity={0.2} />
                        <XAxis dataKey="name" tick={{ fontSize: 11 }} />
                        <YAxis allowDecimals={false} tick={{ fontSize: 11 }} />
                        <Tooltip />
                        <Bar dataKey="count" fill="#7c3aed" radius={[6, 6, 0, 0]} />
                      </BarChart>
                    </ResponsiveContainer>
                  </div>
                )}
              </div>

              <div className="lg:col-span-5 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-6 space-y-4">
                <h3 className="font-bold text-base">Gateway System Health Monitor</h3>
                <div className="space-y-2.5 text-xs">
                  <div className="flex items-center justify-between p-3 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800">
                    <span className="text-slate-500">Backend Security Gateway</span>
                    <span className="font-semibold text-emerald-600 dark:text-emerald-400">
                      {healthStatus?.ok ? 'Online' : 'Unreachable'}
                    </span>
                  </div>
                  <div className="flex items-center justify-between p-3 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800">
                    <span className="text-slate-500">Supabase Service Role</span>
                    <span className="font-semibold">
                      {healthStatus?.supabaseConfigured ? 'Connected' : 'Not Configured'}
                    </span>
                  </div>
                  <div className="flex items-center justify-between p-3 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800">
                    <span className="text-slate-500">AI Intelligence Engine</span>
                    <span className="font-semibold">
                      {healthStatus?.groqConfigured ? 'Groq LLM + Rules' : 'Deterministic Rules'}
                    </span>
                  </div>
                  <div className="flex items-center justify-between p-3 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800">
                    <span className="text-slate-500">Gateway Uptime</span>
                    <span className="font-mono">
                      {typeof healthStatus?.uptimeSeconds === 'number'
                        ? `${healthStatus.uptimeSeconds}s`
                        : '—'}
                    </span>
                  </div>
                  <div className="flex items-center justify-between p-3 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800">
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
                        className="px-3.5 py-2 rounded-xl bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-semibold inline-flex items-center gap-1.5"
                      >
                        <UserCheck className="w-3.5 h-3.5" />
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
                        className="px-3.5 py-2 rounded-xl bg-red-600 hover:bg-red-500 text-white text-xs font-semibold inline-flex items-center gap-1.5"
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
          <div className="rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-6 overflow-x-auto">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 mb-4">
              <h3 className="font-bold text-base">All Registered Accounts</h3>
              <div className="relative w-full sm:w-64">
                <Search className="w-4 h-4 text-slate-400 absolute left-3 top-2.5" />
                <input
                  type="text"
                  value={userSearch}
                  onChange={(e) => setUserSearch(e.target.value)}
                  placeholder="Search username, email, status..."
                  className="w-full pl-9 pr-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-xs focus:outline-none focus:border-purple-500"
                />
              </div>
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
                {filteredUsers.map((u) => (
                  <tr key={u.id}>
                    <td className="py-3 pr-4">
                      <div className="font-semibold">@{u.username}</div>
                      <div className="text-slate-500">{u.email}</div>
                    </td>
                    <td className="py-3 pr-4 uppercase font-mono">{u.role}</td>
                    <td className="py-3 pr-4">
                      <span
                        className={`px-2 py-0.5 rounded-full text-[10px] font-bold uppercase ${
                          u.status === 'approved'
                            ? 'bg-emerald-500/10 text-emerald-600 dark:text-emerald-400'
                            : u.status === 'pending'
                            ? 'bg-amber-500/10 text-amber-600 dark:text-amber-400'
                            : 'bg-red-500/10 text-red-600 dark:text-red-400'
                        }`}
                      >
                        {u.status}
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
                        <div className="inline-flex items-center gap-1.5">
                          {u.status !== 'approved' && (
                            <button
                              type="button"
                              disabled={actionBusy === u.id}
                              onClick={() => handleUpdateUserStatus(u, 'approved')}
                              className="px-2.5 py-1 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white font-semibold"
                            >
                              Approve
                            </button>
                          )}
                          {u.status === 'approved' && (
                            <>
                              <button
                                type="button"
                                disabled={actionBusy === u.id}
                                onClick={() => handleUpdateUserStatus(u, 'suspended')}
                                className="px-2.5 py-1 rounded-lg bg-amber-600 hover:bg-amber-500 text-white font-semibold"
                              >
                                Suspend
                              </button>
                              <button
                                type="button"
                                disabled={actionBusy === u.id}
                                onClick={() => handleUpdateUserStatus(u, 'revoked')}
                                className="px-2.5 py-1 rounded-lg bg-red-600 hover:bg-red-500 text-white font-semibold inline-flex items-center gap-1"
                              >
                                <Ban className="w-3 h-3" />
                                Revoke
                              </button>
                            </>
                          )}
                        </div>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {activeTab === 'threats' && (
          <div className="rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-6">
            <h3 className="font-bold text-base mb-4">System-Wide Intrusion Detection (IDS) Alerts</h3>
            {idsAlerts.length === 0 ? (
              <p className="text-xs text-slate-500">No IDS alerts recorded.</p>
            ) : (
              <div className="space-y-3">
                {idsAlerts.map((alert) => (
                  <div
                    key={alert.id}
                    className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 p-4 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-xs"
                  >
                    <div>
                      <div className="flex items-center gap-2 mb-1">
                        <span className="font-bold">{alert.alert_type}</span>
                        <span className="uppercase px-2 py-0.5 rounded bg-red-500/10 text-red-600 dark:text-red-400 font-semibold text-[10px]">
                          {alert.severity}
                        </span>
                        {alert.resolved && (
                          <span className="uppercase px-2 py-0.5 rounded bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 font-semibold text-[10px]">
                            Resolved
                          </span>
                        )}
                      </div>
                      <p className="text-slate-600 dark:text-slate-300">{alert.description}</p>
                      <div className="text-[11px] text-slate-500 mt-1">
                        Source IP: {alert.source_ip || 'unknown'} &bull;{' '}
                        {new Date(alert.created_at).toLocaleString()}
                      </div>
                    </div>
                    {!alert.resolved && (
                      <button
                        type="button"
                        disabled={actionBusy === alert.id}
                        onClick={() => handleResolveAlert(alert.id)}
                        className="px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white font-semibold inline-flex items-center gap-1.5 shrink-0"
                      >
                        <CheckCircle2 className="w-3.5 h-3.5" />
                        Mark Resolved
                      </button>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>
        )}

        {activeTab === 'firewall' && (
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
                  className="w-full py-2 rounded-xl bg-red-600 hover:bg-red-500 text-white text-xs font-semibold inline-flex items-center justify-center gap-1.5"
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
                          onClick={() => handleUnblockIp(b.ip_address)}
                          className="p-1.5 rounded-lg text-slate-500 hover:text-emerald-500"
                          title="Unblock IP"
                        >
                          <Trash2 className="w-4 h-4" />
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
        )}

        {activeTab === 'ai' && (
          <div className="rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 overflow-hidden flex flex-col h-[540px]">
            <div className="p-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
              <div className="flex items-center gap-3">
                <div className="p-2 rounded-xl bg-purple-500/10 border border-purple-500/30">
                  <Bot className="w-5 h-5 text-purple-600 dark:text-purple-400" />
                </div>
                <div>
                  <h3 className="font-bold text-sm">Admin-Only AI Security Analyst</h3>
                  <p className="text-[11px] text-slate-500">
                    {healthStatus?.groqConfigured
                      ? 'Powered by Groq LLM + System Governance Telemetry'
                      : 'Deterministic Governance Analyst'}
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
                    {msg.content}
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
                  Analyzing system IDS and firewall telemetry...
                </div>
              )}
            </div>

            <div className="p-3 border-t border-slate-200 dark:border-slate-800 space-y-2.5 bg-white dark:bg-slate-900">
              <div className="flex flex-wrap gap-1.5">
                {[
                  'Summarize open IDS alerts and attacker IPs',
                  'Which accounts need approval or review?',
                  'Should we activate Emergency Security Lockdown?',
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
                  placeholder="Ask about system threats, blocked IPs, or lockdown posture..."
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
                  onClick={handleEnrollAdminPasskey}
                  className="px-4 py-2 rounded-xl bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white text-xs font-semibold inline-flex items-center gap-1.5"
                >
                  {actionBusy === 'enroll-passkey' ? (
                    <Loader2 className="w-3.5 h-3.5 animate-spin" />
                  ) : (
                    <Plus className="w-3.5 h-3.5" />
                  )}
                  Enroll Passkey
                </button>
              </div>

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
