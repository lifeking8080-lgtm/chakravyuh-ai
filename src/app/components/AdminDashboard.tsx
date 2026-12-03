import { useCallback, useEffect, useState } from 'react';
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
} from 'lucide-react';
import { supabase, apiRequest } from '@/lib/supabase';
import type {
  UserProfile,
  AccessRequestRecord,
  IdsAlertRecord,
  FirewallEventRecord,
  BlockedIpRecord,
  AdminAuditLogRecord,
} from '@/lib/types';

interface AdminDashboardProps {
  adminProfile: UserProfile;
  onSignOut: () => Promise<void>;
}

type AdminTab = 'approvals' | 'users' | 'threats' | 'firewall' | 'audit';

export function AdminDashboard({ adminProfile, onSignOut }: AdminDashboardProps) {
  const [activeTab, setActiveTab] = useState<AdminTab>('approvals');
  const [loading, setLoading] = useState(true);
  const [actionBusy, setActionBusy] = useState<string | null>(null);
  const [banner, setBanner] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);

  const [users, setUsers] = useState<UserProfile[]>([]);
  const [requests, setRequests] = useState<AccessRequestRecord[]>([]);
  const [idsAlerts, setIdsAlerts] = useState<IdsAlertRecord[]>([]);
  const [firewallEvents, setFirewallEvents] = useState<FirewallEventRecord[]>([]);
  const [blockedIps, setBlockedIps] = useState<BlockedIpRecord[]>([]);
  const [auditLogs, setAuditLogs] = useState<AdminAuditLogRecord[]>([]);

  const [newBlockIp, setNewBlockIp] = useState('');
  const [newBlockReason, setNewBlockReason] = useState('');

  const loadGovernanceData = useCallback(async () => {
    setLoading(true);
    try {
      const apiRes = await apiRequest<{
        users: UserProfile[];
        requests: AccessRequestRecord[];
        idsAlerts: IdsAlertRecord[];
        firewallEvents: FirewallEventRecord[];
        blockedIps: BlockedIpRecord[];
        auditLogs: AdminAuditLogRecord[];
      }>('/api/admin/overview');

      if (apiRes.ok && apiRes.data) {
        setUsers(apiRes.data.users || []);
        setRequests(apiRes.data.requests || []);
        setIdsAlerts(apiRes.data.idsAlerts || []);
        setFirewallEvents(apiRes.data.firewallEvents || []);
        setBlockedIps(apiRes.data.blockedIps || []);
        setAuditLogs(apiRes.data.auditLogs || []);
        return;
      }

      const [
        { data: uData },
        { data: rData },
        { data: iData },
        { data: fData },
        { data: bData },
        { data: aData },
      ] = await Promise.all([
        supabase.from('profiles').select('*').order('created_at', { ascending: false }),
        supabase.from('access_requests').select('*').order('created_at', { ascending: false }).limit(100),
        supabase.from('ids_alerts').select('*').order('created_at', { ascending: false }).limit(100),
        supabase.from('firewall_events').select('*').order('created_at', { ascending: false }).limit(100),
        supabase.from('blocked_ips').select('*').order('created_at', { ascending: false }).limit(100),
        supabase.from('admin_audit_logs').select('*').order('created_at', { ascending: false }).limit(100),
      ]);

      setUsers((uData || []) as UserProfile[]);
      setRequests((rData || []) as AccessRequestRecord[]);
      setIdsAlerts((iData || []) as IdsAlertRecord[]);
      setFirewallEvents((fData || []) as FirewallEventRecord[]);
      setBlockedIps((bData || []) as BlockedIpRecord[]);
      setAuditLogs((aData || []) as AdminAuditLogRecord[]);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadGovernanceData();
  }, [loadGovernanceData]);

  const handleUpdateUserStatus = async (
    targetUser: { id: string; username: string },
    status: 'approved' | 'rejected' | 'revoked' | 'suspended',
    requestId?: string
  ) => {
    setBanner(null);
    setActionBusy(targetUser.id);
    try {
      const res = await apiRequest(`/api/admin/users/${targetUser.id}/status`, {
        method: 'POST',
        body: JSON.stringify({ status, requestId }),
      });

      if (!res.ok) {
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
      const res = await apiRequest(`/api/admin/ids-alerts/${alertId}/resolve`, {
        method: 'POST',
      });
      if (!res.ok) {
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
    try {
      const res = await apiRequest('/api/admin/blocked-ips', {
        method: 'POST',
        body: JSON.stringify({ ipAddress: ip, reason }),
      });
      if (!res.ok) {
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
      await loadGovernanceData();
    } finally {
      setActionBusy(null);
    }
  };

  const handleUnblockIp = async (ipAddress: string) => {
    setActionBusy(ipAddress);
    try {
      const res = await apiRequest(`/api/admin/blocked-ips/${encodeURIComponent(ipAddress)}`, {
        method: 'DELETE',
      });
      if (!res.ok) {
        await supabase.from('blocked_ips').update({ is_active: false }).eq('ip_address', ipAddress);
      }
      await loadGovernanceData();
    } finally {
      setActionBusy(null);
    }
  };

  const pendingRequests = requests.filter((r) => r.status === 'pending');
  const openAlerts = idsAlerts.filter((a) => !a.resolved);

  return (
    <div className="min-h-screen bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100">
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
                  VERIFIED ADMIN
                </span>
              </div>
              <div className="text-xs text-slate-500">{adminProfile.email}</div>
            </div>
          </div>

          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={loadGovernanceData}
              className="p-2 rounded-lg border border-slate-200 dark:border-slate-800 hover:bg-slate-100 dark:hover:bg-slate-900 text-slate-500"
            >
              <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin' : ''}`} />
            </button>
            <button
              type="button"
              onClick={onSignOut}
              className="px-3 py-1.5 rounded-lg bg-slate-900 dark:bg-slate-800 hover:bg-red-600 text-white text-xs font-medium inline-flex items-center gap-1.5"
            >
              <LogOut className="w-3.5 h-3.5" />
              Sign Out
            </button>
          </div>
        </div>
      </header>

      <main className="max-w-7xl mx-auto px-4 sm:px-6 py-6 space-y-6">
        <div className="p-4 rounded-2xl bg-purple-500/10 border border-purple-500/25 text-xs text-purple-950 dark:text-purple-100 flex items-center gap-3">
          <Lock className="w-5 h-5 text-purple-600 dark:text-purple-400 shrink-0" />
          <div>
            <strong>Zero-Knowledge Privacy Boundary Enforced:</strong> This Governance Console manages account approvals, access revocations, firewall rules, and IDS alerts. User encrypted vault items (<code className="font-mono">vault_items</code>) and passkey secrets are isolated by PostgreSQL RLS and are completely inaccessible here.
          </div>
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

        <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
          <div className="rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-5">
            <div className="text-xs text-slate-500">Pending Approvals</div>
            <div className="text-2xl font-extrabold text-amber-600 dark:text-amber-400 mt-1">
              {pendingRequests.length}
            </div>
          </div>
          <div className="rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-5">
            <div className="text-xs text-slate-500">Registered Accounts</div>
            <div className="text-2xl font-extrabold mt-1">{users.length}</div>
          </div>
          <div className="rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-5">
            <div className="text-xs text-slate-500">Open IDS Alerts</div>
            <div className="text-2xl font-extrabold text-red-600 dark:text-red-400 mt-1">
              {openAlerts.length}
            </div>
          </div>
          <div className="rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-5">
            <div className="text-xs text-slate-500">Active Blocked IPs</div>
            <div className="text-2xl font-extrabold text-cyan-600 dark:text-cyan-400 mt-1">
              {blockedIps.filter((b) => b.is_active).length}
            </div>
          </div>
        </div>

        <div className="flex flex-wrap gap-2 border-b border-slate-200 dark:border-slate-800 pb-3">
          {(
            [
              { id: 'approvals', label: `Approval Queue (${pendingRequests.length})`, icon: UserCheck },
              { id: 'users', label: `User Governance (${users.length})`, icon: Users },
              { id: 'threats', label: `IDS Threat Alerts (${openAlerts.length})`, icon: Eye },
              { id: 'firewall', label: 'Firewall & IP Blocklist', icon: Shield },
              { id: 'audit', label: 'Admin Audit Trail', icon: FileText },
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
                    ? 'bg-purple-600 text-white shadow-sm'
                    : 'bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-300'
                }`}
              >
                <Icon className="w-4 h-4" />
                {tab.label}
              </button>
            );
          })}
        </div>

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
            <h3 className="font-bold text-base mb-4">All Registered Accounts</h3>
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
                {users.map((u) => (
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
                              className="px-2.5 py-1 rounded-lg bg-emerald-600 text-white font-semibold"
                            >
                              Approve
                            </button>
                          )}
                          {u.status === 'approved' && (
                            <button
                              type="button"
                              disabled={actionBusy === u.id}
                              onClick={() => handleUpdateUserStatus(u, 'revoked')}
                              className="px-2.5 py-1 rounded-lg bg-red-600 text-white font-semibold inline-flex items-center gap-1"
                            >
                              <Ban className="w-3 h-3" />
                              Revoke Access
                            </button>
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

        {activeTab === 'audit' && (
          <div className="rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-6">
            <h3 className="font-bold text-base mb-4">Immutable Administrator Audit Log</h3>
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
      </main>
    </div>
  );
}
