import { useState } from 'react';
import {
  Shield,
  Eye,
  Lock,
  Cpu,
  Send,
  CheckCircle2,
  AlertTriangle,
  RefreshCw,
  Loader2,
  Info,
  Link2,
} from 'lucide-react';
import { apiRequest } from '@/lib/supabase';
import { analyzeUrlSafetyClient, inspectClientInput, logSecurityEvent } from '@/lib/securityEngine';
import type {
  UserProfile,
  FirewallEventRecord,
  IdsAlertRecord,
  RiskAssessment,
  UrlSafetyAnalysis,
} from '@/lib/types';

interface SecurityLayersProps {
  profile: UserProfile;
  firewallEvents: FirewallEventRecord[];
  idsAlerts: IdsAlertRecord[];
  riskAssessment: RiskAssessment;
  vaultCount: number;
  onRefreshTelemetry: () => Promise<void>;
  onRunRiskAnalysis: () => Promise<void>;
  analyzingRisk: boolean;
}

export function SecurityLayers({
  profile,
  firewallEvents,
  idsAlerts,
  riskAssessment,
  vaultCount,
  onRefreshTelemetry,
  onRunRiskAnalysis,
  analyzingRisk,
}: SecurityLayersProps) {
  const [probeText, setProbeText] = useState("SELECT * FROM users WHERE id = 1 OR 1=1 --");
  const [probeResult, setProbeResult] = useState<{
    status: 'blocked' | 'allowed' | 'fallback';
    message: string;
  } | null>(null);
  const [probing, setProbing] = useState(false);

  const [urlInput, setUrlInput] = useState('');
  const [checkingUrl, setCheckingUrl] = useState(false);
  const [urlResult, setUrlResult] = useState<UrlSafetyAnalysis | null>(null);
  const [urlError, setUrlError] = useState('');

  const handleTestFirewall = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!probeText.trim()) return;
    setProbing(true);
    setProbeResult(null);

    try {
      const res = await apiRequest<{ allowed?: boolean; message?: string; rule?: string }>(
        '/api/security/firewall-probe',
        {
          method: 'POST',
          body: JSON.stringify({ probeInput: probeText }),
        }
      );

      if (res.status === 403 || res.status === 423 || res.status === 429) {
        setProbeResult({
          status: 'blocked',
          message: res.error || 'Blocked by Layer 1 Server Firewall.',
        });
        await onRefreshTelemetry();
        return;
      }

      if (res.ok && res.data?.allowed) {
        setProbeResult({
          status: 'allowed',
          message: res.data.message || 'Clean payload passed server firewall inspection.',
        });
        await onRefreshTelemetry();
        return;
      }

      const localCheck = inspectClientInput(probeText);
      if (localCheck.blocked) {
        await logSecurityEvent({
          userId: profile.id,
          layer: 'firewall',
          eventType: localCheck.rule,
          status: 'error',
          severity: localCheck.severity,
          actor: profile.username,
          details: `Client-side Layer 1 signature filter blocked payload (${localCheck.rule}).`,
        });
        setProbeResult({
          status: 'blocked',
          message: `Blocked locally by Layer 1 signature filter (${localCheck.rule}). Backend gateway unavailable.`,
        });
      } else {
        setProbeResult({
          status: 'fallback',
          message: 'Local signature check passed. Connect the backend security gateway to log server firewall telemetry.',
        });
      }
      await onRefreshTelemetry();
    } finally {
      setProbing(false);
    }
  };

  const handleInspectUrl = async (e: React.FormEvent) => {
    e.preventDefault();
    setUrlError('');
    setUrlResult(null);
    const candidate = urlInput.trim();
    if (!candidate) return;

    setCheckingUrl(true);
    try {
      const res = await apiRequest<UrlSafetyAnalysis>('/api/security/url-check', {
        method: 'POST',
        body: JSON.stringify({ url: candidate }),
      });

      if (res.ok && res.data) {
        setUrlResult(res.data);
        return;
      }

      if (res.status === 400) {
        setUrlError(res.error || 'Invalid URL syntax.');
        return;
      }

      const fallback = analyzeUrlSafetyClient(candidate);
      if (fallback) {
        setUrlResult(fallback);
      } else {
        setUrlError('Unable to parse URL syntax. Enter a valid web link (e.g. https://example.com/login).');
      }
    } finally {
      setCheckingUrl(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="p-4 rounded-2xl bg-cyan-500/10 border border-cyan-500/25 text-xs text-slate-700 dark:text-slate-300 space-y-2">
        <div className="flex items-start gap-2.5">
          <Info className="w-4 h-4 text-cyan-600 dark:text-cyan-400 shrink-0 mt-0.5" />
          <div>
            <strong>Honest Security Monitoring Boundaries:</strong> Chakravyuh AI enforces real web-application and API security controls without simulating OS or network packet captures.
          </div>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-2 pt-1 text-[11px]">
          <div className="p-2.5 rounded-xl bg-white/70 dark:bg-slate-900/70 border border-cyan-500/20">
            <div className="font-bold text-emerald-700 dark:text-emerald-300">Application-Level (Active)</div>
            <div className="text-slate-600 dark:text-slate-400 mt-0.5">Auth, RLS isolation, Vault AES-256-GCM audit metadata, App Lock &amp; WebAuthn.</div>
          </div>
          <div className="p-2.5 rounded-xl bg-white/70 dark:bg-slate-900/70 border border-cyan-500/20">
            <div className="font-bold text-emerald-700 dark:text-emerald-300">Backend/API-Level (Active)</div>
            <div className="text-slate-600 dark:text-slate-400 mt-0.5">HTTP firewall signatures, rate limiting, latency/status tracking &amp; behavioral IDS.</div>
          </div>
          <div className="p-2.5 rounded-xl bg-white/70 dark:bg-slate-900/70 border border-amber-500/25">
            <div className="font-bold text-amber-700 dark:text-amber-300">Device-Level (Limited)</div>
            <div className="text-slate-600 dark:text-slate-400 mt-0.5">Browser User-Agent, session timestamps &amp; IP only (no OS kernel/process access).</div>
          </div>
          <div className="p-2.5 rounded-xl bg-white/70 dark:bg-slate-900/70 border border-slate-300 dark:border-slate-700">
            <div className="font-bold text-slate-700 dark:text-slate-300">Network-Level (Unavailable)</div>
            <div className="text-slate-600 dark:text-slate-400 mt-0.5">Raw L2–L4 PCAP sniffing, Wi-Fi/Bluetooth radio scans &amp; router telemetry unavailable.</div>
          </div>
        </div>
      </div>

      {/* Static Suspicious URL & Phishing Checker */}
      <div className="rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-6 space-y-4">
        <div className="flex items-center gap-3">
          <div className="p-2.5 rounded-xl bg-amber-500/10 border border-amber-500/25">
            <Link2 className="w-5 h-5 text-amber-600 dark:text-amber-400" />
          </div>
          <div>
            <h3 className="font-bold text-base">Suspicious URL &amp; Phishing Syntax Inspector</h3>
            <p className="text-xs text-slate-500">
              Deterministic zero-SSRF static check for deceptive domains, punycode homographs, raw IPs, URL shorteners, and executable lures.
            </p>
          </div>
        </div>

        <form onSubmit={handleInspectUrl} className="flex flex-col sm:flex-row gap-2">
          <input
            type="text"
            value={urlInput}
            onChange={(e) => setUrlInput(e.target.value)}
            placeholder="Paste a suspicious link (e.g. http://secure-verify.tk/login/invoice.pdf.exe)"
            className="flex-1 px-3.5 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-xs font-mono focus:outline-none focus:border-amber-500"
          />
          <button
            type="submit"
            disabled={checkingUrl || !urlInput.trim()}
            className="px-4 py-2 rounded-xl bg-amber-600 hover:bg-amber-500 disabled:opacity-50 text-white text-xs font-semibold inline-flex items-center justify-center gap-1.5 shrink-0"
          >
            {checkingUrl ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Link2 className="w-3.5 h-3.5" />}
            Inspect URL
          </button>
        </form>

        {urlError && (
          <div className="p-3 rounded-xl bg-red-500/10 border border-red-500/30 text-xs text-red-700 dark:text-red-300">
            {urlError}
          </div>
        )}

        {urlResult && (
          <div className="p-4 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 space-y-2.5 text-xs">
            <div className="flex items-center justify-between gap-2">
              <span className="font-mono font-semibold truncate">{urlResult.normalizedUrl}</span>
              <span
                className={`px-2.5 py-0.5 rounded-full text-[11px] font-bold uppercase shrink-0 ${
                  urlResult.riskLevel === 'high'
                    ? 'bg-red-500/15 text-red-600 dark:text-red-400'
                    : urlResult.riskLevel === 'medium'
                    ? 'bg-amber-500/15 text-amber-600 dark:text-amber-400'
                    : 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-400'
                }`}
              >
                {urlResult.riskLevel} Risk
              </span>
            </div>
            <div>
              <strong className="text-cyan-600 dark:text-cyan-400">Verified Facts:</strong>{' '}
              {urlResult.verifiedFacts.join(' • ')} (Static URL syntax inspection only; page was not fetched.)
            </div>
            <div>
              <strong className="text-amber-600 dark:text-amber-400">Suspicious Indicators:</strong>{' '}
              {urlResult.suspiciousIndicators.length > 0
                ? urlResult.suspiciousIndicators.join(' ')
                : 'None found in URL syntax.'}
            </div>
            <div>
              <strong className="text-emerald-600 dark:text-emerald-400">Recommendations:</strong>{' '}
              {urlResult.recommendations.join(' ')}
            </div>
          </div>
        )}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-6 flex flex-col justify-between">
          <div>
            <div className="flex items-center justify-between mb-4">
              <div className="flex items-center gap-3">
                <div className="p-2.5 rounded-xl bg-cyan-500/10 border border-cyan-500/25">
                  <Shield className="w-5 h-5 text-cyan-600 dark:text-cyan-400" />
                </div>
                <div>
                  <h3 className="font-bold text-base">Layer 1: Application Firewall</h3>
                  <p className="text-xs text-slate-500">Signature Inspection &amp; Rate Limiting</p>
                </div>
              </div>
              <span className="px-2.5 py-1 rounded-full text-xs font-semibold bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 border border-emerald-500/25">
                ENFORCING
              </span>
            </div>

            <p className="text-xs text-slate-600 dark:text-slate-400 mb-4 leading-relaxed">
              Test the live firewall pipeline below with either a benign message or a SQLi/XSS payload to observe real-time rule matching and database logging.
            </p>

            <form onSubmit={handleTestFirewall} className="space-y-3 mb-4">
              <div className="flex gap-2">
                <input
                  type="text"
                  value={probeText}
                  onChange={(e) => setProbeText(e.target.value)}
                  placeholder="Enter test payload..."
                  className="flex-1 px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-xs font-mono focus:outline-none focus:border-cyan-500"
                />
                <button
                  type="submit"
                  disabled={probing}
                  className="px-4 py-2 rounded-xl bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-semibold inline-flex items-center gap-1.5 shrink-0"
                >
                  {probing ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Send className="w-3.5 h-3.5" />}
                  Test Probe
                </button>
              </div>
              <div className="flex flex-wrap gap-1.5">
                <button
                  type="button"
                  onClick={() => setProbeText('Hello Chakravyuh security check')}
                  className="text-[11px] px-2.5 py-1 rounded-lg bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700"
                >
                  Benign Text
                </button>
                <button
                  type="button"
                  onClick={() => setProbeText("' OR 1=1 -- DROP TABLE users")}
                  className="text-[11px] px-2.5 py-1 rounded-lg bg-red-500/10 text-red-600 dark:text-red-400 hover:bg-red-500/20"
                >
                  SQLi Sample
                </button>
                <button
                  type="button"
                  onClick={() => setProbeText('<script>alert(document.cookie)</script>')}
                  className="text-[11px] px-2.5 py-1 rounded-lg bg-red-500/10 text-red-600 dark:text-red-400 hover:bg-red-500/20"
                >
                  XSS Sample
                </button>
              </div>
            </form>

            {probeResult && (
              <div
                className={`p-3 rounded-xl border text-xs mb-4 ${
                  probeResult.status === 'blocked'
                    ? 'bg-red-500/10 border-red-500/30 text-red-700 dark:text-red-300'
                    : 'bg-emerald-500/10 border-emerald-500/30 text-emerald-700 dark:text-emerald-300'
                }`}
              >
                {probeResult.message}
              </div>
            )}
          </div>

          <div className="pt-3 border-t border-slate-200 dark:border-slate-800 text-xs text-slate-500 flex justify-between">
            <span>Recorded Events (Your Account): {firewallEvents.length}</span>
            <span>
              Blocked/Throttled: {firewallEvents.filter((e) => e.action !== 'allowed').length}
            </span>
          </div>
        </div>

        <div className="rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-6 flex flex-col justify-between">
          <div>
            <div className="flex items-center justify-between mb-4">
              <div className="flex items-center gap-3">
                <div className="p-2.5 rounded-xl bg-blue-500/10 border border-blue-500/25">
                  <Eye className="w-5 h-5 text-blue-600 dark:text-blue-400" />
                </div>
                <div>
                  <h3 className="font-bold text-base">Layer 2: Intrusion Detection (IDS)</h3>
                  <p className="text-xs text-slate-500">Brute-Force &amp; Anomaly Telemetry</p>
                </div>
              </div>
              <span className="px-2.5 py-1 rounded-full text-xs font-semibold bg-blue-500/10 text-blue-600 dark:text-blue-400 border border-blue-500/25">
                MONITORING
              </span>
            </div>

            <div className="space-y-2.5 max-h-56 overflow-y-auto pr-1">
              {idsAlerts.length === 0 ? (
                <div className="p-4 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-xs text-slate-500 flex items-center gap-2">
                  <CheckCircle2 className="w-4 h-4 text-emerald-500 shrink-0" />
                  No intrusion alerts recorded for your account.
                </div>
              ) : (
                idsAlerts.slice(0, 6).map((alert) => (
                  <div
                    key={alert.id}
                    className="p-3 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-xs"
                  >
                    <div className="flex items-center justify-between gap-2 mb-1">
                      <span className="font-semibold text-slate-900 dark:text-slate-100">
                        {alert.alert_type}
                      </span>
                      <span
                        className={`px-2 py-0.5 rounded text-[10px] font-semibold uppercase ${
                          alert.resolved
                            ? 'bg-emerald-500/10 text-emerald-600 dark:text-emerald-400'
                            : 'bg-amber-500/10 text-amber-600 dark:text-amber-400'
                        }`}
                      >
                        {alert.resolved ? 'Resolved' : alert.severity}
                      </span>
                    </div>
                    <p className="text-slate-600 dark:text-slate-400">{alert.description}</p>
                  </div>
                ))
              )}
            </div>
          </div>

          <div className="pt-3 mt-4 border-t border-slate-200 dark:border-slate-800 text-xs text-slate-500 flex justify-between">
            <span>Total Alerts: {idsAlerts.length}</span>
            <span>Open Alerts: {idsAlerts.filter((a) => !a.resolved).length}</span>
          </div>
        </div>

        <div className="rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-6 flex flex-col justify-between">
          <div>
            <div className="flex items-center justify-between mb-4">
              <div className="flex items-center gap-3">
                <div className="p-2.5 rounded-xl bg-purple-500/10 border border-purple-500/25">
                  <Lock className="w-5 h-5 text-purple-600 dark:text-purple-400" />
                </div>
                <div>
                  <h3 className="font-bold text-base">Layer 3: Zero-Knowledge Encryption</h3>
                  <p className="text-xs text-slate-500">Web Crypto API + PostgreSQL RLS</p>
                </div>
              </div>
              <span className="px-2.5 py-1 rounded-full text-xs font-semibold bg-purple-500/10 text-purple-600 dark:text-purple-400 border border-purple-500/25">
                AES-256-GCM
              </span>
            </div>

            <ul className="space-y-2 text-xs text-slate-600 dark:text-slate-400">
              <li className="flex items-center justify-between py-1.5 border-b border-slate-100 dark:border-slate-800">
                <span>Key Derivation Function</span>
                <span className="font-mono font-semibold text-slate-900 dark:text-slate-200">
                  PBKDF2-SHA256 (310k iter)
                </span>
              </li>
              <li className="flex items-center justify-between py-1.5 border-b border-slate-100 dark:border-slate-800">
                <span>Authenticated Cipher</span>
                <span className="font-mono font-semibold text-slate-900 dark:text-slate-200">
                  AES-256-GCM + SHA-256 Digest
                </span>
              </li>
              <li className="flex items-center justify-between py-1.5 border-b border-slate-100 dark:border-slate-800">
                <span>Vault Master Key Status</span>
                <span
                  className={`font-semibold ${
                    profile.vault_verifier_ciphertext
                      ? 'text-emerald-600 dark:text-emerald-400'
                      : 'text-amber-600 dark:text-amber-400'
                  }`}
                >
                  {profile.vault_verifier_ciphertext ? 'Initialized' : 'Not Yet Initialized'}
                </span>
              </li>
              <li className="flex items-center justify-between py-1.5">
                <span>Encrypted Vault Items</span>
                <span className="font-semibold text-slate-900 dark:text-slate-200">
                  {vaultCount} record(s)
                </span>
              </li>
            </ul>
          </div>

          <div className="pt-3 mt-4 border-t border-slate-200 dark:border-slate-800 text-xs text-slate-500">
            Admin Visibility: <strong>0% (Strictly blocked by PostgreSQL RLS)</strong>
          </div>
        </div>

        <div className="rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-6 flex flex-col justify-between">
          <div>
            <div className="flex items-center justify-between mb-4">
              <div className="flex items-center gap-3">
                <div className="p-2.5 rounded-xl bg-emerald-500/10 border border-emerald-500/25">
                  <Cpu className="w-5 h-5 text-emerald-600 dark:text-emerald-400" />
                </div>
                <div>
                  <h3 className="font-bold text-base">Layer 4: AI Security Intelligence</h3>
                  <p className="text-xs text-slate-500">
                    {riskAssessment.engineType === 'hybrid_llm_assisted'
                      ? 'Hybrid LLM + Rule Engine'
                      : 'Explainable Deterministic Rule Engine'}
                  </p>
                </div>
              </div>
              <button
                type="button"
                onClick={onRunRiskAnalysis}
                disabled={analyzingRisk}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-semibold"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${analyzingRisk ? 'animate-spin' : ''}`} />
                Re-Evaluate
              </button>
            </div>

            <p className="text-xs text-slate-600 dark:text-slate-300 mb-3 leading-relaxed">
              {riskAssessment.summary}
            </p>

            {riskAssessment.factors.length > 0 ? (
              <div className="space-y-1.5">
                {riskAssessment.factors.map((f) => (
                  <div
                    key={f.code}
                    className="flex items-center justify-between text-xs px-3 py-2 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800"
                  >
                    <span className="flex items-center gap-1.5">
                      <AlertTriangle className="w-3.5 h-3.5 text-amber-500 shrink-0" />
                      {f.label}
                    </span>
                    <span className="font-mono font-semibold text-amber-600 dark:text-amber-400">
                      +{f.points} pts
                    </span>
                  </div>
                ))}
              </div>
            ) : (
              <div className="p-3 rounded-xl bg-emerald-500/10 border border-emerald-500/25 text-xs text-emerald-700 dark:text-emerald-300">
                Zero active risk penalties detected across your security posture.
              </div>
            )}
          </div>

          <div className="pt-3 mt-4 border-t border-slate-200 dark:border-slate-800 text-xs text-slate-500 flex justify-between">
            <span>Current Risk Score: {riskAssessment.riskScore}/100</span>
            <span className="uppercase font-semibold">{riskAssessment.riskLevel}</span>
          </div>
        </div>
      </div>
    </div>
  );
}
