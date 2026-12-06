import type {
  UserProfile,
  RiskAssessment,
  LoginHistoryRecord,
  IdsAlertRecord,
  FirewallEventRecord,
  UserSessionRecord,
  VaultItemRecord,
} from './types';

function triggerBlobDownload(blob: Blob, filename: string) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

export function escapeCsvCell(value: unknown): string {
  let str = String(value ?? '');
  if (/^[=+@\t\r]/.test(str) || (/^-/.test(str) && !/^-\d+(\.\d+)?$/.test(str))) {
    str = `'${str}`;
  }
  if (/[",\n\r]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

export interface SecurityReportPayload {
  profile: UserProfile;
  risk: RiskAssessment;
  loginHistory: LoginHistoryRecord[];
  idsAlerts: IdsAlertRecord[];
  firewallEvents: FirewallEventRecord[];
  sessions: UserSessionRecord[];
  vaultCount: number;
  passkeyCount: number;
}

export function exportSecurityReportCsv(data: SecurityReportPayload) {
  const rows: string[][] = [
    ['Chakravyuh AI Security Posture Report'],
    ['Generated At', new Date().toISOString()],
    ['Account Username', `@${data.profile.username}`],
    ['Account Email', data.profile.email],
    ['Risk Score', `${data.risk.riskScore}/100`],
    ['Risk Level', data.risk.riskLevel.toUpperCase()],
    ['AI Engine', data.risk.engineType],
    ['Summary', data.risk.summary],
    ['Encrypted Vault Items', String(data.vaultCount)],
    ['Enrolled Passkeys', String(data.passkeyCount)],
    ['App Lock Enabled', String(data.profile.app_lock_enabled)],
    [],
    ['RISK FACTORS', 'Code', 'Label', 'Points', 'Detail'],
    ...data.risk.factors.map((f) => ['Factor', f.code, f.label, String(f.points), f.detail]),
    [],
    ['RECOMMENDATIONS'],
    ...data.risk.recommendations.map((r, i) => [`#${i + 1}`, r]),
    [],
    ['IDS ALERTS', 'Timestamp', 'Type', 'Severity', 'Source IP', 'Resolved', 'Description'],
    ...data.idsAlerts.map((a) => [
      'IDS',
      a.created_at,
      a.alert_type,
      a.severity,
      a.source_ip || 'unknown',
      String(a.resolved),
      a.description,
    ]),
    [],
    ['FIREWALL EVENTS', 'Timestamp', 'Method', 'Endpoint', 'Rule', 'Action', 'Severity', 'Source IP'],
    ...data.firewallEvents.map((f) => [
      'Firewall',
      f.created_at,
      f.method,
      f.endpoint,
      f.rule_triggered,
      f.action,
      f.severity,
      f.source_ip,
    ]),
    [],
    ['LOGIN HISTORY', 'Timestamp', 'Success', 'Method', 'IP Address', 'Failure Reason'],
    ...data.loginHistory.map((l) => [
      'Login',
      l.created_at,
      String(l.success),
      l.auth_method,
      l.ip_address || 'unknown',
      l.failure_reason || '',
    ]),
  ];

  const csvContent = rows.map((row) => row.map(escapeCsvCell).join(',')).join('\r\n');
  const blob = new Blob([csvContent], { type: 'text/csv;charset=utf-8;' });
  triggerBlobDownload(blob, `chakravyuh-security-report-${data.profile.username}.csv`);
}

function wrapText(text: string, maxChars = 84): string[] {
  const words = text.replace(/[^\x20-\x7E]/g, '?').split(/\s+/);
  const lines: string[] = [];
  let current = '';
  for (const w of words) {
    if ((current + ' ' + w).trim().length > maxChars) {
      if (current) lines.push(current);
      current = w;
    } else {
      current = (current + ' ' + w).trim();
    }
  }
  if (current) lines.push(current);
  return lines.length > 0 ? lines : [''];
}

function escapePdfString(s: string): string {
  return s.replace(/\\/g, '\\\\').replace(/\(/g, '\\(').replace(/\)/g, '\\)');
}

export function exportSecurityReportPdf(data: SecurityReportPayload) {
  const rawLines: Array<{ text: string; bold?: boolean }> = [
    { text: 'CHAKRAVYUH AI - MULTI-LAYER CYBER DEFENSE REPORT', bold: true },
    { text: `Generated: ${new Date().toLocaleString()} | Account: @${data.profile.username} (${data.profile.email})` },
    { text: '------------------------------------------------------------------------------------' },
    { text: `SECURITY POSTURE: ${data.risk.riskScore}/100 (${data.risk.riskLevel.toUpperCase()})`, bold: true },
    { text: `Engine: ${data.risk.engineType} | Vault Items: ${data.vaultCount} | Passkeys: ${data.passkeyCount} | App Lock: ${data.profile.app_lock_enabled ? 'ON' : 'OFF'}` },
    ...wrapText(`Summary: ${data.risk.summary}`).map((line) => ({ text: line })),
    { text: '' },
    { text: 'ACTIVE RISK FACTORS:', bold: true },
    ...(data.risk.factors.length === 0
      ? [{ text: '  - None detected in current telemetry.' }]
      : data.risk.factors.flatMap((f) => wrapText(`  - [+${f.points} pts] ${f.label}: ${f.detail}`).map((l) => ({ text: l })))),
    { text: '' },
    { text: 'RECOMMENDATIONS:', bold: true },
    ...data.risk.recommendations.flatMap((r, i) => wrapText(`  ${i + 1}. ${r}`).map((l) => ({ text: l }))),
    { text: '' },
    { text: `IDS ALERTS (${data.idsAlerts.length} total, ${data.idsAlerts.filter((a) => !a.resolved).length} open):`, bold: true },
    ...(data.idsAlerts.length === 0
      ? [{ text: '  - No IDS alerts recorded.' }]
      : data.idsAlerts.slice(0, 10).flatMap((a) =>
          wrapText(`  - [${a.severity.toUpperCase()}] ${a.alert_type} (${a.resolved ? 'Resolved' : 'Open'}): ${a.description}`).map((l) => ({ text: l }))
        )),
    { text: '' },
    { text: `RECENT LOGIN & SESSION ACTIVITY (${data.loginHistory.length} logins, ${data.sessions.filter((s) => s.is_active).length} active sessions):`, bold: true },
    ...(data.loginHistory.length === 0
      ? [{ text: '  - No login history recorded.' }]
      : data.loginHistory.slice(0, 10).map((l) => ({
          text: `  - ${new Date(l.created_at).toLocaleString()} | ${l.success ? 'OK' : 'FAIL'} | ${l.auth_method} | IP: ${l.ip_address || 'unknown'}`.slice(0, 88),
        }))),
  ];

  // Paginate lines (48 lines per US Letter page)
  const linesPerPage = 48;
  const pages: Array<Array<{ text: string; bold?: boolean }>> = [];
  for (let i = 0; i < rawLines.length; i += linesPerPage) {
    pages.push(rawLines.slice(i, i + linesPerPage));
  }

  // Construct valid PDF 1.4 object table
  const objects: string[] = [];
  const pageObjectIds: number[] = [];

  // 1: Catalog, 2: Pages, 3: Font Regular, 4: Font Bold
  objects.push('1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n');
  objects.push(''); // placeholder for Pages object (index 1 -> obj 2)
  objects.push('3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n');
  objects.push('4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>\nendobj\n');

  let nextObjId = 5;
  for (const pageLines of pages) {
    const contentStreamLines: string[] = ['BT', '48 750 Td'];
    for (const line of pageLines) {
      const fontRef = line.bold ? '/F2 10 Tf' : '/F1 9 Tf';
      contentStreamLines.push(fontRef);
      contentStreamLines.push(`(${escapePdfString(line.text)}) Tj`);
      contentStreamLines.push('0 -14 Td');
    }
    contentStreamLines.push('ET');
    const streamStr = contentStreamLines.join('\n');

    const contentObjId = nextObjId++;
    const pageObjId = nextObjId++;
    pageObjectIds.push(pageObjId);

    objects.push(
      `${contentObjId} 0 obj\n<< /Length ${streamStr.length} >>\nstream\n${streamStr}\nendstream\nendobj\n`
    );
    objects.push(
      `${pageObjId} 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents ${contentObjId} 0 R >>\nendobj\n`
    );
  }

  objects[1] = `2 0 obj\n<< /Type /Pages /Kids [${pageObjectIds.map((id) => `${id} 0 R`).join(' ')}] /Count ${pageObjectIds.length} >>\nendobj\n`;

  let pdf = '%PDF-1.4\n';
  const offsets: number[] = [0];
  for (const obj of objects) {
    offsets.push(pdf.length);
    pdf += obj;
  }

  const xrefStart = pdf.length;
  pdf += `xref\n0 ${objects.length + 1}\n`;
  pdf += '0000000000 65535 f \n';
  for (let i = 1; i <= objects.length; i++) {
    pdf += `${String(offsets[i]).padStart(10, '0')} 00000 n \n`;
  }
  pdf += `trailer\n<< /Size ${objects.length + 1} /Root 1 0 R >>\nstartxref\n${xrefStart}\n%%EOF`;

  const blob = new Blob([pdf], { type: 'application/pdf' });
  triggerBlobDownload(blob, `chakravyuh-security-report-${data.profile.username}.pdf`);
}

export function exportAccountDataJson(data: SecurityReportPayload) {
  const safeProfile = {
    id: data.profile.id,
    username: data.profile.username,
    email: data.profile.email,
    display_name: data.profile.display_name || null,
    role: data.profile.role,
    status: data.profile.status,
    app_lock_enabled: data.profile.app_lock_enabled,
    app_lock_timeout_sec: data.profile.app_lock_timeout_sec,
    webauthn_enabled: data.profile.webauthn_enabled,
    created_at: data.profile.created_at,
  };
  const payload = {
    exportedAt: new Date().toISOString(),
    application: 'Chakravyuh AI',
    profile: safeProfile,
    riskAssessment: data.risk,
    sessions: data.sessions,
    loginHistory: data.loginHistory,
    idsAlerts: data.idsAlerts,
    firewallEvents: data.firewallEvents,
  };
  const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
  triggerBlobDownload(blob, `chakravyuh-account-export-${data.profile.username}.json`);
}

export function exportEncryptedVaultBackup(profile: UserProfile, items: VaultItemRecord[]) {
  const backup = {
    format: 'chakravyuh-zk-vault-backup-v1',
    exportedAt: new Date().toISOString(),
    ownerUsername: profile.username,
    kdf: {
      salt: profile.vault_kdf_salt,
      iterations: profile.vault_kdf_iterations,
    },
    items: items.map((item) => ({
      label: item.label,
      item_type: item.item_type,
      folder_id: item.folder_id || null,
      category: item.category || null,
      aad_version: item.aad_version || 1,
      ciphertext: item.ciphertext,
      iv: item.iv,
      salt: item.salt,
      algorithm: item.algorithm,
      kdf_iterations: item.kdf_iterations,
      integrity_hash: item.integrity_hash,
      file_name: item.file_name,
      mime_type: item.mime_type,
      size_bytes: item.size_bytes,
      created_at: item.created_at,
    })),
  };
  const blob = new Blob([JSON.stringify(backup, null, 2)], { type: 'application/json' });
  triggerBlobDownload(blob, `chakravyuh-encrypted-vault-backup-${profile.username}.json`);
}
