import { EventEmitter } from 'node:events';

export type RealtimeEventKind =
  | 'ids_alert'
  | 'firewall_event'
  | 'security_event'
  | 'login_event'
  | 'access_request'
  | 'user_updated'
  | 'lockdown_updated'
  | 'blocked_ip_updated'
  | 'ids_alert_resolved'
  | 'traffic_event'
  | 'security_config_updated'
  | 'system_error'
  | 'ai_proposal_updated';

export interface RealtimeAdminEvent<T = Record<string, unknown>> {
  id: string;
  kind: RealtimeEventKind;
  timestamp: string;
  payload: T;
}

class SecurityRealtimeBus extends EventEmitter {
  private sequence = 0;

  emitAdminEvent<T extends Record<string, unknown>>(kind: RealtimeEventKind, payload: T) {
    this.sequence += 1;
    const event: RealtimeAdminEvent<T> = {
      id: `${Date.now()}-${this.sequence}`,
      kind,
      timestamp: new Date().toISOString(),
      payload,
    };
    this.emit('admin:event', event);
    return event;
  }

  subscribeAdmin(listener: (event: RealtimeAdminEvent) => void): () => void {
    this.on('admin:event', listener);
    return () => {
      this.off('admin:event', listener);
    };
  }
}

export const realtimeBus = new SecurityRealtimeBus();
realtimeBus.setMaxListeners(100);
