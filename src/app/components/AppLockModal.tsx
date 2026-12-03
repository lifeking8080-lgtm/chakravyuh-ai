import { useState } from 'react';
import { Lock, Unlock, LogOut, AlertCircle } from 'lucide-react';
import { verifyAppLockPin } from '@/lib/crypto';
import type { UserProfile } from '@/lib/types';

interface AppLockModalProps {
  profile: UserProfile;
  onUnlock: () => void;
  onSignOut: () => void;
}

export function AppLockModal({ profile, onUnlock, onSignOut }: AppLockModalProps) {
  const [pin, setPin] = useState('');
  const [error, setError] = useState('');
  const [verifying, setVerifying] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    if (!profile.app_lock_enabled || !profile.app_lock_pin_hash || !profile.app_lock_salt) {
      setError('App Lock is enabled but no valid PIN is configured. Sign out and contact support or reset the App Lock from a trusted session.');
      return;
    }
    if (!/^\d{4,8}$/.test(pin)) {
      setError('Enter your 4–8 digit App Lock PIN.');
      return;
    }

    setVerifying(true);
    try {
      const valid = await verifyAppLockPin(pin, profile.app_lock_pin_hash, profile.app_lock_salt);
      if (!valid) {
        setError('Incorrect App Lock PIN.');
        setPin('');
        return;
      }
      setPin('');
      onUnlock();
    } finally {
      setVerifying(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 bg-slate-950/90 backdrop-blur-md flex items-center justify-center p-4">
      <div className="max-w-sm w-full rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-6 shadow-2xl">
        <div className="flex items-center gap-3 mb-4">
          <div className="p-2.5 rounded-xl bg-purple-500/10 border border-purple-500/30">
            <Lock className="w-6 h-6 text-purple-500" />
          </div>
          <div>
            <h2 className="text-lg font-bold text-slate-900 dark:text-white">Session Locked</h2>
            <p className="text-xs text-slate-500">@{profile.username}</p>
          </div>
        </div>

        <p className="text-xs text-slate-600 dark:text-slate-400 mb-4">
          Enter your App Lock PIN to resume your Chakravyuh AI workspace.
        </p>

        {error && (
          <div className="mb-4 p-3 rounded-xl bg-red-500/10 border border-red-500/30 text-red-600 dark:text-red-300 text-xs flex items-center gap-2">
            <AlertCircle className="w-4 h-4 shrink-0" />
            <span>{error}</span>
          </div>
        )}

        <form onSubmit={handleSubmit} className="space-y-4">
          <input
            type="password"
            inputMode="numeric"
            autoFocus
            required
            value={pin}
            onChange={(e) => setPin(e.target.value)}
            placeholder="Enter 4–8 digit PIN"
            className="w-full px-4 py-3 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-center text-lg tracking-[0.4em] font-mono focus:outline-none focus:border-purple-500"
          />

          <button
            type="submit"
            disabled={verifying}
            className="w-full py-3 rounded-xl bg-purple-600 hover:bg-purple-500 text-white font-semibold text-sm flex items-center justify-center gap-2"
          >
            <Unlock className="w-4 h-4" />
            {verifying ? 'Verifying...' : 'Unlock Session'}
          </button>
        </form>

        <button
          type="button"
          onClick={onSignOut}
          className="mt-4 w-full py-2 text-xs text-slate-500 hover:text-red-500 inline-flex items-center justify-center gap-1.5"
        >
          <LogOut className="w-3.5 h-3.5" />
          Sign Out Completely
        </button>
      </div>
    </div>
  );
}
