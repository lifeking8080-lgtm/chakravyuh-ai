import { useEffect, useRef, useState } from 'react';
import {
  Bot,
  Send,
  Mic,
  MicOff,
  Volume2,
  VolumeX,
  Sparkles,
  Loader2,
  Trash2,
  ShieldCheck,
  AlertTriangle,
} from 'lucide-react';
import { apiRequest } from '@/lib/supabase';
import { generateAssistantReply } from '@/lib/securityEngine';
import type {
  UserProfile,
  RiskAssessment,
  LoginHistoryRecord,
  IdsAlertRecord,
  FirewallEventRecord,
  UserSessionRecord,
  UserSettingsRecord,
} from '@/lib/types';

interface SecurityAssistantProps {
  profile: UserProfile;
  settings: UserSettingsRecord | null;
  risk: RiskAssessment;
  loginHistory: LoginHistoryRecord[];
  idsAlerts: IdsAlertRecord[];
  firewallEvents: FirewallEventRecord[];
  sessions: UserSessionRecord[];
  vaultCount: number;
  passkeyCount: number;
}

interface ChatMessage {
  id: string;
  role: 'assistant' | 'user';
  text: string;
  timestamp: string;
  engineLabel?: string;
}

function FormattedAssistantMessage({ text }: { text: string }) {
  const lines = text.split('\n').filter((l) => l.trim().length > 0);
  return (
    <div className="space-y-1.5">
      {lines.map((line, idx) => {
        const match = line.match(/^(Verified Facts|Suspicious Indicators|Recommended Actions|Static URL Risk Assessment):\s*(.*)$/i);
        if (match) {
          const heading = match[1];
          const body = match[2];
          const badgeColor = /Suspicious/i.test(heading)
            ? 'text-amber-600 dark:text-amber-300'
            : /Recommended/i.test(heading)
            ? 'text-emerald-600 dark:text-emerald-300'
            : 'text-cyan-600 dark:text-cyan-300';
          return (
            <div key={idx}>
              <span className={`font-bold ${badgeColor}`}>{heading}:</span>{' '}
              <span>{body}</span>
            </div>
          );
        }
        return <div key={idx}>{line}</div>;
      })}
    </div>
  );
}

export function SecurityAssistant(props: SecurityAssistantProps) {
  const voiceSupported =
    typeof window !== 'undefined' &&
    Boolean(
      (window as unknown as { SpeechRecognition?: unknown }).SpeechRecognition ||
        (window as unknown as { webkitSpeechRecognition?: unknown }).webkitSpeechRecognition
    );
  const voiceEnabled = props.settings?.voice_assistant_enabled ?? true;
  const language = props.settings?.assistant_language || 'en-US';
  const scrollRef = useRef<HTMLDivElement | null>(null);

  const [autoSpeak, setAutoSpeak] = useState<boolean>(Boolean(props.settings?.auto_speak_replies));
  const [messages, setMessages] = useState<ChatMessage[]>([
    {
      id: 'welcome',
      role: 'assistant',
      text:
        `Verified Facts: Connected to live telemetry for @${props.profile.username}. Current Risk Score is ${props.risk.riskScore}/100 (${props.risk.riskLevel.toUpperCase()}) with ${props.idsAlerts.filter((a) => !a.resolved).length} open IDS alert(s) and ${props.vaultCount} encrypted Vault item(s).\n` +
        `Suspicious Indicators: ${props.risk.factors[0]?.label || 'No active penalty factors currently flagged.'}\n` +
        `Recommended Actions: Ask naturally about alerts, recent logins, suspicious URLs (paste any link), unsafe attachments, or follow up on any previous reply.`,
      timestamp: new Date().toLocaleTimeString(),
      engineLabel: 'Telemetry Grounded',
    },
  ]);
  const [input, setInput] = useState('');
  const [sending, setSending] = useState(false);
  const [listening, setListening] = useState(false);
  const [voiceError, setVoiceError] = useState('');
  const [aiStatusNotice, setAiStatusNotice] = useState<{
    available: boolean;
    providerLabel: string;
    error: string | null;
  } | null>(null);

  useEffect(() => {
    if (scrollRef.current) {
      scrollRef.current.scrollTop = scrollRef.current.scrollHeight;
    }
  }, [messages, sending]);

  const speakText = (text: string) => {
    if (typeof window !== 'undefined' && 'speechSynthesis' in window) {
      window.speechSynthesis.cancel();
      const utterance = new SpeechSynthesisUtterance(text);
      utterance.lang = language;
      window.speechSynthesis.speak(utterance);
    }
  };

  const stopSpeaking = () => {
    if (typeof window !== 'undefined' && 'speechSynthesis' in window) {
      window.speechSynthesis.cancel();
    }
  };

  const sendQuery = async (rawQuestion: string) => {
    const q = rawQuestion.trim();
    if (!q || sending) return;

    setVoiceError('');
    const userMsg: ChatMessage = {
      id: `u-${Date.now()}`,
      role: 'user',
      text: q,
      timestamp: new Date().toLocaleTimeString(),
    };

    const nextHistory = [...messages, userMsg];
    setMessages(nextHistory);
    setInput('');
    setSending(true);

    try {
      const apiHistory = nextHistory
        .filter((m) => m.id !== 'welcome')
        .slice(-8)
        .map((m) => ({ role: m.role, content: m.text }));

      const res = await apiRequest<{
        reply: string;
        aiAvailable?: boolean;
        engineMode: 'groq' | 'gemini' | 'openai' | 'deterministic_baseline' | 'groq_llm' | 'openai_llm' | 'deterministic_rule_engine';
        modelUsed: string;
        aiError?: string | null;
      }>('/api/ai/assistant', {
        method: 'POST',
        body: JSON.stringify({
          question: q,
          history: apiHistory,
          language,
        }),
      });

      let replyText = '';
      let engineLabel = 'Non-LLM Baseline Telemetry';

      if (res.ok && res.data?.reply) {
        replyText = res.data.reply;
        const mode = res.data.engineMode;
        const available = res.data.aiAvailable ?? (mode !== 'deterministic_baseline' && mode !== 'deterministic_rule_engine');
        if (mode === 'groq' || mode === 'groq_llm') {
          engineLabel = `Groq AI (${res.data.modelUsed})`;
        } else if (mode === 'gemini') {
          engineLabel = `Gemini AI (${res.data.modelUsed})`;
        } else if (mode === 'openai' || mode === 'openai_llm') {
          engineLabel = `OpenAI (${res.data.modelUsed})`;
        } else {
          engineLabel = 'Non-LLM Baseline Telemetry';
        }
        setAiStatusNotice({
          available,
          providerLabel: engineLabel,
          error: res.data.aiError || null,
        });
      } else {
        engineLabel = 'Browser Fallback (Gateway Offline)';
        setAiStatusNotice({
          available: false,
          providerLabel: engineLabel,
          error: res.error || 'Security Gateway unreachable — displaying client-side telemetry only.',
        });
        replyText = generateAssistantReply(q, {
          profile: props.profile,
          risk: props.risk,
          loginHistory: props.loginHistory,
          idsAlerts: props.idsAlerts,
          firewallEvents: props.firewallEvents,
          sessions: props.sessions,
          vaultCount: props.vaultCount,
          passkeyCount: props.passkeyCount,
        });
      }

      const botMsg: ChatMessage = {
        id: `b-${Date.now() + 1}`,
        role: 'assistant',
        text: replyText,
        timestamp: new Date().toLocaleTimeString(),
        engineLabel,
      };

      setMessages((prev) => [...prev, botMsg]);
      if (autoSpeak && voiceEnabled) {
        speakText(replyText);
      }
    } finally {
      setSending(false);
    }
  };

  const handleVoiceInput = () => {
    setVoiceError('');
    if (!voiceEnabled) {
      setVoiceError('Voice Assistant is disabled in Settings -> AI, Alerts & Theme.');
      return;
    }

    const SpeechRecognitionCtor =
      (
        window as unknown as {
          SpeechRecognition?: new () => {
            lang: string;
            onresult: (e: { results: ArrayLike<ArrayLike<{ transcript: string }>> }) => void;
            onerror: () => void;
            onend: () => void;
            start: () => void;
          };
        }
      ).SpeechRecognition ||
      (
        window as unknown as {
          webkitSpeechRecognition?: new () => {
            lang: string;
            onresult: (e: { results: ArrayLike<ArrayLike<{ transcript: string }>> }) => void;
            onerror: () => void;
            onend: () => void;
            start: () => void;
          };
        }
      ).webkitSpeechRecognition;

    if (!SpeechRecognitionCtor) {
      setVoiceError('Speech Recognition is not supported by this browser. Type your question below.');
      return;
    }

    try {
      const recognition = new SpeechRecognitionCtor();
      recognition.lang = language;
      setListening(true);
      recognition.onresult = (event) => {
        const transcript = event.results[0]?.[0]?.transcript || '';
        if (transcript) void sendQuery(transcript);
      };
      recognition.onerror = () => {
        setListening(false);
        setVoiceError('Microphone capture failed or permission was denied.');
      };
      recognition.onend = () => setListening(false);
      recognition.start();
    } catch {
      setListening(false);
      setVoiceError('Unable to start browser speech recognition.');
    }
  };

  const quickPrompts = [
    'Explain my current security status',
    'Check my recent logins for anomalies',
    'Explain any open IDS alerts',
    'How do I spot phishing or unsafe files?',
    'Check http://login-verify.tk/confirm-otp',
  ];

  return (
    <div className="rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-6 flex flex-col h-[590px]">
      <div className="flex flex-wrap items-center justify-between gap-3 pb-4 border-b border-slate-200 dark:border-slate-800">
        <div className="flex items-center gap-3">
          <div className="p-2.5 rounded-xl bg-emerald-500/10 border border-emerald-500/25">
            <Bot className="w-5 h-5 text-emerald-600 dark:text-emerald-400" />
          </div>
          <div>
            <h3 className="font-bold text-base">Personal AI Security Assistant</h3>
            <p className="text-xs text-slate-500">
              Scoped to @{props.profile.username} &bull; {language} &bull;{' '}
              {voiceSupported ? 'Voice & Text Ready' : 'Text Mode'}
            </p>
          </div>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => {
              if (autoSpeak) stopSpeaking();
              setAutoSpeak((v) => !v);
            }}
            title="Toggle automatic voice replies"
            className={`inline-flex items-center gap-1.5 text-xs px-2.5 py-1.5 rounded-lg border ${
              autoSpeak
                ? 'bg-cyan-500/10 border-cyan-500/30 text-cyan-700 dark:text-cyan-300'
                : 'border-slate-200 dark:border-slate-800 text-slate-500'
            }`}
          >
            {autoSpeak ? <Volume2 className="w-3.5 h-3.5" /> : <VolumeX className="w-3.5 h-3.5" />}
            Auto-Speak
          </button>
          <button
            type="button"
            onClick={() => setMessages((prev) => prev.slice(0, 1))}
            title="Clear conversation"
            className="p-1.5 rounded-lg border border-slate-200 dark:border-slate-800 text-slate-500 hover:text-red-500"
          >
            <Trash2 className="w-3.5 h-3.5" />
          </button>
          <span className="inline-flex items-center gap-1 text-xs px-2.5 py-1 rounded-full bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 font-medium">
            <Sparkles className="w-3.5 h-3.5" />
            Verified Telemetry
          </span>
        </div>
      </div>

      <div className="mt-2 px-3 py-1.5 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-[11px] text-slate-500 flex items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <ShieldCheck className="w-3.5 h-3.5 text-cyan-500 shrink-0" />
          <span>
            Distinguishes <strong>Verified Facts</strong>, <strong>Suspicious Indicators</strong>, and{' '}
            <strong>Recommended Actions</strong>. Uses only your authorized telemetry.
          </span>
        </div>
        {aiStatusNotice && (
          <span
            className={`px-2 py-0.5 rounded-full text-[10px] font-semibold shrink-0 ${
              aiStatusNotice.available
                ? 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300'
                : 'bg-amber-500/15 text-amber-700 dark:text-amber-300'
            }`}
          >
            {aiStatusNotice.providerLabel}
          </span>
        )}
      </div>

      {aiStatusNotice && !aiStatusNotice.available && (
        <div className="mt-2 p-2.5 rounded-xl bg-amber-500/10 border border-amber-500/30 text-amber-800 dark:text-amber-200 text-xs flex items-start gap-2">
          <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5 text-amber-500" />
          <div>
            <strong>AI Generative Engine Unavailable:</strong>{' '}
            {aiStatusNotice.error || 'Configured LLM provider did not respond.'} Showing factual baseline telemetry only.
          </div>
        </div>
      )}

      {voiceError && (
        <div className="mt-2 p-2.5 rounded-xl bg-amber-500/10 border border-amber-500/25 text-amber-800 dark:text-amber-200 text-xs">
          {voiceError}
        </div>
      )}

      <div ref={scrollRef} className="flex-1 overflow-y-auto py-4 space-y-3 pr-1">
        {messages.map((m) => (
          <div
            key={m.id}
            className={`flex flex-col max-w-[88%] ${
              m.role === 'user' ? 'ml-auto items-end' : 'mr-auto items-start'
            }`}
          >
            <div
              className={`px-4 py-3 rounded-2xl text-xs leading-relaxed ${
                m.role === 'user'
                  ? 'bg-cyan-600 text-white whitespace-pre-line'
                  : 'bg-slate-100 dark:bg-slate-800 text-slate-800 dark:text-slate-100'
              }`}
            >
              {m.role === 'assistant' ? (
                <FormattedAssistantMessage text={m.text} />
              ) : (
                m.text
              )}
            </div>
            <div className="flex items-center gap-2 mt-1 text-[10px] text-slate-400">
              <span>{m.timestamp}</span>
              {m.engineLabel && <span>&bull; {m.engineLabel}</span>}
              {m.role === 'assistant' && (
                <button
                  type="button"
                  onClick={() => speakText(m.text)}
                  title="Read aloud"
                  className="hover:text-cyan-500"
                >
                  <Volume2 className="w-3 h-3" />
                </button>
              )}
            </div>
          </div>
        ))}
        {sending && (
          <div className="mr-auto flex items-center gap-2 px-4 py-2.5 rounded-2xl bg-slate-100 dark:bg-slate-800 text-xs text-slate-500">
            <Loader2 className="w-3.5 h-3.5 animate-spin text-cyan-500" />
            Analyzing authorized security telemetry...
          </div>
        )}
      </div>

      <div className="flex flex-wrap gap-1.5 pb-3">
        {quickPrompts.map((qp) => (
          <button
            key={qp}
            type="button"
            disabled={sending}
            onClick={() => void sendQuery(qp)}
            className="text-[11px] px-2.5 py-1 rounded-full bg-slate-100 dark:bg-slate-800 hover:bg-cyan-500/15 hover:text-cyan-700 dark:hover:text-cyan-300 transition-colors"
          >
            {qp}
          </button>
        ))}
      </div>

      <form
        onSubmit={(e) => {
          e.preventDefault();
          void sendQuery(input);
        }}
        className="flex items-center gap-2 pt-3 border-t border-slate-200 dark:border-slate-800"
      >
        <button
          type="button"
          onClick={handleVoiceInput}
          disabled={!voiceEnabled || sending}
          title={voiceSupported ? 'Speak security query' : 'Voice input unsupported in this browser'}
          className={`p-2.5 rounded-xl border transition-colors ${
            listening
              ? 'bg-red-500/15 border-red-500 text-red-500'
              : 'border-slate-300 dark:border-slate-700 text-slate-500 hover:text-cyan-500 disabled:opacity-40'
          }`}
        >
          {listening ? <MicOff className="w-4 h-4" /> : <Mic className="w-4 h-4" />}
        </button>
        <input
          type="text"
          value={input}
          onChange={(e) => setInput(e.target.value)}
          placeholder="Ask about alerts, suspicious URLs, unsafe files, logins, or follow up..."
          className="flex-1 px-3.5 py-2.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-xs focus:outline-none focus:border-cyan-500"
        />
        <button
          type="submit"
          disabled={sending || !input.trim()}
          className="px-4 py-2.5 rounded-xl bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-white text-xs font-semibold inline-flex items-center gap-1.5"
        >
          {sending ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Send className="w-3.5 h-3.5" />}
          Ask
        </button>
      </form>
    </div>
  );
}
