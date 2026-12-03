import { useState } from 'react';
import { Bot, Send, Mic, MicOff, Volume2, Sparkles } from 'lucide-react';
import { generateAssistantReply } from '@/lib/securityEngine';
import type {
  UserProfile,
  RiskAssessment,
  LoginHistoryRecord,
  IdsAlertRecord,
  FirewallEventRecord,
  UserSessionRecord,
} from '@/lib/types';

interface SecurityAssistantProps {
  profile: UserProfile;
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
}

export function SecurityAssistant(props: SecurityAssistantProps) {
  const [messages, setMessages] = useState<ChatMessage[]>([
    {
      id: 'welcome',
      role: 'assistant',
      text: `Hello @${props.profile.username}. I am your Personal Chakravyuh AI Security Assistant. I analyze your live account telemetry (Risk Score: ${props.risk.riskScore}/100 — ${props.risk.riskLevel.toUpperCase()}) and answer questions about your sessions, IDS alerts, vault encryption, and hardening steps.`,
      timestamp: new Date().toLocaleTimeString(),
    },
  ]);
  const [input, setInput] = useState('');
  const [listening, setListening] = useState(false);

  const sendQuery = (rawQuestion: string) => {
    const q = rawQuestion.trim();
    if (!q) return;

    const userMsg: ChatMessage = {
      id: `u-${Date.now()}`,
      role: 'user',
      text: q,
      timestamp: new Date().toLocaleTimeString(),
    };

    const replyText = generateAssistantReply(q, {
      profile: props.profile,
      risk: props.risk,
      loginHistory: props.loginHistory,
      idsAlerts: props.idsAlerts,
      firewallEvents: props.firewallEvents,
      sessions: props.sessions,
      vaultCount: props.vaultCount,
      passkeyCount: props.passkeyCount,
    });

    const botMsg: ChatMessage = {
      id: `b-${Date.now() + 1}`,
      role: 'assistant',
      text: replyText,
      timestamp: new Date().toLocaleTimeString(),
    };

    setMessages((prev) => [...prev, userMsg, botMsg]);
    setInput('');
  };

  const handleVoiceInput = () => {
    const SpeechRecognitionCtor =
      (window as unknown as { SpeechRecognition?: new () => { lang: string; onresult: (e: { results: ArrayLike<ArrayLike<{ transcript: string }>> }) => void; onend: () => void; start: () => void } }).SpeechRecognition ||
      (window as unknown as { webkitSpeechRecognition?: new () => { lang: string; onresult: (e: { results: ArrayLike<ArrayLike<{ transcript: string }>> }) => void; onend: () => void; start: () => void } }).webkitSpeechRecognition;

    if (!SpeechRecognitionCtor) {
      sendQuery('What is my current security status?');
      return;
    }

    const recognition = new SpeechRecognitionCtor();
    recognition.lang = 'en-US';
    setListening(true);
    recognition.onresult = (event) => {
      const transcript = event.results[0]?.[0]?.transcript || '';
      if (transcript) sendQuery(transcript);
    };
    recognition.onend = () => setListening(false);
    recognition.start();
  };

  const speakText = (text: string) => {
    if ('speechSynthesis' in window) {
      window.speechSynthesis.cancel();
      const utterance = new SpeechSynthesisUtterance(text);
      window.speechSynthesis.speak(utterance);
    }
  };

  const quickPrompts = [
    'What is my security status?',
    'Summarize my recent logins',
    'Are there any IDS alerts?',
    'How can I harden my account?',
    'Explain my vault encryption',
  ];

  return (
    <div className="rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 p-6 flex flex-col h-[560px]">
      <div className="flex items-center justify-between pb-4 border-b border-slate-200 dark:border-slate-800">
        <div className="flex items-center gap-3">
          <div className="p-2.5 rounded-xl bg-emerald-500/10 border border-emerald-500/25">
            <Bot className="w-5 h-5 text-emerald-600 dark:text-emerald-400" />
          </div>
          <div>
            <h3 className="font-bold text-base">Personal AI Security Assistant</h3>
            <p className="text-xs text-slate-500">
              Scoped strictly to @{props.profile.username}&apos;s telemetry &bull; Browser Speech API supported
            </p>
          </div>
        </div>
        <span className="inline-flex items-center gap-1 text-xs px-2.5 py-1 rounded-full bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 font-medium">
          <Sparkles className="w-3.5 h-3.5" />
          Telemetry Grounded
        </span>
      </div>

      <div className="flex-1 overflow-y-auto py-4 space-y-3 pr-1">
        {messages.map((m) => (
          <div
            key={m.id}
            className={`flex flex-col max-w-[85%] ${
              m.role === 'user' ? 'ml-auto items-end' : 'mr-auto items-start'
            }`}
          >
            <div
              className={`px-4 py-3 rounded-2xl text-xs leading-relaxed whitespace-pre-line ${
                m.role === 'user'
                  ? 'bg-cyan-600 text-white'
                  : 'bg-slate-100 dark:bg-slate-800 text-slate-800 dark:text-slate-100'
              }`}
            >
              {m.text}
            </div>
            <div className="flex items-center gap-2 mt-1 text-[10px] text-slate-400">
              <span>{m.timestamp}</span>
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
      </div>

      <div className="flex flex-wrap gap-1.5 pb-3">
        {quickPrompts.map((qp) => (
          <button
            key={qp}
            type="button"
            onClick={() => sendQuery(qp)}
            className="text-[11px] px-2.5 py-1 rounded-full bg-slate-100 dark:bg-slate-800 hover:bg-cyan-500/15 hover:text-cyan-700 dark:hover:text-cyan-300 transition-colors"
          >
            {qp}
          </button>
        ))}
      </div>

      <form
        onSubmit={(e) => {
          e.preventDefault();
          sendQuery(input);
        }}
        className="flex items-center gap-2 pt-3 border-t border-slate-200 dark:border-slate-800"
      >
        <button
          type="button"
          onClick={handleVoiceInput}
          title="Voice query"
          className={`p-2.5 rounded-xl border transition-colors ${
            listening
              ? 'bg-red-500/15 border-red-500 text-red-500'
              : 'border-slate-300 dark:border-slate-700 text-slate-500 hover:text-cyan-500'
          }`}
        >
          {listening ? <MicOff className="w-4 h-4" /> : <Mic className="w-4 h-4" />}
        </button>
        <input
          type="text"
          value={input}
          onChange={(e) => setInput(e.target.value)}
          placeholder="Ask about your risk score, logins, IDS alerts, or vault..."
          className="flex-1 px-3.5 py-2.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-xs focus:outline-none focus:border-cyan-500"
        />
        <button
          type="submit"
          className="px-4 py-2.5 rounded-xl bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-semibold inline-flex items-center gap-1.5"
        >
          <Send className="w-3.5 h-3.5" />
          Ask
        </button>
      </form>
    </div>
  );
}
