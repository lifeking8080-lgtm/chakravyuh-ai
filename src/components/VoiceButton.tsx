import { useVoiceAssistant } from '../hooks/useVoiceAssistant';

export default function VoiceButton({ getToken }: { getToken: () => Promise<string | null> }) {
  const v = useVoiceAssistant({ getToken, language: 'en-IN' });

  if (!v.supported) {
    return <p className="text-sm text-gray-400">Voice needs Chrome, Edge or Safari.</p>;
  }

  const label = v.listening ? 'Listening…' : v.thinking ? 'Thinking…' : v.speaking ? 'Tap to interrupt' : '🎙 Ask by voice';

  return (
    <div className="space-y-2">
      <button
        onClick={v.speaking ? v.stopSpeaking : v.start}
        disabled={v.listening || v.thinking}
        className="rounded-full bg-cyan-600 px-5 py-2 text-white disabled:opacity-60"
      >
        {label}
      </button>
      {v.interim && <p className="text-sm italic text-gray-400">{v.interim}</p>}
      {v.error && <p className="text-sm text-red-400">{v.error}</p>}
      {v.messages.slice(-4).map((m, i) => (
        <p key={i} className={m.role === 'user' ? 'text-gray-300' : 'text-cyan-300'}>
          {m.role === 'user' ? 'You: ' : 'AI: '}
          {m.content}
        </p>
      ))}
    </div>
  );
}
