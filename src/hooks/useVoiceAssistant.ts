import { useCallback, useRef, useState } from 'react';

type Msg = { role: 'user' | 'assistant'; content: string };

const SR: any =
  typeof window !== 'undefined'
    ? (window as any).SpeechRecognition || (window as any).webkitSpeechRecognition
    : undefined;

export function useVoiceAssistant(opts: {
  getToken: () => Promise<string | null>; // return your Supabase access_token
  language?: string; // 'en-IN', 'hi-IN', 'mr-IN', 'en-US'...
}) {
  const { getToken, language = 'en-IN' } = opts;
  const [listening, setListening] = useState(false);
  const [thinking, setThinking] = useState(false);
  const [speaking, setSpeaking] = useState(false);
  const [interim, setInterim] = useState('');
  const [messages, setMessages] = useState<Msg[]>([]);
  const [error, setError] = useState<string | null>(null);
  const messagesRef = useRef<Msg[]>([]);
  messagesRef.current = messages;

  const supported = typeof window !== 'undefined' && Boolean(SR) && 'speechSynthesis' in window;

  const stopSpeaking = useCallback(() => {
    window.speechSynthesis.cancel();
    setSpeaking(false);
  }, []);

  const speak = useCallback(
    (text: string) => {
      window.speechSynthesis.cancel();
      const u = new SpeechSynthesisUtterance(text.replace(/[*_`#>]/g, '').slice(0, 1200));
      u.lang = language;
      const voices = window.speechSynthesis.getVoices();
      const voice =
        voices.find((v) => v.lang === language) ||
        voices.find((v) => v.lang.startsWith(language.split('-')[0]));
      if (voice) u.voice = voice;
      u.onstart = () => setSpeaking(true);
      u.onend = () => setSpeaking(false);
      u.onerror = () => setSpeaking(false);
      window.speechSynthesis.speak(u);
    },
    [language]
  );

  const ask = useCallback(
    async (question: string) => {
      if (!question) return;
      setThinking(true);
      setError(null);
      const history = messagesRef.current.slice(-8);
      setMessages((m) => [...m, { role: 'user', content: question }]);
      try {
        const token = await getToken();
        const res = await fetch(`${import.meta.env.VITE_API_URL ?? ''}/api/ai/assistant`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
          body: JSON.stringify({ question, history, language }),
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || 'Request failed.');
        // Adjust this line to match what askPersonalSecurityAssistant returns.
        const answer = String(data.answer ?? data.reply ?? data.message ?? data.text ?? '');
        setMessages((m) => [...m, { role: 'assistant', content: answer }]);
        speak(answer);
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Assistant error.');
      } finally {
        setThinking(false);
      }
    },
    [getToken, language, speak]
  );

  const start = useCallback(() => {
    if (!SR) return;
    stopSpeaking(); // talking over the assistant interrupts it
    const rec = new SR();
    rec.lang = language;
    rec.interimResults = true;
    rec.continuous = false;
    rec.onstart = () => setListening(true);
    rec.onresult = (e: any) => {
      let text = '';
      let final = false;
      for (let i = e.resultIndex; i < e.results.length; i++) {
        text += e.results[i][0].transcript;
        if (e.results[i].isFinal) final = true;
      }
      setInterim(text);
      if (final) {
        setInterim('');
        void ask(text.trim());
      }
    };
    rec.onerror = (e: any) => {
      setError(e.error === 'not-allowed' ? 'Microphone permission denied.' : `Voice error: ${e.error}`);
      setListening(false);
    };
    rec.onend = () => setListening(false);
    rec.start();
  }, [language, ask, stopSpeaking]);

  return { supported, listening, thinking, speaking, interim, messages, error, start, stopSpeaking, ask };
}
