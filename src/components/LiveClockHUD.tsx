import React, { useState, useEffect } from 'react';
import { Clock } from 'lucide-react';

interface LiveClockHUDProps {
  lang: 'ar' | 'en';
}

export const LiveClockHUD: React.FC<LiveClockHUDProps> = ({ lang }) => {
  const isAr = lang === 'ar';
  const [time, setTime] = useState<Date>(new Date());
  const [isUtcMode, setIsUtcMode] = useState<boolean>(true);

  useEffect(() => {
    const timer = setInterval(() => {
      setTime(new Date());
    }, 1000);
    return () => clearInterval(timer);
  }, []);

  const formatUtcTime = (d: Date) => {
    const pad = (n: number) => String(n).padStart(2, '0');
    return `${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())} UTC`;
  };

  const formatLocalTime = (d: Date) => {
    return d.toLocaleTimeString(isAr ? 'ar-SA' : 'en-US', {
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
      hour12: false,
    });
  };

  return (
    <button
      type="button"
      onClick={() => setIsUtcMode(!isUtcMode)}
      className="h-7 px-2 inline-flex items-center gap-1.5 text-[11px] font-mono text-slate-400 hover:text-slate-200 hover:bg-slate-800/70 rounded-md transition-colors cursor-pointer whitespace-nowrap shrink-0 tabular-nums"
      title={isAr ? 'تبديل بين توقيت UTC والمحلي' : 'Toggle UTC / Local Time'}
    >
      <Clock className="w-3.5 h-3.5 text-slate-500 shrink-0" />
      <span>{isUtcMode ? formatUtcTime(time) : formatLocalTime(time)}</span>
    </button>
  );
};
