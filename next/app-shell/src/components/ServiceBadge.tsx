interface ServiceBadgeProps {
  name: string;
  size?: number;
}

const marks = [
  [/^(youtube|youtu\.be|googlevideo|ютуб)/, "#ff3047", <><rect y="4" width="24" height="16" rx="5" /><path fill="white" d="M10 8v8l7-4z" /></>],
  [/^(telegram|t\.me)/, "#30b4f4", <><circle cx="12" cy="12" r="12"/><path fill="white" d="M5 11.6 18 6q1-.4.8 1l-2.2 11q-.2 1-1.3.4l-5-3.8 5-5.3-6.7 4.3L5 12.5q-1-.4 0-.9"/></>],
  [/^discord/, "#8292ff", <path fillRule="evenodd" d="M5 5Q8 3.5 9.5 3.5l.5 1.3q2-.3 4 0l.5-1.3Q17 4 19 5q4 5 4 13l-5 2.5-1.5-2.2 2-1.2Q12 20 5.5 17l2 1.3L6 20.5 1 18Q1 10 5 5M6 12.5a2 2.4 0 1 0 4 0 2 2.4 0 1 0-4 0m8 0a2 2.4 0 1 0 4 0 2 2.4 0 1 0-4 0"/>],
  [/^instagram/, "#ff6297", <><g fill="none" stroke="currentColor" strokeWidth="2.3"><rect x="2" y="2" width="20" height="20" rx="6"/><circle cx="12" cy="12" r="4.7"/></g><circle cx="18" cy="6.4" r="1.4"/></>],
  [/^(twitter|x$|x\.com)/, "#eeeeee", <path fillRule="evenodd" d="M2 2h6l6 8 6.5-8H23l-8 9.5L23 22h-6.2l-6.3-8.3L3.5 22H1l8.4-9.9zM5.5 3.7 18 20.3h1.7L7.2 3.7z"/>],
  [/^facebook/, "#5096ff", <path d="M14 23V13h3.5l.6-4H14V6.8Q14 5 16 5h2.3V1.4Q17 1 15 1q-5 0-5 5v3H6v4h4v10z"/>],
  [/^whatsapp/, "#44dd88", <><path fill="none" stroke="currentColor" strokeWidth="2" d="M3.3 17A10 10 0 1 1 7 20.7L2 22z"/><path d="M7 7q1-1 2-.3l1.5 3-1.2 1.5q1 2.3 3.7 3.5l1.5-1.6 3.1 1.5q.5 3-3 3-6.5-1.8-8-8.2Q6.3 8 7 7"/></>],
  [/^twitch/, "#bc8cff", <path fillRule="evenodd" d="M4 1h19v14l-6 6h-5l-3 3H6v-3H1V6zm2 2v14h5v3l3-3h4l3-3V3zm5 4h2v6h-2zm5 0h2v6h-2z"/>],
  [/^tiktok/, "#72f4ed", <path d="M13 1h4q.6 5 6 6v4a10 10 0 0 1-6-2v7a7.5 7.5 0 1 1-8-7v4a3.5 3.5 0 1 0 4 3z"/>],
  [/^steam/, "#90c9ff", <><circle cx="16.5" cy="7.5" r="5" stroke="currentColor" strokeWidth="2" fill="none"/><circle cx="16.5" cy="7.5" r="3"/><path d="m1 12 7 3 4-6 4 4-6 5v1a4 4 0 0 1-8-1zm3 4a2.5 2.5 0 1 0 4 2z"/></>],
  [/^roblox/, "#eeeeee", <path fillRule="evenodd" d="M5 0 24 5 19 24 0 19zm5 9-1 5 5 1 1-5z"/>],
  [/^(gemini|google gemini)/, "#8ab4ff", <path d="M12 0Q13 11 24 12 13 13 12 24 11 13 0 12 11 11 12 0"/>],
  [/^google/, "#64a4ff", <path d="M22 10H12v4h6a6.5 6.5 0 1 1-1.4-6.5l3-3A10.7 10.7 0 1 0 22 10"/>],
  [/^cloudflare/, "#ff983e", <path d="M1 18v-3q0-3 4-3a7 7 0 0 1 14 1q4 0 4 5zm0-3h13v-1H1z"/>],
  [/^github/, "#eeeeee", <path d="M12 1a11 11 0 0 0-3 21.6V20q-4 1-5-3l-1-1q1-.6 3 1.5 1 1 3 .3l.7-1.7Q3 15 5 8L4.8 5Q6 4.8 9 6q3-1 6 0 3-1.2 4.2-1L19 8q2 7-4.7 8.1L15 18v4.6A11 11 0 0 0 12 1"/>],
  [/^linkedin/, "#55b6ff", <><circle cx="4" cy="4" r="2.4"/><path d="M2 8h4v14H2zm7 0h4v2q2-3 5-2 4 0 4 6v8h-4v-8q0-5-5-2v10H9z"/></>],
  [/^(anthropic|claude)/, "#ff9b72", <path d="M1 21 8 3h4l7 18h-4l-1.4-4H6.4L5 21zm7-8h4l-2-5zm7-10h3l6 16-2 2z"/>],
  [/^(chatgpt|openai)/, "#7ce4c7", <g stroke="currentColor" strokeWidth="1.8" fill="none">{[0,60,120,180,240,300].map(angle => <path key={angle} transform={`rotate(${angle} 12 12)`} d="M9 10V6a5 5 0 0 1 9-2L20 8"/>)}</g>],
] as const;
const HUES = [82, 150, 172, 196, 214, 236, 258, 280, 302, 326, 356, 22, 44];

/** Стабильный оттенок по имени: одна и та же строка — один и тот же цвет. */
function hueFor(name: string): number {
  let hash = 0;
  for (let index = 0; index < name.length; index += 1) {
    hash = (hash * 31 + name.charCodeAt(index)) % 100_000;
  }
  return HUES[hash % HUES.length];
}

/** Монограмма: первая буква первого слова и первого слова после разделителя. */
function initialsFor(name: string): string {
  const words = name.split(/[\s/._-]+/).filter((word) => word.length > 0);
  // Скобки и прочие знаки в начале слова в монограмму не годятся:
  // «Anthropic (Claude)» должно дать «AC», а не «A(».
  const letters = words
    .map((word) => word.match(/[\p{L}\p{N}]/u)?.[0])
    .filter((letter): letter is string => Boolean(letter));
  if (letters.length === 0) return "?";
  const first = letters[0];
  const second = letters.length > 1 ? letters[letters.length - 1] : "";
  return (first + second).toUpperCase();
}

export function ServiceBadge({ name, size = 34 }: ServiceBadgeProps) {
  const key = name.trim().toLowerCase().replace(/^www\./, "");
  const mark = marks.find(([match]) => match.test(key));
  if (mark) {
    return (
      <span className="svc-badge svc-badge--icon" aria-hidden="true" style={{ width: size, height: size, color: mark[1] }}>
        <svg viewBox="0 0 24 24" width="70%" height="70%" fill="currentColor">{mark[2]}</svg>
      </span>
    );
  }
  const hue = hueFor(name);
  return (
    <span
      className="svc-badge"
      aria-hidden="true"
      style={{
        width: size,
        height: size,
        fontSize: Math.round(size * 0.4),
        // Оттенок передаём переменной, остальное — в CSS: так значок
        // остаётся частью общей темы, а не отдельным стилем.
        ["--badge-hue" as string]: String(hue),
      }}
    >
      {initialsFor(name)}
    </span>
  );
}
