import {
  siAdguard, siAmazon, siAnthropic, siApple, siBittorrent, siCloudflare, siCoursera,
  siDiscord, siDuolingo, siEbay, siEpicgames, siFacebook, siFandom, siGcore, siGithub,
  siInstagram, siItchdotio, siMedium, siMullvad, siNetflix, siNotion, siObsidian, siOpenai,
  siPatreon, siPinterest, siProtonmail, siReddit, siRiotgames, siRoblox, siSignal, siSlack,
  siSnapchat, siSoundcloud, siSpeedtest, siSpotify, siSteam, siSurfshark, siTelegram,
  siTiktok, siTorproject, siTwitch, siUbisoft, siVencord, siViber, siVimeo, siWhatsapp,
  siWikimediafoundation, siX, siYoutube, siZoom, type SimpleIcon,
} from "simple-icons";
import claude from "@lobehub/icons-static-svg/icons/claude-color.svg";
import deepseek from "@lobehub/icons-static-svg/icons/deepseek-color.svg";
import gemini from "@lobehub/icons-static-svg/icons/gemini-color.svg";
import google from "@lobehub/icons-static-svg/icons/google-color.svg";
import grok from "@lobehub/icons-static-svg/icons/grok.svg";
import microsoft from "@lobehub/icons-static-svg/icons/microsoft-color.svg";
import perplexity from "@lobehub/icons-static-svg/icons/perplexity-color.svg";
import yandex from "@lobehub/icons-static-svg/icons/yandex.svg";
import { IconGlobe, IconServer } from "./Icons";

const white = "#f5f5f5";
const marks = new Map<string, [SimpleIcon, string?]>([
  ["youtube", [siYoutube]], ["twitch", [siTwitch, "#ac78ff"]], ["netflix", [siNetflix]], ["vimeo", [siVimeo]],
  ["instagram", [siInstagram, "#ff5187"]], ["facebook", [siFacebook, "#4492ff"]], ["x", [siX, white]],
  ["tiktok", [siTiktok, white]], ["reddit", [siReddit]], ["pinterest", [siPinterest, "#ef3445"]],
  ["snapchat", [siSnapchat]], ["chatgpt", [siOpenai, white]], ["anthropic", [siAnthropic, white]],
  ["discord", [siDiscord, "#8590ff"]], ["telegram", [siTelegram]], ["whatsapp", [siWhatsapp]],
  ["signal", [siSignal, "#638dff"]], ["viber", [siViber, "#9b8cff"]], ["slack", [siSlack, white]], ["zoom", [siZoom, "#5398ff"]],
  ["steam", [siSteam, white]], ["roblox", [siRoblox, white]], ["epic games", [siEpicgames, white]],
  ["riot games", [siRiotgames]], ["ubisoft", [siUbisoft, white]], ["itch.io", [siItchdotio]],
  ["spotify", [siSpotify]], ["soundcloud", [siSoundcloud]], ["notion", [siNotion, white]],
  ["github", [siGithub, white]], ["proton mail", [siProtonmail, "#a493ff"]], ["amazon", [siAmazon]],
  ["ebay", [siEbay, white]], ["medium", [siMedium, white]], ["patreon", [siPatreon, white]],
  ["speedtest", [siSpeedtest, white]], ["coursera", [siCoursera, "#5398ff"]], ["duolingo", [siDuolingo]],
  ["tor project", [siTorproject, "#bd8adb"]], ["mullvad", [siMullvad, "#efba54"]], ["cloudflare", [siCloudflare]],
  ["apple", [siApple, white]], ["торренты", [siBittorrent, white]], ["obsidian", [siObsidian, "#976eff"]],
  ["fandom", [siFandom]], ["vencord", [siVencord]], ["adguard", [siAdguard]], ["gcore", [siGcore]],
  ["surfshark dns", [siSurfshark]], ["wikimedia dns", [siWikimediafoundation, white]],
]);

const images = new Map<string, string>([
  ["linkedin", "/services/linkedin.svg"], ["claude", claude], ["deepseek", deepseek], ["gemini", gemini],
  ["google", google], ["grok", grok], ["microsoft store", microsoft], ["perplexity", perplexity], ["яндекс", yandex],
  ["rutracker", "/services/rutracker.org.png"], ["bbc", "/services/bbc.com.png"], ["quad9", "/services/quad9.net.png"],
  ["opendns", "/services/opendns.com.png"], ["bi.zone", "/services/bi.zone.png"], ["dns4eu", "/services/joindns4.eu.png"],
  ["cleanbrowsing", "/services/cleanbrowsing.org.png"], ["control d", "/services/controld.com.png"],
  ["dns.sb", "/services/dns.sb.png"], ["dnsdoh.art", "/services/dnsdoh.art.jpg"], ["ultradns", "/services/ultradns.com.png"],
  ["cz.nic", "/services/nic.cz.png"], ["cira canadian shield", "/services/cira.ca.png"], ["freifunk münchen", "/services/ffmuc.net.png"],
  ["dnsforge.de", "/services/dnsforge.de.png"], ["comss dns", "/services/comss.one.png"], ["astracat", "/services/astracat.network.png"],
  ["geohide", "/services/geohide.ru.png"], ["dns-ai", "/services/dns-ai.ru.png"],
]);

const aliases = new Map([
  ["twitter/x", "x"], ["twitter (x)", "x"], ["twitter", "x"], ["x.com", "x"], ["t.me", "telegram"],
  ["youtu.be", "youtube"], ["ютуб", "youtube"], ["google бэкенд", "google"], ["google dns", "google"],
  ["google gemini", "gemini"], ["openai", "chatgpt"], ["anthropic (claude)", "claude"],
  ["riot/valorant", "riot games"], ["riot / valorant", "riot games"], ["яндекс dns", "яндекс"],
  ["яндекс безопасный", "яндекс"], ["яндекс семейный", "яндекс"], ["adguard семейный", "adguard"],
  ["dns4eu защитный", "dns4eu"], ["control d без рекламы", "control d"],
]);

export function ServiceBadge({ name, size = 34 }: { name: string; size?: number }) {
  const normalized = name.trim().toLowerCase().replace(/^www\./, "");
  const key = aliases.get(normalized) ?? normalized;
  const [mark, tint] = marks.get(key) ?? [];
  const image = images.get(key);
  const side = Math.round(size * 0.69);
  const Fallback = ["dns.watch", "stormycloud", "zapret dns"].includes(key) ? IconServer : IconGlobe;
  return (
    <span className="svc-badge" aria-hidden="true" style={{ width: size, height: size, color: mark && (tint ?? `#${mark.hex}`) }}>
      {mark ? (
        <svg viewBox="0 0 24 24" width={side} height={side} fill="currentColor">
          <path d={mark.path} />
        </svg>
      ) : image ? (
        <img src={image} alt="" width={side} height={side} className={key === "linkedin" ? "svc-badge__linkedin" : key === "grok" || key === "яндекс" ? "svc-badge__light" : undefined} />
      ) : <Fallback size={side - 2} />}
    </span>
  );
}
