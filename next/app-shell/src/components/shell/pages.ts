import type { JSX } from "react";
import {
  IconCloudflare,
  IconChart,
  IconGlobe,
  IconSearch,
  IconSend,
  IconShield,
  IconUnlock,
} from "../Icons";

export type PageId = "bypass" | "hosts" | "check" | "logs" | "dns" | "telegram" | "cloudflare";

export interface NavPage {
  id: PageId;
  title: string;
  icon: (props: { size?: number }) => JSX.Element;
}

export const NAV_PAGES: NavPage[] = [
  { id: "bypass", title: "Обход", icon: IconShield },
  { id: "hosts", title: "Сервисы", icon: IconUnlock },
  { id: "cloudflare", title: "Cloudflare WARP", icon: IconCloudflare },
  { id: "check", title: "Проверка", icon: IconSearch },
  { id: "logs", title: "Анализ лога", icon: IconChart },
  { id: "dns", title: "DNS", icon: IconGlobe },
  { id: "telegram", title: "Telegram", icon: IconSend },
];
