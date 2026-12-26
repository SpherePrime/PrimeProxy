import {
  AppWindow, ArrowRight, ChartColumn, Check, ChevronDown, Copy, Download, ExternalLink,
  FileText, Folder, Gamepad2, Gauge, Globe, Info, LockKeyhole, LockKeyholeOpen, Minus,
  Plus, Power, RefreshCw, Search, Server, Settings, Shield, ShieldCheck, Square, Terminal,
  Trash2, TriangleAlert, Upload, X, Zap, type LucideIcon,
} from "lucide-react";
import { siCloudflare, siTelegram } from "simple-icons";

type IconProps = { size?: number; className?: string };

function icon(Glyph: LucideIcon, defaultSize = 16) {
  return function Icon({ size = defaultSize, className }: IconProps) {
    return <Glyph size={size} className={className} strokeWidth={1.85} aria-hidden="true" />;
  };
}

function brand(path: string) {
  return function BrandIcon({ size = 18, className }: IconProps) {
    return <svg viewBox="0 0 24 24" width={size} height={size} className={className} fill="currentColor" aria-hidden="true"><path d={path} /></svg>;
  };
}

export const IconSend = brand(siTelegram.path);
export const IconCloudflare = brand(siCloudflare.path);
export const IconApp = icon(AppWindow);
export const IconArrowRight = icon(ArrowRight);
export const IconBolt = icon(Zap);
export const IconChart = icon(ChartColumn);
export const IconCheck = icon(Check);
export const IconChevronDown = icon(ChevronDown);
export const IconClose = icon(X);
export const IconCopy = icon(Copy);
export const IconDownload = icon(Download);
export const IconExternal = icon(ExternalLink);
export const IconFile = icon(FileText);
export const IconFolder = icon(Folder);
export const IconGamepad = icon(Gamepad2);
export const IconGauge = icon(Gauge);
export const IconGlobe = icon(Globe);
export const IconInfo = icon(Info);
export const IconLock = icon(LockKeyhole);
export const IconMaximize = icon(Square, 14);
export const IconMinimize = icon(Minus, 16);
export const IconPlus = icon(Plus);
export const IconPower = icon(Power);
export const IconRefresh = icon(RefreshCw);
export const IconRestore = icon(Copy, 14);
export const IconSearch = icon(Search);
export const IconServer = icon(Server);
export const IconSettings = icon(Settings);
export const IconShield = icon(Shield);
export const IconShieldCheck = icon(ShieldCheck);
export const IconStop = icon(Square);
export const IconTerminal = icon(Terminal);
export const IconTrash = icon(Trash2);
export const IconUnlock = icon(LockKeyholeOpen);
export const IconUpload = icon(Upload);
export const IconWarning = icon(TriangleAlert);
