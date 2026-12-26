import { useEffect, useState } from "react";
import { fetchHealth, fetchTgProxy, fetchWarpTunnelStatus, fetchWsStatus, WsStatus } from "../api";
import { elevationBridge } from "../electronBridge";

const POLL_MS = 3000;

export type CoreLink = "checking" | "online" | "offline";

export interface EngineSnapshot {
  link: CoreLink;
  status: WsStatus | null;
  tgRunning: boolean;
  warpRunning: boolean;
  incomplete: boolean;
}

export function useEngineStatus(): EngineSnapshot {
  const [snapshot, setSnapshot] = useState<EngineSnapshot>({ link: "checking", status: null, tgRunning: false, warpRunning: false, incomplete: false });

  useEffect(() => {
    if (snapshot.link !== "checking") elevationBridge()?.refreshTray();
  }, [snapshot.link, snapshot.status?.running, snapshot.tgRunning, snapshot.warpRunning]);

  useEffect(() => {
    let alive = true;
    const poll = async () => {
      const healthy = await fetchHealth();
      if (!alive) return;
      if (!healthy) {
        setSnapshot({ link: "offline", status: null, tgRunning: false, warpRunning: false, incomplete: false });
        return;
      }
      const [status, tg, warp] = await Promise.all([
        fetchWsStatus().catch(() => null),
        fetchTgProxy().catch(() => null),
        fetchWarpTunnelStatus().catch(() => null),
      ]);
      if (alive) setSnapshot({
        link: "online", status, tgRunning: Boolean(tg?.running), warpRunning: Boolean(warp?.running),
        incomplete: !status || !tg || !warp?.ok,
      });
    };
    let timer: number;
    const tick = async () => {
      await poll();
      if (alive) timer = window.setTimeout(tick, POLL_MS);
    };
    void tick();
    return () => {
      alive = false;
      window.clearTimeout(timer);
    };
  }, []);

  return snapshot;
}
