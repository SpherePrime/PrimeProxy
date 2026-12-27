import { useEffect, useState } from "react";
import { fetchHealth, fetchTgProxy, fetchWarpTunnelStatus, WsStatus } from "../api";
import { elevationBridge } from "../electronBridge";

export type CoreLink = "checking" | "online" | "offline";

export interface EngineSnapshot {
  link: CoreLink;
  status: WsStatus | null;
  tgRunning: boolean;
  warpRunning: boolean;
  incomplete: boolean;
}

export function useEngineStatus(status: WsStatus | null, visible: boolean): EngineSnapshot {
  const [services, setServices] = useState<Omit<EngineSnapshot, "status">>({ link: "checking", tgRunning: false, warpRunning: false, incomplete: false });

  useEffect(() => {
    if (services.link !== "checking") elevationBridge()?.refreshTray();
  }, [services.link, status?.running, services.tgRunning, services.warpRunning]);

  useEffect(() => {
    if (!visible) return;
    let alive = true;
    let timer: number;
    const tick = async () => {
      const [tg, warp] = await Promise.all([
        fetchTgProxy().catch(() => null),
        fetchWarpTunnelStatus().catch(() => null),
      ]);
      if (!alive) return;
      const link = tg || warp || await fetchHealth() ? "online" : "offline";
      if (!alive) return;
      const tgRunning = Boolean(tg?.running);
      const warpRunning = Boolean(warp?.running);
      const incomplete = !tg || !warp?.ok;
      setServices(prev => prev.link === link && prev.tgRunning === tgRunning && prev.warpRunning === warpRunning && prev.incomplete === incomplete
        ? prev : { link, tgRunning, warpRunning, incomplete });
      timer = window.setTimeout(tick, 3000);
    };
    void tick();
    return () => {
      alive = false;
      window.clearTimeout(timer);
    };
  }, [visible]);

  return { ...services, status, incomplete: services.link === "online" && (services.incomplete || !status) };
}
