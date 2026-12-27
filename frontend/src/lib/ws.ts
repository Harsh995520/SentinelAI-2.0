import { useEffect, useState } from "react";
import { useQueryClient } from "@tanstack/react-query";

export function useLiveSocket() {
  const [connected, setConnected] = useState(false);
  const [lastEvent, setLastEvent] = useState<string | null>(null);
  const qc = useQueryClient();

  useEffect(() => {
    const proto = window.location.protocol === "https:" ? "wss" : "ws";
    const envUrl = import.meta.env.VITE_WS_URL as string | undefined;
    const wsUrl = envUrl || `${proto}://${window.location.host}/ws`;

    let ws: WebSocket | null = null;
    let closedByUs = false;
    let retryTimer: number | null = null;

    const connect = () => {
      try {
        ws = new WebSocket(wsUrl);
        ws.onopen = () => setConnected(true);
        ws.onclose = () => {
          setConnected(false);
          if (!closedByUs) {
            retryTimer = window.setTimeout(connect, 5000);
          }
        };
        ws.onerror = () => setConnected(false);
        ws.onmessage = (evt) => {
          try {
            const msg = JSON.parse(evt.data);
            if (msg?.type && msg.type !== "pong") {
              setLastEvent(msg.type);
              qc.invalidateQueries({ queryKey: ["analytics"] });
              if (String(msg.type).includes("incident") || String(msg.type).includes("detection") || String(msg.type).includes("events")) {
                qc.invalidateQueries({ queryKey: ["incidents"] });
                qc.invalidateQueries({ queryKey: ["events"] });
              }
              if (String(msg.type).includes("investigation")) {
                qc.invalidateQueries({ queryKey: ["agents"] });
                qc.invalidateQueries({ queryKey: ["incident"] });
                qc.invalidateQueries({ queryKey: ["responses"] });
              }
              if (String(msg.type).includes("response")) {
                qc.invalidateQueries({ queryKey: ["responses"] });
                qc.invalidateQueries({ queryKey: ["audit"] });
              }
            }
          } catch {
            // ignore non-JSON frames
          }
        };
      } catch {
        setConnected(false);
      }
    };

    connect();
    return () => {
      closedByUs = true;
      if (retryTimer) window.clearTimeout(retryTimer);
      if (ws) ws.close();
    };
  }, [qc]);

  return { connected, lastEvent };
}
