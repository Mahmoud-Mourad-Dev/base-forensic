"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { api, websocketUrl } from "@/lib/api";
import type { BlockReport, Bot, LiveEvent } from "@/lib/types";

export function useLiveForensics() {
  const [reports, setReports] = useState<BlockReport[]>([]);
  const [bots, setBots] = useState<Bot[]>([]);
  const [streaming, setStreaming] = useState(false);
  const [liveBlock, setLiveBlock] = useState(0);
  const [connectionError, setConnectionError] = useState("");
  const reconnectTimer = useRef<ReturnType<typeof setTimeout> | null>(null);

  const refresh = useCallback(async () => {
    const [nextReports, nextBots] = await Promise.all([api.reports(), api.bots()]);
    setReports(nextReports);
    setBots(nextBots);
    const last = nextReports.at(-1);
    if (last) setLiveBlock(last.to_block);
  }, []);

  useEffect(() => {
    let disposed = false;
    let socket: WebSocket | null = null;

    const connect = () => {
      if (disposed) return;
      socket = new WebSocket(websocketUrl());
      socket.onopen = () => setConnectionError("");
      socket.onmessage = async ({ data }) => {
        const event = JSON.parse(data) as LiveEvent;
        if (event.type === "stream_status") setStreaming(event.running);
        if (event.type === "error") setConnectionError(event.message);
        if (event.type === "block_analyzed") {
          setLiveBlock(event.report.to_block);
          try { await refresh(); } catch (error) {
            setConnectionError(error instanceof Error ? error.message : "Unable to refresh analysis data");
          }
        }
      };
      socket.onclose = () => {
        if (!disposed) reconnectTimer.current = setTimeout(connect, 2000);
      };
      socket.onerror = () => setConnectionError("Unable to connect to the analysis server on port 4000");
    };

    const initialTimer = setTimeout(() => {
      refresh().catch((error) => setConnectionError(error instanceof Error ? error.message : "Unable to load analysis data"));
    }, 0);
    connect();
    return () => {
      disposed = true;
      clearTimeout(initialTimer);
      socket?.close();
      if (reconnectTimer.current) clearTimeout(reconnectTimer.current);
    };
  }, [refresh]);

  return { reports, setReports, bots, setBots, streaming, setStreaming, liveBlock, refresh, connectionError, setConnectionError };
}
