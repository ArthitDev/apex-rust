"use client";

import { useCallback, useEffect, useState } from "react";

import { Check, Power, ShieldCheck, ShieldX } from "lucide-react";

import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuSub,
  DropdownMenuSubContent,
  DropdownMenuSubTrigger,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { api } from "@/lib/api";
import { cn } from "@/lib/utils";

const POLL_MS = 15_000;

type VpnState = Awaited<ReturnType<typeof api.vpnStatus>>;

// VpnStatus is the header egress control (status badge + connect/disconnect +
// country switch). It renders nothing until the first poll resolves and stays
// hidden when the backend reports the VPN control plane is not configured.
export function VpnStatus() {
  const [state, setState] = useState<VpnState | null>(null);
  const [countries, setCountries] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);

  const refresh = useCallback(
    () =>
      api
        .vpnStatus()
        .then(setState)
        .catch(() => setState(null)),
    [],
  );

  useEffect(() => {
    let alive = true;
    const tick = () => {
      if (!alive) return;
      void refresh();
    };
    tick();
    const id = setInterval(tick, POLL_MS);
    return () => {
      alive = false;
      clearInterval(id);
    };
  }, [refresh]);

  useEffect(() => {
    api
      .vpnLocations()
      .then((r) => setCountries(r.countries ?? []))
      .catch(() => setCountries([]));
  }, []);

  // Act then poll a little faster for a few seconds so the badge reflects the
  // reconnect without waiting a full interval.
  const act = useCallback(
    async (fn: () => Promise<unknown>) => {
      setBusy(true);
      try {
        await fn();
      } catch {
        // surfaced by the next refresh (badge turns red / stays)
      }
      for (let i = 0; i < 6; i++) {
        await new Promise((r) => setTimeout(r, 2500));
        await refresh();
      }
      setBusy(false);
    },
    [refresh],
  );

  if (!state || !state.enabled) return null;

  const connected = Boolean(state.connected);
  const where = [state.city, state.country].filter(Boolean).join(", ");

  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <button
          type="button"
          disabled={busy}
          className={cn(
            "inline-flex h-8 items-center gap-1.5 rounded-md border bg-background/60 px-2.5 font-medium text-xs tabular-nums outline-none transition-colors focus-visible:ring-2 focus-visible:ring-ring",
            busy && "opacity-60",
            connected
              ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400"
              : "border-rose-500/30 bg-rose-500/10 text-rose-600 dark:text-rose-400",
          )}
        >
          {connected ? <ShieldCheck className="size-3.5" /> : <ShieldX className="size-3.5" />}
          <span className="hidden sm:inline">{connected ? where || "VPN" : "VPN down"}</span>
        </button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end" className="w-56">
        <DropdownMenuLabel className="font-normal">
          <div className="text-xs">
            <div className="font-medium">{connected ? "Egress protected" : "VPN down"}</div>
            <div className="text-muted-foreground">
              {connected
                ? `${state.provider ?? "VPN"}${where ? ` · ${where}` : ""}`
                : "egress blocked (kill-switch)"}
            </div>
            {connected && state.exitIP && (
              <div className="text-muted-foreground tabular-nums">{state.exitIP}</div>
            )}
          </div>
        </DropdownMenuLabel>
        <DropdownMenuSeparator />
        {connected ? (
          <DropdownMenuItem disabled={busy} onSelect={() => void act(() => api.vpnDisconnect())}>
            <Power className="size-4" /> Disconnect
          </DropdownMenuItem>
        ) : (
          <DropdownMenuItem disabled={busy} onSelect={() => void act(() => api.vpnConnect())}>
            <Power className="size-4" /> Connect
          </DropdownMenuItem>
        )}
        {countries.length > 0 && (
          <DropdownMenuSub>
            <DropdownMenuSubTrigger disabled={busy}>Location</DropdownMenuSubTrigger>
            <DropdownMenuSubContent className="max-h-72 overflow-y-auto">
              {countries.map((c) => (
                <DropdownMenuItem
                  key={c}
                  disabled={busy}
                  onSelect={() => void act(() => api.vpnConnect(c))}
                >
                  {state.country?.toLowerCase() === c.toLowerCase() ? (
                    <Check className="size-4" />
                  ) : (
                    <span className="size-4" />
                  )}
                  {c}
                </DropdownMenuItem>
              ))}
            </DropdownMenuSubContent>
          </DropdownMenuSub>
        )}
      </DropdownMenuContent>
    </DropdownMenu>
  );
}
