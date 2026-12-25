"use client";

import * as React from "react";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { PlusIcon, RefreshCwIcon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";

import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { formatShortDateTime } from "@/lib/format";
import { queryKeys } from "@/lib/query/keys";
import type { EgressChain, EgressChainHealth, EgressChainHop, EgressChainInput } from "@/lib/types";

const errMsg = (e: unknown) => (e instanceof Error ? e.message : String(e));

const healthVariant: Record<EgressChainHealth, "default" | "secondary" | "destructive" | "outline"> = {
  healthy: "default",
  unhealthy: "destructive",
  unknown: "secondary",
  disabled: "outline",
};

const emptyDraft = (): EgressChainInput => ({
  name: "",
  hops: [{ type: "socks5", addr: "", username: "", password: "" }],
  resolve_mode: "local",
  check_urls: ["https://api.ipify.org"],
  expected_exit_ips: [],
  check_interval_seconds: 300,
  require_healthy: true,
  kill_switch: true,
  enabled: true,
});

const splitList = (text: string) =>
  text
    .split(/[,\n]/)
    .map((v) => v.trim())
    .filter(Boolean);

function hopSummary(h: EgressChainHop) {
  const auth = h.username_set || h.password_set ? t(" (credentials set)") : "";
  return `${h.type} ${h.addr}${auth}`;
}

export function EgressChainCard() {
  const qc = useQueryClient();
  const invalidate = () => qc.invalidateQueries({ queryKey: queryKeys.egressChains() });
  const { data: chains = [], isLoading, error } = useQuery({
    queryKey: queryKeys.egressChains(),
    queryFn: ({ signal }) => api.egressChains(signal),
  });

  const [open, setOpen] = React.useState(false);
  const [editingId, setEditingId] = React.useState<number | null>(null);
  const [draft, setDraft] = React.useState<EgressChainInput>(emptyDraft);
  const [urlsText, setUrlsText] = React.useState("https://api.ipify.org");
  const [ipsText, setIpsText] = React.useState("");
  const [deleting, setDeleting] = React.useState<EgressChain | null>(null);

  const startCreate = () => {
    setEditingId(null);
    setDraft(emptyDraft());
    setUrlsText("https://api.ipify.org");
    setIpsText("");
    setOpen(true);
  };
  const startEdit = (c: EgressChain) => {
    setEditingId(c.id);
    setDraft({
      name: c.name,
      hops: c.hops.map((h) => ({
        type: h.type,
        addr: h.addr,
        username: h.username ?? "",
        password: h.password ?? "",
      })),
      resolve_mode: c.resolve_mode,
      check_urls: c.check_urls,
      expected_exit_ips: c.expected_exit_ips,
      check_interval_seconds: c.check_interval_seconds,
      require_healthy: c.require_healthy,
      kill_switch: c.kill_switch,
      enabled: c.enabled,
    });
    setUrlsText(c.check_urls.join("\n"));
    setIpsText(c.expected_exit_ips.join("\n"));
    setOpen(true);
  };

  const save = useMutation({
    mutationFn: () => {
      const body: EgressChainInput = {
        ...draft,
        name: draft.name.trim(),
        check_urls: splitList(urlsText),
        expected_exit_ips: splitList(ipsText),
        hops: draft.hops.map((h) => ({ ...h, addr: h.addr.trim() })),
      };
      return editingId === null ? api.egressChainCreate(body) : api.egressChainUpdate(editingId, body);
    },
    onSuccess: () => {
      toast.success(t("Egress chain saved"));
      setOpen(false);
      void invalidate();
    },
    onError: (e) => toast.error(t("Could not save the egress chain: {error}", { error: errMsg(e) })),
  });
  const check = useMutation({
    mutationFn: (id: number) => api.egressChainCheck(id),
    onSuccess: (c) => {
      if (c.check?.ok) {
        toast.success(t("Exit check passed: {ip}", { ip: c.check.exit_ip ?? c.check.exit_ip6 ?? t("unknown") }));
      } else {
        toast.error(t("Exit check failed: {error}", { error: c.check?.error ?? t("unknown error") }));
      }
      void invalidate();
    },
    onError: (e) => toast.error(t("Exit check failed: {error}", { error: errMsg(e) })),
  });
  const activate = useMutation({
    mutationFn: (id: number) => api.egressChainActivate(id),
    onSuccess: (c) => {
      if (c.check && !c.check.ok) {
        toast.error(t("Activated, but the exit check failed: {error}", { error: c.check.error ?? t("unknown error") }));
      } else {
        toast.success(t("Egress chain activated"));
      }
      void invalidate();
    },
    onError: (e) => toast.error(t("Could not activate: {error}", { error: errMsg(e) })),
  });
  const remove = useMutation({
    mutationFn: (id: number) => api.egressChainDelete(id),
    onSuccess: () => {
      toast.success(t("Egress chain deleted"));
      setDeleting(null);
      void invalidate();
    },
    onError: (e) => toast.error(t("Could not delete: {error}", { error: errMsg(e) })),
  });

  const setHop = (index: number, patch: Partial<EgressChainHop>) => {
    setDraft((d) => ({ ...d, hops: d.hops.map((h, i) => (i === index ? { ...h, ...patch } : h)) }));
  };

  return (
    <Card>
      <CardHeader className="flex flex-row items-start justify-between gap-4">
        <div>
          <CardTitle className="flex items-center gap-2">
            <RefreshCwIcon className="h-4 w-4" />
            {t("Egress chain")}
          </CardTitle>
          <CardDescription>
            {t(
              "Route target traffic through ordered SOCKS5 or HTTP CONNECT hops (Tor is experimental). A configured chain never falls back to a direct connection.",
            )}
          </CardDescription>
        </div>
        <Button size="sm" onClick={startCreate}>
          <PlusIcon className="mr-1 h-4 w-4" />
          {t("New chain")}
        </Button>
      </CardHeader>
      <CardContent className="space-y-3">
        {error ? <p className="text-sm text-destructive">{errMsg(error)}</p> : null}
        {isLoading ? (
          <p className="text-sm text-muted-foreground">{t("Loading…")}</p>
        ) : chains.length === 0 ? (
          <p className="text-sm text-muted-foreground">{t("No egress chains configured; target traffic goes direct.")}</p>
        ) : (
          chains.map((c) => (
            <div key={c.id} className="rounded-md border p-3">
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-medium">{c.name}</span>
                <Badge variant={healthVariant[c.health]}>{c.health}</Badge>
                {c.active ? <Badge variant="outline">{t("default")}</Badge> : null}
                {c.resolve_mode === "remote" ? (
                  <Badge variant="outline">{t("remote DNS: target IP not checked locally")}</Badge>
                ) : null}
                {!c.enabled ? <Badge variant="outline">{t("disabled")}</Badge> : null}
              </div>
              <p className="mt-1 break-all text-xs text-muted-foreground">
                {c.hops.map(hopSummary).join(" → ")}
              </p>
              <p className="mt-1 text-xs text-muted-foreground">
                {t("Exit IP")}: {c.last_exit_ip ?? t("unknown")} · {t("checked at")}:{" "}
                {c.last_check_at ? formatShortDateTime(c.last_check_at) : t("never")}
              </p>
              {c.last_error ? <p className="mt-1 text-xs text-destructive">{c.last_error}</p> : null}
              <div className="mt-2 flex flex-wrap gap-2">
                <Button size="sm" variant="outline" onClick={() => startEdit(c)}>
                  {t("Edit")}
                </Button>
                <Button size="sm" variant="outline" disabled={!c.enabled} onClick={() => activate.mutate(c.id)}>
                  {t("Activate")}
                </Button>
                <Button size="sm" variant="outline" disabled={check.isPending} onClick={() => check.mutate(c.id)}>
                  {t("Check now")}
                </Button>
                <Button size="sm" variant="outline" onClick={() => setDeleting(c)}>
                  <Trash2Icon className="h-4 w-4" />
                </Button>
              </div>
            </div>
          ))
        )}
      </CardContent>

      <Dialog open={open} onOpenChange={setOpen}>
        <DialogContent className="max-h-[85vh] overflow-y-auto sm:max-w-2xl">
          <DialogHeader>
            <DialogTitle>{editingId === null ? t("New egress chain") : t("Edit egress chain")}</DialogTitle>
            <DialogDescription>
              {t("Hops are ordered nearest this server first. Credentials are write-only and shown masked.")}
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-3">
            <div>
              <Label>{t("Name")}</Label>
              <Input value={draft.name} onChange={(e) => setDraft({ ...draft, name: e.target.value })} />
            </div>
            <div>
              <Label>{t("Hops")}</Label>
              <div className="space-y-2">
                {draft.hops.map((h, i) => (
                  <div key={i} className="grid grid-cols-12 gap-2">
                    <select
                      aria-label={t("Type")}
                      className="col-span-3 h-9 rounded-md border bg-background px-2 text-sm"
                      value={h.type}
                      onChange={(e) =>
                        setHop(i, { type: e.target.value as EgressChainHop["type"], username: "", password: "" })
                      }
                    >
                      <option value="socks5">socks5</option>
                      <option value="http">http</option>
                      <option value="tor">{t("tor (experimental)")}</option>
                    </select>
                    <Input
                      className="col-span-4"
                      placeholder="host:port"
                      value={h.addr}
                      onChange={(e) => setHop(i, { addr: e.target.value })}
                    />
                    <Input
                      className="col-span-2"
                      placeholder={t("username")}
                      disabled={h.type === "tor"}
                      value={h.username ?? ""}
                      onChange={(e) => setHop(i, { username: e.target.value })}
                    />
                    <Input
                      className="col-span-2"
                      type="password"
                      placeholder={t("password")}
                      disabled={h.type === "tor"}
                      value={h.password ?? ""}
                      onChange={(e) => setHop(i, { password: e.target.value })}
                    />
                    <Button
                      size="sm"
                      variant="outline"
                      className="col-span-1"
                      disabled={draft.hops.length <= 1}
                      onClick={() => setDraft({ ...draft, hops: draft.hops.filter((_, j) => j !== i) })}
                    >
                      ×
                    </Button>
                  </div>
                ))}
              </div>
              {draft.hops.some((h) => h.type === "tor") ? (
                <p className="mt-2 rounded-md border border-amber-500/50 bg-amber-500/10 p-2 text-xs">
                  {t(
                    "Tor hops are experimental: they require an operator-managed Tor SOCKS service (compose tor profile) and do not block the core SOCKS5/HTTP egress chain release.",
                  )}
                </p>
              ) : null}
              <Button
                size="sm"
                variant="outline"
                className="mt-2"
                disabled={draft.hops.length >= 8}
                onClick={() =>
                  setDraft({
                    ...draft,
                    hops: [...draft.hops, { type: "socks5", addr: "", username: "", password: "" }],
                  })
                }
              >
                <PlusIcon className="mr-1 h-4 w-4" />
                {t("Add hop")}
              </Button>
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div>
                <Label>{t("Resolve mode")}</Label>
                <select
                  className="h-9 w-full rounded-md border bg-background px-2 text-sm"
                  value={draft.resolve_mode}
                  onChange={(e) => setDraft({ ...draft, resolve_mode: e.target.value as "local" | "remote" })}
                >
                  <option value="local">{t("local (pin target IP)")}</option>
                  <option value="remote">{t("remote (exit resolves the target)")}</option>
                </select>
              </div>
              <div>
                <Label>{t("Check interval (seconds)")}</Label>
                <Input
                  type="number"
                  min={30}
                  value={draft.check_interval_seconds}
                  onChange={(e) =>
                    setDraft({ ...draft, check_interval_seconds: Number(e.target.value) || 0 })
                  }
                />
              </div>
            </div>
            {draft.resolve_mode === "remote" ? (
              <p className="rounded-md border border-amber-500/50 bg-amber-500/10 p-2 text-xs">
                {t(
                  "Remote resolution: the exit resolves the target name, so IP-level scope, never-list and metadata checks do not apply. Domain allow/deny rules still apply.",
                )}
              </p>
            ) : null}
            <div>
              <Label>{t("Check URLs (one per line)")}</Label>
              <textarea
                className="min-h-16 w-full rounded-md border bg-background p-2 text-sm"
                value={urlsText}
                onChange={(e) => setUrlsText(e.target.value)}
              />
            </div>
            <div>
              <Label>{t("Expected exit IPs or CIDRs (one per line)")}</Label>
              <textarea
                className="min-h-16 w-full rounded-md border bg-background p-2 text-sm"
                value={ipsText}
                onChange={(e) => setIpsText(e.target.value)}
              />
            </div>
            <div className="flex flex-wrap gap-6">
              <label className="flex items-center gap-2 text-sm">
                <Switch
                  checked={draft.require_healthy}
                  onCheckedChange={(v) => setDraft({ ...draft, require_healthy: v })}
                />
                {t("Require a fresh healthy check before use")}
              </label>
              <label className="flex items-center gap-2 text-sm">
                <Switch
                  checked={draft.kill_switch}
                  onCheckedChange={(v) => setDraft({ ...draft, kill_switch: v })}
                />
                {t("Kill switch (gateway-only network)")}
              </label>
              <label className="flex items-center gap-2 text-sm">
                <Switch checked={draft.enabled} onCheckedChange={(v) => setDraft({ ...draft, enabled: v })} />
                {t("Enabled")}
              </label>
            </div>
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setOpen(false)}>
              {t("Cancel")}
            </Button>
            <Button disabled={save.isPending} onClick={() => save.mutate()}>
              {t("Save")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <AlertDialog open={deleting !== null} onOpenChange={(v) => !v && setDeleting(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t("Delete this egress chain?")}</AlertDialogTitle>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t("Cancel")}</AlertDialogCancel>
            <AlertDialogAction onClick={() => deleting && remove.mutate(deleting.id)}>
              {t("Delete")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </Card>
  );
}
