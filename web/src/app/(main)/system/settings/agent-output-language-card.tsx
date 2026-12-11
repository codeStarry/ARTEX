"use client";

import * as React from "react";

import { LanguagesIcon } from "lucide-react";
import { toast } from "sonner";

import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { AgentOutputLanguage, Settings } from "@/lib/types";

// The server appends one instruction to every agent's system prompt when this is
// on (agent/prompt.go), so it covers planner, worker, main agent, goals, chat and
// reports without editing six prompts by hand.
const languages: { value: AgentOutputLanguage; label: string }[] = [
  { value: "off", label: t("Off (built-in prompts)") },
  { value: "zh-CN", label: t("Simplified Chinese (简体中文)") },
  { value: "en", label: t("English") },
];

const DEFAULT_LANGUAGE: AgentOutputLanguage = "off";

export function AgentOutputLanguageCard() {
  const [language, setLanguage] = React.useState<AgentOutputLanguage>(DEFAULT_LANGUAGE);
  const [loaded, setLoaded] = React.useState(false);
  const [saving, setSaving] = React.useState(false);

  React.useEffect(() => {
    let cancelled = false;
    api
      .settings()
      .then((s: Settings) => {
        if (!cancelled) setLanguage(s.agent_output_language ?? DEFAULT_LANGUAGE);
      })
      .catch((e: unknown) => {
        if (!cancelled) toast.error(t("Failed to load settings: {error}", { error: (e as Error).message }));
      })
      .finally(() => {
        if (!cancelled) setLoaded(true);
      });
    return () => {
      cancelled = true;
    };
  }, []);

  const save = (value: AgentOutputLanguage) => {
    setLanguage(value);
    setSaving(true);
    api
      .setSettings({ agent_output_language: value })
      .then(() => {
        toast.success(
          t("Agent output language set to {language}", {
            language: languages.find((l) => l.value === value)?.label ?? value,
          }),
        );
      })
      .catch((e) => {
        setLanguage(language); // the save failed: keep showing what is stored
        toast.error(t("Save failed: {error}", { error: (e as Error).message }));
      })
      .finally(() => setSaving(false));
  };

  return (
    <Card className="mb-4 break-inside-avoid md:mb-6">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <LanguagesIcon className="size-4" />
          {t("Agent output language")}
        </CardTitle>
        <CardDescription>
          {t(
            "Language of the text the agents write: intent and goal summaries, hypotheses, finding summaries, chat replies and reports. Code, commands, URLs, file paths, CVE IDs, product names and tool output are never translated. Off keeps each prompt's own language (the built-in prompts are English). The change reaches agents from their next run; no restart is needed.",
          )}
        </CardDescription>
      </CardHeader>
      <CardContent className="flex items-center justify-between gap-4">
        <Label htmlFor="agent-output-language" className="text-sm font-normal text-muted-foreground">
          {t("Language")}
        </Label>
        <Select value={language} disabled={!loaded || saving} onValueChange={(v) => save(v as AgentOutputLanguage)}>
          <SelectTrigger id="agent-output-language" className="w-56 shrink-0">
            <SelectValue placeholder={loaded ? t("Off (built-in prompts)") : t("Loading…")} />
          </SelectTrigger>
          <SelectContent>
            {languages.map((l) => (
              <SelectItem key={l.value} value={l.value}>
                {l.label}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
      </CardContent>
    </Card>
  );
}
