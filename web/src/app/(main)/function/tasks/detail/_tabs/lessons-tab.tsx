"use client";

import * as React from "react";

import { ChevronDownIcon, ChevronRightIcon, Loader2Icon, RefreshCwIcon, SparklesIcon } from "lucide-react";
import { toast } from "sonner";

import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { t } from "@/i18n";
import { api } from "@/lib/api";

import { initialLessonsTabState, lessonsTabReducer } from "../_state/lessons-tab.reducer";

export function LessonsTab({ taskId }: { taskId: string }) {
  const [state, dispatch] = React.useReducer(lessonsTabReducer, initialLessonsTabState);
  const { lessons, loading, expandedId, requests } = state;

  const load = React.useCallback(async () => {
    dispatch({ type: "loadStarted" });
    try {
      dispatch({ type: "loaded", lessons: await api.taskLessons(taskId) });
    } catch (e) {
      dispatch({ type: "loadFailed", error: (e as Error).message });
    } finally {
      dispatch({ type: "loadFinished" });
    }
  }, [taskId]);

  React.useEffect(() => {
    void load();
  }, [load]);

  const handleExtract = async () => {
    dispatch({ type: "request/started", key: "extract" });
    try {
      const res = await api.extractTaskLessons(taskId);
      toast.success(t("{count} lessons extracted", { count: res.extracted }));
      await load();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      dispatch({ type: "request/finished", key: "extract" });
    }
  };

  let content: React.ReactNode;
  if (loading && lessons.length === 0) {
    content = (
      <div className="py-10 text-center text-muted-foreground">
        <Loader2Icon className="mx-auto size-4 animate-spin" />
      </div>
    );
  } else if (lessons.length === 0) {
    content = (
      <p className="py-10 text-center text-muted-foreground text-xs">
        {t("No lessons apply to this task yet. Extract them once the task has findings or retests.")}
      </p>
    );
  } else {
    content = (
      <ul className="flex flex-col gap-2">
        {lessons.map((lesson) => {
          const expanded = expandedId === lesson.id;
          return (
            <li key={lesson.id}>
              <Card className="gap-2 p-3">
                <div className="flex flex-wrap items-center gap-2 text-xs">
                  <Badge variant="outline">{lesson.kind}</Badge>
                  <Badge variant={lesson.status === "active" ? "default" : "secondary"}>{lesson.status}</Badge>
                  <span className="text-muted-foreground">
                    {t("Supported by {count} evidence", { count: lesson.support })}
                  </span>
                </div>
                <p className="text-sm">
                  <span className="text-muted-foreground">{t("When")}: </span>
                  {lesson.cue}
                </p>
                <p className="text-sm">
                  <span className="text-muted-foreground">{t("Then")}: </span>
                  {lesson.action}
                </p>
                {lesson.evidence.length > 0 && (
                  <div>
                    <Button
                      variant="ghost"
                      size="sm"
                      className="h-6 px-1 text-xs"
                      aria-expanded={expanded}
                      onClick={() => dispatch({ type: "expandToggled", id: lesson.id })}
                    >
                      {expanded ? <ChevronDownIcon className="size-3.5" /> : <ChevronRightIcon className="size-3.5" />}
                      {t("Evidence ({count})", { count: lesson.evidence.length })}
                    </Button>
                    {expanded && (
                      <ul className="mt-1 ml-5 list-disc font-mono text-muted-foreground text-xs">
                        {lesson.evidence.map((item) => (
                          <li key={item}>{item}</li>
                        ))}
                      </ul>
                    )}
                  </div>
                )}
              </Card>
            </li>
          );
        })}
      </ul>
    );
  }

  return (
    <div className="flex flex-col gap-4">
      {state.error && (
        <Alert variant="destructive" className="py-2">
          <AlertDescription className="text-xs">{state.error}</AlertDescription>
        </Alert>
      )}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="max-w-3xl text-muted-foreground text-xs">
          {t(
            "Lessons are cue and action pairs learned from earlier findings and retests. Agents receive the ones that match this task's category and companies.",
          )}
        </p>
        <div className="flex items-center gap-2">
          <Button variant="outline" size="sm" className="h-8" onClick={() => void load()} disabled={loading}>
            <RefreshCwIcon className={`size-3.5 ${loading ? "animate-spin" : ""}`} />
            {t("Refresh")}
          </Button>
          <Button size="sm" className="h-8" onClick={() => void handleExtract()} disabled={requests.extract.pending}>
            {requests.extract.pending ? (
              <Loader2Icon className="size-3.5 animate-spin" />
            ) : (
              <SparklesIcon className="size-3.5" />
            )}
            {t("Extract lessons")}
          </Button>
        </div>
      </div>
      {content}
    </div>
  );
}
