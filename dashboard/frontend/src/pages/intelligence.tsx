import { Activity, Cpu, Layers3, Sparkles } from "lucide-react";

import { useApp } from "@/app/app-context";
import { DataState } from "@/components/common/data-state";
import { PageHeader } from "@/components/common/page-header";
import { ScanStatusBadge } from "@/components/common/status-badge";
import { StatCard } from "@/components/common/stat-card";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { EmptyState } from "@/components/ui/empty-state";
import { useAsync } from "@/hooks/use-async";
import { api } from "@/lib/api";
import { formatRelative } from "@/lib/format";

export function IntelligencePage() {
  const { activeRepositoryId, activeRepository } = useApp();
  const health = useAsync(() => api.intelligence.health(), []);
  const tasks = useAsync(() => api.intelligence.tasks({ project_id: activeRepositoryId, limit: 50 }), [activeRepositoryId]);

  return (
    <div className="space-y-6">
      <PageHeader
        title="Vibe Intelligence"
        description={activeRepository ? `Persisted analysis tasks for ${activeRepository.name}.` : "Persisted analysis tasks across this workspace."}
      />

      <DataState loading={health.loading} error={health.error} onRetry={() => void health.reload()} loadingRows={1}>
        {health.data ? (
          <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-3">
            <StatCard label="AI provider" value={health.data.configured ? "Configured" : "Unavailable"} hint={health.data.configured ? `${health.data.providers} provider · ${health.data.models} model` : "Deterministic analysis remains available."} icon={Sparkles} />
            <StatCard label="Tasks recorded" value={health.data.tasks} hint="Persisted task records across the dashboard." icon={Activity} />
            <StatCard label="Model executions" value={health.data.model_executions} hint="Recorded execution and fallback metadata." icon={Cpu} />
          </div>
        ) : null}
      </DataState>

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2"><Layers3 className="h-4 w-4" />Task history</CardTitle>
          <CardDescription>Results are advisory. Scanner evidence and recorded executions remain the source of truth.</CardDescription>
        </CardHeader>
        <CardContent>
          <DataState loading={tasks.loading} error={tasks.error} onRetry={() => void tasks.reload()} loadingRows={4}>
            {tasks.data?.items.length ? (
              <div className="space-y-3">
                {tasks.data.items.map((task) => (
                  <article key={task.id} className="grid gap-3 rounded-lg border p-4 md:grid-cols-[minmax(0,1fr)_auto] md:items-center">
                    <div className="min-w-0 space-y-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <h3 className="font-medium">{task.operation.replaceAll("_", " ")}</h3>
                        <ScanStatusBadge status={task.status} />
                        <span className="font-mono text-xs text-muted-foreground">Task #{task.id}</span>
                      </div>
                      <p className="text-xs text-muted-foreground">
                        {task.executions.length ? task.executions.map((execution) => [execution.provider_id, execution.model_id].filter(Boolean).join(" / ") || "Deterministic execution").join(" · ") : "No model execution recorded"}
                        {task.tool_calls.length ? ` · ${task.tool_calls.length} tool call${task.tool_calls.length === 1 ? "" : "s"}` : ""}
                      </p>
                    </div>
                    <div className="text-xs text-muted-foreground md:text-right">
                      <p>{formatRelative(task.created_at)}</p>
                      <p>{task.completed_at ? `Completed ${formatRelative(task.completed_at)}` : "Still running"}</p>
                    </div>
                  </article>
                ))}
                <p className="pt-1 text-xs text-muted-foreground">Showing {tasks.data.items.length} of {tasks.data.total} recorded tasks.</p>
              </div>
            ) : (
              <EmptyState icon={Sparkles} title="No intelligence tasks yet" description="Assistant questions, finding reviews and intelligence operations will appear here after they run." />
            )}
          </DataState>
        </CardContent>
      </Card>
    </div>
  );
}
