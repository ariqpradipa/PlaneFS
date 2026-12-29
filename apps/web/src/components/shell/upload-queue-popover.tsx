import { useQueryClient } from "@tanstack/react-query";
import {
  CheckCircle2Icon,
  CloudUploadIcon,
  RotateCcwIcon,
  Trash2Icon,
  XCircleIcon,
  XIcon,
} from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Popover,
  PopoverContent,
  PopoverDescription,
  PopoverHeader,
  PopoverTitle,
  PopoverTrigger,
} from "@/components/ui/popover";
import { Progress } from "@/components/ui/progress";
import { ScrollArea } from "@/components/ui/scroll-area";
import { Separator } from "@/components/ui/separator";
import { Spinner } from "@/components/ui/spinner";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { formatBytes } from "@/lib/format";
import { useUploadStore } from "@/store/upload-store";

export function UploadQueuePopover() {
  const queryClient = useQueryClient();
  const { tasks, drawerOpen, setDrawerOpen, cancelTask, retryTask, clearFinished } = useUploadStore();

  const activeCount = tasks.filter(
    (t) => t.status === "uploading" || t.status === "queued" || t.status === "completing"
  ).length;
  const completedCount = tasks.filter((t) => t.status === "completed").length;
  const errorCount = tasks.filter((t) => t.status === "error").length;

  const invalidateAfterUpload = (bucket: string) => {
    void queryClient.invalidateQueries({ queryKey: ["objects", bucket] });
    void queryClient.invalidateQueries({ queryKey: ["buckets"] });
    void queryClient.invalidateQueries({ queryKey: ["overview"] });
  };

  return (
    <Popover open={drawerOpen} onOpenChange={setDrawerOpen}>
      <PopoverTrigger
        render={
          <Button
            variant={activeCount > 0 ? "secondary" : "ghost"}
            size="sm"
            className="relative gap-1.5"
            aria-label="Upload queue"
          />
        }
      >
        {activeCount > 0 ? (
          <Spinner className="size-3.5 text-sky-500" />
        ) : (
          <CloudUploadIcon className="size-4 text-muted-foreground" />
        )}
        <span className="hidden text-xs sm:inline">
          {activeCount > 0 ? `Uploading (${activeCount})` : "Transfers"}
        </span>
        {tasks.length > 0 && (
          <Badge
            variant={errorCount > 0 ? "destructive" : activeCount > 0 ? "default" : "secondary"}
            className="h-4 px-1.5 text-[10px] tabular-nums"
          >
            {tasks.length}
          </Badge>
        )}
      </PopoverTrigger>
      <PopoverContent align="end" sideOffset={8} className="w-96 max-w-[calc(100vw-2rem)] p-0">
        <div className="flex items-center justify-between px-3.5 py-2.5">
          <PopoverHeader>
            <PopoverTitle className="text-sm">Upload Queue</PopoverTitle>
            <PopoverDescription className="text-xs tabular-nums">
              {activeCount > 0
                ? `${activeCount} active · ${completedCount} done`
                : tasks.length > 0
                  ? `${completedCount} completed${errorCount > 0 ? ` · ${errorCount} failed` : ""}`
                  : "Resumable multipart S3 upload pipeline"}
            </PopoverDescription>
          </PopoverHeader>
          {tasks.some((t) => t.status === "completed" || t.status === "aborted" || t.status === "error") && (
            <Button variant="ghost" size="xs" onClick={clearFinished}>
              <Trash2Icon className="size-3" />
              Clear
            </Button>
          )}
        </div>
        <Separator />
        {tasks.length === 0 ? (
          <div className="flex flex-col items-center justify-center gap-1.5 py-8 text-center text-xs text-muted-foreground">
            <CloudUploadIcon className="size-6 opacity-40" />
            <span>No active or recent uploads</span>
          </div>
        ) : (
          <ScrollArea className="max-h-80">
            <div className="divide-y">
              {tasks.map((task) => {
                const isActive =
                  task.status === "uploading" || task.status === "queued" || task.status === "completing";
                return (
                  <div key={task.id} className="space-y-1.5 px-3.5 py-2.5">
                    <div className="flex items-start justify-between gap-2">
                      <div className="min-w-0 flex-1">
                        <div className="truncate text-xs font-medium text-foreground">{task.filename}</div>
                        <div className="truncate font-mono text-[11px] text-muted-foreground">
                          s3://{task.bucket}/{task.key}
                        </div>
                      </div>
                      <div className="flex shrink-0 items-center gap-1">
                        {task.status === "completed" && (
                          <CheckCircle2Icon className="size-4 text-emerald-500" />
                        )}
                        {task.status === "error" && (
                          <Tooltip>
                            <TooltipTrigger
                              render={
                                <Button
                                  variant="ghost"
                                  size="icon-xs"
                                  aria-label="Retry upload"
                                  onClick={() => retryTask(task.id, () => invalidateAfterUpload(task.bucket))}
                                />
                              }
                            >
                              <RotateCcwIcon className="size-3.5" />
                            </TooltipTrigger>
                            <TooltipContent>Retry upload</TooltipContent>
                          </Tooltip>
                        )}
                        {isActive && (
                          <Tooltip>
                            <TooltipTrigger
                              render={
                                <Button
                                  variant="ghost"
                                  size="icon-xs"
                                  aria-label="Cancel upload"
                                  onClick={() => void cancelTask(task.id)}
                                />
                              }
                            >
                              <XIcon className="size-3.5" />
                            </TooltipTrigger>
                            <TooltipContent>Cancel upload</TooltipContent>
                          </Tooltip>
                        )}
                        {task.status === "aborted" && (
                          <XCircleIcon className="size-4 text-muted-foreground" />
                        )}
                      </div>
                    </div>

                    <Progress value={task.progress} className="gap-0" />

                    <div className="flex items-center justify-between text-[11px] text-muted-foreground tabular-nums">
                      <span>
                        {formatBytes(task.uploadedBytes)} / {formatBytes(task.size)}
                        {task.mode === "multipart" && ` · ${task.completedParts}/${task.totalParts} parts`}
                      </span>
                      <span>
                        {task.status === "uploading" && task.speedBps > 0 && `${formatBytes(task.speedBps)}/s · `}
                        {task.status === "completing"
                          ? "Finalizing..."
                          : task.status === "error"
                            ? "Failed"
                            : task.status === "aborted"
                              ? "Cancelled"
                              : `${task.progress}%`}
                      </span>
                    </div>
                    {task.error && (
                      <div className="text-[11px] text-destructive">{task.error}</div>
                    )}
                  </div>
                );
              })}
            </div>
          </ScrollArea>
        )}
      </PopoverContent>
    </Popover>
  );
}

export function FloatingUploadDock() {
  const { tasks, setDrawerOpen } = useUploadStore();
  const activeTasks = tasks.filter(
    (t) => t.status === "uploading" || t.status === "queued" || t.status === "completing"
  );

  if (activeTasks.length === 0) return null;

  const totalBytes = activeTasks.reduce((sum, t) => sum + t.size, 0);
  const uploadedBytes = activeTasks.reduce((sum, t) => sum + t.uploadedBytes, 0);
  const avgPct = totalBytes > 0 ? Math.min(100, Math.round((uploadedBytes / totalBytes) * 100)) : 0;
  const totalSpeed = activeTasks.reduce((sum, t) => sum + t.speedBps, 0);

  return (
    <div className="fixed right-5 bottom-5 z-40 w-80 max-w-[calc(100vw-2.5rem)] rounded-xl border bg-popover/95 p-3.5 text-popover-foreground shadow-2xl backdrop-blur-md animate-in slide-in-from-bottom-4 fade-in-0 duration-200">
      <div className="flex items-center justify-between gap-2 pb-2">
        <div className="flex items-center gap-2 text-xs font-medium">
          <Spinner className="size-3.5 text-sky-500" />
          <span className="tabular-nums">
            Uploading {activeTasks.length} file{activeTasks.length === 1 ? "" : "s"}
          </span>
        </div>
        <Button size="xs" variant="ghost" onClick={() => setDrawerOpen(true)}>
          Details
        </Button>
      </div>
      <Progress value={avgPct} className="gap-0" />
      <div className="mt-1.5 flex items-center justify-between text-[11px] text-muted-foreground tabular-nums">
        <span>
          {formatBytes(uploadedBytes)} / {formatBytes(totalBytes)}
        </span>
        <span>
          {totalSpeed > 0 ? `${formatBytes(totalSpeed)}/s · ` : ""}
          {avgPct}%
        </span>
      </div>
    </div>
  );
}
