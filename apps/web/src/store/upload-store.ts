import { create } from "zustand";
import { api } from "@/lib/api";

export type UploadStatus = "queued" | "uploading" | "completing" | "completed" | "error" | "aborted";

export interface UploadTask {
  id: string;
  bucket: string;
  key: string;
  filename: string;
  size: number;
  uploadedBytes: number;
  progress: number; // 0..100
  speedBps: number;
  mode: "single" | "multipart";
  uploadId?: string;
  totalParts: number;
  completedParts: number;
  status: UploadStatus;
  error?: string;
  createdAt: number;
  file: File;
}

interface UploadStore {
  tasks: UploadTask[];
  drawerOpen: boolean;
  setDrawerOpen: (open: boolean) => void;
  enqueueFiles: (bucket: string, prefix: string, files: File[], onAnyComplete?: () => void) => void;
  cancelTask: (id: string) => Promise<void>;
  retryTask: (id: string, onAnyComplete?: () => void) => void;
  clearFinished: () => void;
}

const activeXhrs = new Map<string, Set<XMLHttpRequest>>();

function registerXhr(taskId: string, xhr: XMLHttpRequest) {
  let set = activeXhrs.get(taskId);
  if (!set) {
    set = new Set();
    activeXhrs.set(taskId, set);
  }
  set.add(xhr);
}

function unregisterXhr(taskId: string, xhr: XMLHttpRequest) {
  activeXhrs.get(taskId)?.delete(xhr);
}

function sleepMs(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms));
}

function putBlobWithProgress(
  taskId: string,
  url: string,
  body: Blob,
  contentType: string | undefined,
  onProgress: (loaded: number) => void
): Promise<{ etag: string }> {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    registerXhr(taskId, xhr);
    xhr.open("PUT", url, true);
    if (contentType) {
      try {
        xhr.setRequestHeader("Content-Type", contentType);
      } catch {
        // ignore
      }
    }
    xhr.upload.onprogress = (ev) => {
      if (ev.lengthComputable) {
        onProgress(ev.loaded);
      }
    };
    xhr.onload = () => {
      unregisterXhr(taskId, xhr);
      if (xhr.status >= 200 && xhr.status < 300) {
        const rawEtag = xhr.getResponseHeader("ETag") || xhr.getResponseHeader("etag") || "";
        const etag = rawEtag.replace(/^"|"$/g, "");
        onProgress(body.size);
        resolve({ etag });
      } else {
        const retryAfter = Number(xhr.getResponseHeader("Retry-After") || "0");
        const err = new Error(`Upload failed with HTTP ${xhr.status}`) as Error & {
          status?: number;
          retryAfterSec?: number;
        };
        err.status = xhr.status;
        if (retryAfter > 0) err.retryAfterSec = retryAfter;
        reject(err);
      }
    };
    xhr.onerror = () => {
      unregisterXhr(taskId, xhr);
      const err = new Error("Network error during upload") as Error & { status?: number };
      err.status = 0;
      reject(err);
    };
    xhr.onabort = () => {
      unregisterXhr(taskId, xhr);
      reject(new Error("__ABORTED__"));
    };
    xhr.send(body);
  });
}

async function runUploadTask(taskId: string, onAnyComplete?: () => void) {
  const getTask = () => useUploadStore.getState().tasks.find((t) => t.id === taskId);
  const patchTask = (partial: Partial<UploadTask>) => {
    useUploadStore.setState((s) => ({
      tasks: s.tasks.map((t) => (t.id === taskId ? { ...t, ...partial } : t)),
    }));
  };

  const task = getTask();
  if (!task || task.status === "aborted") return;

  const startTs = Date.now();
  patchTask({ status: "uploading", error: undefined, uploadedBytes: 0, progress: 0, speedBps: 0 });

  try {
    const init = await api.initiateUpload({
      bucket: task.bucket,
      key: task.key,
      contentType: task.file.type || "application/octet-stream",
      size: task.size,
    });

    if (getTask()?.status === "aborted") return;

    if (init.mode === "single") {
      patchTask({ mode: "single", totalParts: 1, completedParts: 0 });
      await putBlobWithProgress(
        taskId,
        init.putUrl,
        task.file,
        task.file.type || "application/octet-stream",
        (loaded) => {
          const elapsed = Math.max(0.1, (Date.now() - startTs) / 1000);
          const pct = task.size > 0 ? Math.min(100, Math.round((loaded / task.size) * 100)) : 100;
          patchTask({
            uploadedBytes: loaded,
            progress: pct,
            speedBps: Math.round(loaded / elapsed),
          });
        }
      );
      patchTask({
        status: "completed",
        uploadedBytes: task.size,
        progress: 100,
        completedParts: 1,
      });
      onAnyComplete?.();
      return;
    }

    // Multipart resumable upload with rolling lazy presign batches (safe for multi-hour 10 GB+ browser uploads!)
    const partSize = init.partSize || 16 * 1024 * 1024;
    const totalParts = Math.max(1, Math.ceil(task.size / partSize));
    const concurrency = Math.max(1, Math.min(4, init.concurrency || 3));
    const PRESIGN_BATCH_SIZE = 20;
    patchTask({ mode: "multipart", uploadId: init.uploadId, totalParts, completedParts: 0 });

    const partProgress = new Map<number, number>();
    const uploadedParts: Array<{ partNumber: number; etag: string }> = [];
    let completedCount = 0;

    const updateAggregate = () => {
      let sum = 0;
      for (const v of partProgress.values()) sum += v;
      const elapsed = Math.max(0.1, (Date.now() - startTs) / 1000);
      const pct = task.size > 0 ? Math.min(99, Math.round((sum / task.size) * 100)) : 99;
      patchTask({
        uploadedBytes: sum,
        progress: pct,
        speedBps: Math.round(sum / elapsed),
        completedParts: completedCount,
      });
    };

    for (let batchStart = 1; batchStart <= totalParts; batchStart += PRESIGN_BATCH_SIZE) {
      if (getTask()?.status === "aborted") return;
      const batchEnd = Math.min(totalParts, batchStart + PRESIGN_BATCH_SIZE - 1);
      const batchNumbers = Array.from({ length: batchEnd - batchStart + 1 }, (_, i) => batchStart + i);
      const { urls } = await api.presignUploadParts({
        bucket: task.bucket,
        key: task.key,
        uploadId: init.uploadId,
        partNumbers: batchNumbers,
      });

      let cursor = 0;
      const worker = async () => {
        while (cursor < batchNumbers.length) {
          if (getTask()?.status === "aborted") return;
          const partNumber = batchNumbers[cursor++]!;
          const start = (partNumber - 1) * partSize;
          const end = Math.min(task.size, start + partSize);
          const slice = task.file.slice(start, end);
          const url = urls[partNumber];
          if (!url) throw new Error(`Missing presigned URL for part ${partNumber}`);

          let lastErr: unknown;
          for (let attempt = 0; attempt < 4; attempt++) {
            if (getTask()?.status === "aborted") return;
            try {
              const res = await putBlobWithProgress(taskId, url, slice, undefined, (loaded) => {
                partProgress.set(partNumber, loaded);
                updateAggregate();
              });
              partProgress.set(partNumber, slice.size);
              completedCount++;
              uploadedParts.push({ partNumber, etag: res.etag });
              updateAggregate();
              lastErr = null;
              break;
            } catch (err) {
              lastErr = err;
              const typed = err as Error & { status?: number; retryAfterSec?: number };
              if (typed.message === "__ABORTED__" || getTask()?.status === "aborted") throw err;
              const retryable = typed.status === 0 || typed.status === 429 || typed.status === 503 || typed.status === 502 || typed.status === 504;
              if (!retryable || attempt === 3) throw err;
              const delayMs = typed.retryAfterSec
                ? Math.min(30_000, typed.retryAfterSec * 1000)
                : Math.min(15_000, 1000 * 2 ** attempt);
              await sleepMs(delayMs);
            }
          }
          if (lastErr) throw lastErr;
        }
      };

      await Promise.all(Array.from({ length: Math.min(concurrency, batchNumbers.length) }, () => worker()));
    }

    if (getTask()?.status === "aborted") return;

    patchTask({ status: "completing", progress: 99 });
    uploadedParts.sort((a, b) => a.partNumber - b.partNumber);
    await api.completeUpload({
      bucket: task.bucket,
      uploadId: init.uploadId,
      parts: uploadedParts,
    });

    patchTask({
      status: "completed",
      uploadedBytes: task.size,
      progress: 100,
      completedParts: totalParts,
    });
    onAnyComplete?.();
  } catch (err) {
    const msg = err instanceof Error ? err.message : "Upload failed";
    if (msg === "__ABORTED__" || getTask()?.status === "aborted") {
      patchTask({ status: "aborted", error: undefined });
      return;
    }
    patchTask({ status: "error", error: msg });
  }
}

export const useUploadStore = create<UploadStore>((set, get) => ({
  tasks: [],
  drawerOpen: false,
  setDrawerOpen: (open) => set({ drawerOpen: open }),

  enqueueFiles: (bucket, prefix, files, onAnyComplete) => {
    const normalizedPrefix = prefix ? (prefix.endsWith("/") ? prefix : `${prefix}/`) : "";
    const newTasks: UploadTask[] = files.map((file) => {
      const id = `upl_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`;
      const key = `${normalizedPrefix}${file.name}`;
      return {
        id,
        bucket,
        key,
        filename: file.name,
        size: file.size,
        uploadedBytes: 0,
        progress: 0,
        speedBps: 0,
        mode: file.size > 16 * 1024 * 1024 ? "multipart" : "single",
        totalParts: 1,
        completedParts: 0,
        status: "queued",
        createdAt: Date.now(),
        file,
      };
    });

    set((s) => ({
      tasks: [...newTasks, ...s.tasks].slice(0, 50),
      drawerOpen: true,
    }));

    for (const t of newTasks) {
      void runUploadTask(t.id, onAnyComplete);
    }
  },

  cancelTask: async (id) => {
    const task = get().tasks.find((t) => t.id === id);
    if (!task) return;
    set((s) => ({
      tasks: s.tasks.map((t) => (t.id === id ? { ...t, status: "aborted" } : t)),
    }));
    const xhrs = activeXhrs.get(id);
    if (xhrs) {
      for (const x of xhrs) {
        try {
          x.abort();
        } catch {
          // ignore
        }
      }
      activeXhrs.delete(id);
    }
    if (task.mode === "multipart" && task.uploadId) {
      try {
        await api.abortUpload({ bucket: task.bucket, uploadId: task.uploadId });
      } catch {
        // ignore
      }
    }
  },

  retryTask: (id, onAnyComplete) => {
    void runUploadTask(id, onAnyComplete);
  },

  clearFinished: () => {
    set((s) => ({
      tasks: s.tasks.filter((t) => t.status === "uploading" || t.status === "queued" || t.status === "completing"),
    }));
  },
}));
