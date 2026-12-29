import * as React from "react";
import {
  CheckIcon,
  CopyIcon,
  ExternalLinkIcon,
  GridIcon,
  Maximize2Icon,
  RotateCcwIcon,
  RotateCwIcon,
  ZoomInIcon,
  ZoomOutIcon,
} from "lucide-react";
import { toast } from "sonner";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Slider } from "@/components/ui/slider";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { copyToClipboard, formatBytes } from "@/lib/format";

export interface PlanefsImageViewerProps {
  src: string;
  filename: string;
  contentType: string;
  sizeBytes: number;
}

export function PlanefsImageViewer({ src, filename, contentType, sizeBytes }: PlanefsImageViewerProps) {
  const [zoom, setZoom] = React.useState(100);
  const [rotation, setRotation] = React.useState(0);
  const [checkerboard, setCheckerboard] = React.useState(false);
  const [dims, setDims] = React.useState<{ w: number; h: number } | null>(null);
  const [loadFailed, setLoadFailed] = React.useState(false);
  const [copied, setCopied] = React.useState(false);

  const handleCopyUrl = async () => {
    const ok = await copyToClipboard(src);
    if (ok) {
      setCopied(true);
      toast.success("Direct image streaming URL copied");
      setTimeout(() => setCopied(false), 2000);
    }
  };

  return (
    <div className="w-full min-w-0 space-y-3">
      {/* Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border bg-muted/20 px-3 py-2">
        <div className="flex flex-wrap items-center gap-1.5">
          <Tooltip>
            <TooltipTrigger
              render={
                <Button
                  variant="outline"
                  size="icon-xs"
                  onClick={() => setZoom((z) => Math.max(25, z - 25))}
                  aria-label="Zoom out"
                />
              }
            >
              <ZoomOutIcon className="size-3.5" />
            </TooltipTrigger>
            <TooltipContent>Zoom out</TooltipContent>
          </Tooltip>
          <div className="w-24">
            <Slider
              min={25}
              max={400}
              step={25}
              value={[zoom]}
              onValueChange={(v) => {
                const next = Array.isArray(v) ? v[0] : v;
                if (typeof next === "number") setZoom(next);
              }}
            />
          </div>
          <Tooltip>
            <TooltipTrigger
              render={
                <Button
                  variant="outline"
                  size="icon-xs"
                  onClick={() => setZoom((z) => Math.min(400, z + 25))}
                  aria-label="Zoom in"
                />
              }
            >
              <ZoomInIcon className="size-3.5" />
            </TooltipTrigger>
            <TooltipContent>Zoom in</TooltipContent>
          </Tooltip>
          <Badge variant="secondary" className="font-mono text-[10px] tabular-nums">
            {zoom}%
          </Badge>
          <Button
            variant="ghost"
            size="xs"
            onClick={() => {
              setZoom(100);
              setRotation(0);
            }}
          >
            <Maximize2Icon className="size-3" />
            Fit
          </Button>
          <Tooltip>
            <TooltipTrigger
              render={
                <Button
                  variant="outline"
                  size="icon-xs"
                  onClick={() => setRotation((r) => (r - 90 + 360) % 360)}
                  aria-label="Rotate counterclockwise"
                />
              }
            >
              <RotateCcwIcon className="size-3.5" />
            </TooltipTrigger>
            <TooltipContent>Rotate 90° CCW</TooltipContent>
          </Tooltip>
          <Tooltip>
            <TooltipTrigger
              render={
                <Button
                  variant="outline"
                  size="icon-xs"
                  onClick={() => setRotation((r) => (r + 90) % 360)}
                  aria-label="Rotate clockwise"
                />
              }
            >
              <RotateCwIcon className="size-3.5" />
            </TooltipTrigger>
            <TooltipContent>Rotate 90° CW</TooltipContent>
          </Tooltip>
          <Tooltip>
            <TooltipTrigger
              render={
                <Button
                  variant={checkerboard ? "secondary" : "ghost"}
                  size="icon-xs"
                  onClick={() => setCheckerboard((v) => !v)}
                  aria-label="Toggle transparency grid"
                />
              }
            >
              <GridIcon className="size-3.5" />
            </TooltipTrigger>
            <TooltipContent>Toggle transparency grid</TooltipContent>
          </Tooltip>
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          {dims && (
            <Badge variant="outline" className="font-mono text-[10px] tabular-nums">
              {dims.w} × {dims.h}
            </Badge>
          )}
          <Badge variant="outline" className="font-mono text-[10px] tabular-nums">
            {contentType} · {formatBytes(sizeBytes)}
          </Badge>
        </div>
      </div>

      {/* Interactive Image Canvas */}
      {loadFailed ? (
        <Alert>
          <AlertTitle className="text-xs">Native Browser Decode Unavailable</AlertTitle>
          <AlertDescription className="text-xs">
            This image format (e.g., Camera RAW, HEIC, TIFF, or PSD) cannot be decoded directly by this browser.
            Use the direct stream URL or download button to open it in Preview, Lightroom, or Photoshop.
          </AlertDescription>
        </Alert>
      ) : (
        <div
          className="flex max-h-[min(50dvh,500px)] min-h-56 w-full overflow-auto rounded-xl border bg-muted/20 p-3"
          style={
            checkerboard
              ? {
                  backgroundImage:
                    "linear-gradient(45deg, rgba(128,128,128,0.18) 25%, transparent 25%), linear-gradient(-45deg, rgba(128,128,128,0.18) 25%, transparent 25%), linear-gradient(45deg, transparent 75%, rgba(128,128,128,0.18) 75%), linear-gradient(-45deg, transparent 75%, rgba(128,128,128,0.18) 75%)",
                  backgroundSize: "16px 16px",
                  backgroundPosition: "0 0, 0 8px, 8px -8px, -8px 0px",
                }
              : undefined
          }
        >
          <img
            src={src}
            alt={filename}
            crossOrigin="anonymous"
            onLoad={(e) => {
              const img = e.currentTarget;
              setDims({ w: img.naturalWidth, h: img.naturalHeight });
              setLoadFailed(false);
            }}
            onError={() => setLoadFailed(true)}
            className="m-auto block rounded object-contain transition-transform duration-150 select-none"
            style={{
              maxHeight: zoom === 100 ? "min(46dvh, 468px)" : "none",
              maxWidth: zoom === 100 ? "100%" : "none",
              width: zoom === 100 ? "auto" : `${zoom}%`,
              transform: rotation !== 0 ? `rotate(${rotation}deg)` : undefined,
            }}
          />
        </div>
      )}

      {/* Direct Link & CDN Actions */}
      <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-muted-foreground">
        <span>Encrypted media · HTTP 304 ETag caching &amp; Range enabled</span>
        <div className="flex items-center gap-1.5">
          <Button variant="outline" size="xs" onClick={() => void handleCopyUrl()}>
            {copied ? <CheckIcon className="size-3 text-emerald-500" /> : <CopyIcon className="size-3" />}
            {copied ? "Copied URL" : "Copy Media URL"}
          </Button>
          <Button variant="ghost" size="xs" onClick={() => window.open(src, "_blank", "noopener,noreferrer")}>
            <ExternalLinkIcon className="size-3" />
            Open Full
          </Button>
        </div>
      </div>
    </div>
  );
}
