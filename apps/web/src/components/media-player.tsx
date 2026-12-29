import * as React from "react";
import {
  CheckIcon,
  CopyIcon,
  FastForwardIcon,
  FileAudioIcon,
  GaugeIcon,
  Maximize2Icon,
  PauseIcon,
  PictureInPicture2Icon,
  PlayIcon,
  RepeatIcon,
  RewindIcon,
  SkipBackIcon,
  SkipForwardIcon,
  TerminalIcon,
  TimerIcon,
  Volume2Icon,
  VolumeXIcon,
  ZapIcon,
} from "lucide-react";
import { toast } from "sonner";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Progress } from "@/components/ui/progress";
import { Separator } from "@/components/ui/separator";
import { Slider } from "@/components/ui/slider";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { copyToClipboard, formatBytes } from "@/lib/format";

const PLAYBACK_RATES = ["0.5", "0.75", "1", "1.25", "1.5", "2", "2.5", "3"] as const;

export function formatMediaTime(seconds: number): string {
  if (!Number.isFinite(seconds) || seconds < 0) return "0:00";
  const whole = Math.floor(seconds);
  const h = Math.floor(whole / 3600);
  const m = Math.floor((whole % 3600) / 60);
  const s = whole % 60;
  if (h > 0) {
    return `${h}:${String(m).padStart(2, "0")}:${String(s).padStart(2, "0")}`;
  }
  return `${m}:${String(s).padStart(2, "0")}`;
}

/**
 * Parses human timestamp inputs like `1:23:45`, `42:15`, `45m`, `90s`, or `120` into seconds.
 */
export function parseTimestampToSeconds(raw: string): number | null {
  const input = raw.trim().toLowerCase();
  if (!input) return null;

  // Colon format: MM:SS or HH:MM:SS
  if (input.includes(":")) {
    const parts = input.split(":").map((p) => Number(p.trim()));
    if (parts.some((n) => !Number.isFinite(n) || n < 0)) return null;
    if (parts.length === 2) return parts[0]! * 60 + parts[1]!;
    if (parts.length === 3) return parts[0]! * 3600 + parts[1]! * 60 + parts[2]!;
    return null;
  }

  // Unit shorthand: e.g. `1h20m`, `42m`, `90s`
  const unitMatch = input.match(/^(?:(\d+(?:\.\d+)?)h)?\s*(?:(\d+(?:\.\d+)?)m)?\s*(?:(\d+(?:\.\d+)?)s)?$/);
  if (unitMatch && (unitMatch[1] || unitMatch[2] || unitMatch[3])) {
    const h = Number(unitMatch[1] || 0);
    const m = Number(unitMatch[2] || 0);
    const s = Number(unitMatch[3] || 0);
    return h * 3600 + m * 60 + s;
  }

  // Plain numeric seconds
  const num = Number(input);
  if (Number.isFinite(num) && num >= 0) return num;
  return null;
}

export interface PlanefsMediaPlayerProps {
  kind: "video" | "audio";
  src: string;
  filename: string;
  contentType: string;
  sizeBytes: number;
  isHls?: boolean;
  vlcCommand?: string;
  mpvCommand?: string;
}

export function PlanefsMediaPlayer({
  kind,
  src,
  filename,
  contentType,
  sizeBytes,
  isHls,
  vlcCommand,
  mpvCommand,
}: PlanefsMediaPlayerProps) {
  const mediaRef = React.useRef<HTMLVideoElement | HTMLAudioElement | null>(null);
  const [playing, setPlaying] = React.useState(false);
  const [currentTime, setCurrentTime] = React.useState(0);
  const [duration, setDuration] = React.useState(0);
  const [bufferedPct, setBufferedPct] = React.useState(0);
  const [volume, setVolume] = React.useState(1);
  const [muted, setMuted] = React.useState(false);
  const [loop, setLoop] = React.useState(false);
  const [rate, setRate] = React.useState("1");
  const [jumpInput, setJumpInput] = React.useState("");
  const [mediaError, setMediaError] = React.useState<string | null>(null);
  const [copiedUrl, setCopiedUrl] = React.useState(false);

  const syncBuffered = React.useCallback((el: HTMLMediaElement) => {
    if (!Number.isFinite(el.duration) || el.duration <= 0) {
      setBufferedPct(0);
      return;
    }
    let furthest = 0;
    for (let i = 0; i < el.buffered.length; i++) {
      const end = el.buffered.end(i);
      if (end > furthest) furthest = end;
    }
    setBufferedPct(Math.min(100, Math.round((furthest / el.duration) * 100)));
  }, []);

  const togglePlay = () => {
    const el = mediaRef.current;
    if (!el) return;
    if (el.paused) {
      void el.play().catch((err) => {
        setMediaError(err instanceof Error ? err.message : "Browser playback blocked or unsupported codec");
      });
    } else {
      el.pause();
    }
  };

  const seekTo = (targetSec: number) => {
    const el = mediaRef.current;
    if (!el) return;
    const maxSec = Number.isFinite(el.duration) && el.duration > 0 ? el.duration : targetSec;
    const clamped = Math.max(0, Math.min(maxSec, targetSec));
    el.currentTime = clamped;
    setCurrentTime(clamped);
  };

  const seekBy = (deltaSec: number) => {
    const el = mediaRef.current;
    if (!el) return;
    seekTo((el.currentTime || 0) + deltaSec);
  };

  const handleRateChange = (nextRate: string) => {
    const num = Number(nextRate);
    if (!Number.isFinite(num) || num <= 0) return;
    setRate(nextRate);
    if (mediaRef.current) {
      mediaRef.current.playbackRate = num;
    }
  };

  const handleVolumeChange = (nextVol: number) => {
    const clamped = Math.max(0, Math.min(1, nextVol));
    setVolume(clamped);
    setMuted(clamped === 0);
    if (mediaRef.current) {
      mediaRef.current.volume = clamped;
      mediaRef.current.muted = clamped === 0;
    }
  };

  const toggleMute = () => {
    const el = mediaRef.current;
    const nextMuted = !muted;
    setMuted(nextMuted);
    if (el) el.muted = nextMuted;
  };

  const toggleLoop = () => {
    const next = !loop;
    setLoop(next);
    if (mediaRef.current) mediaRef.current.loop = next;
  };

  const handleJumpSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const parsed = parseTimestampToSeconds(jumpInput);
    if (parsed === null) {
      toast.error("Enter a valid timestamp like 42:15, 1:05:30, or 15m");
      return;
    }
    seekTo(parsed);
    toast.success(`Jumped to ${formatMediaTime(parsed)}`);
  };

  const handleFullscreen = () => {
    const el = mediaRef.current;
    if (!el) return;
    if (document.fullscreenElement) {
      void document.exitFullscreen();
    } else if (el.requestFullscreen) {
      void el.requestFullscreen();
    }
  };

  const handlePiP = async () => {
    const el = mediaRef.current as HTMLVideoElement | null;
    if (!el || kind !== "video" || !("requestPictureInPicture" in el)) return;
    try {
      if (document.pictureInPictureElement) {
        await document.exitPictureInPicture();
      } else {
        await el.requestPictureInPicture();
      }
    } catch {
      toast.error("Picture-in-Picture unavailable in this browser");
    }
  };

  const handleCopyStreamUrl = async () => {
    const ok = await copyToClipboard(src);
    if (ok) {
      setCopiedUrl(true);
      toast.success("Direct streaming URL copied (ready for VLC, MPV, IINA, Infuse, Kodi)");
      setTimeout(() => setCopiedUrl(false), 2000);
    }
  };

  const mediaEvents = {
    onPlay: () => setPlaying(true),
    onPause: () => setPlaying(false),
    onLoadedMetadata: (e: React.SyntheticEvent<HTMLMediaElement>) => {
      const el = e.currentTarget;
      el.playbackRate = Number(rate) || 1;
      el.volume = volume;
      el.muted = muted;
      el.loop = loop;
      if (Number.isFinite(el.duration)) setDuration(el.duration);
      syncBuffered(el);
      setMediaError(null);
    },
    onTimeUpdate: (e: React.SyntheticEvent<HTMLMediaElement>) => {
      setCurrentTime(e.currentTarget.currentTime);
      syncBuffered(e.currentTarget);
    },
    onProgress: (e: React.SyntheticEvent<HTMLMediaElement>) => {
      syncBuffered(e.currentTarget);
    },
    onError: () => {
      setMediaError(
        "Your browser cannot natively decode this container/codec (e.g., HEVC/DTS MKV or non-Safari HLS). Copy the direct stream URL below to stream immediately in VLC, MPV, or Infuse with full seeking!"
      );
    },
  };

  return (
    <div className="w-full min-w-0 space-y-3">
      {/* Media Surface */}
      {kind === "video" ? (
        <div className="relative flex w-full min-w-0 items-center justify-center overflow-hidden rounded-xl border bg-black">
          <video
            ref={mediaRef as React.RefObject<HTMLVideoElement>}
            src={src}
            preload="metadata"
            playsInline
            crossOrigin="anonymous"
            className="block max-h-[min(46dvh,460px)] w-full max-w-full bg-black object-contain"
            onClick={togglePlay}
            {...mediaEvents}
          />
        </div>
      ) : (
        <div className="flex w-full min-w-0 flex-col items-center gap-3 rounded-xl border bg-muted/30 px-6 py-6 text-center">
          <div className="flex size-12 items-center justify-center rounded-full bg-pink-500/15 text-pink-500">
            <FileAudioIcon className="size-6" />
          </div>
          <div className="min-w-0 max-w-full">
            <div className="truncate font-mono text-sm font-medium">{filename}</div>
            <div className="text-xs text-muted-foreground tabular-nums">
              {contentType} · {formatBytes(sizeBytes)}
            </div>
          </div>
          <audio
            ref={mediaRef as React.RefObject<HTMLAudioElement>}
            src={src}
            preload="metadata"
            crossOrigin="anonymous"
            className="hidden"
            {...mediaEvents}
          />
        </div>
      )}

      {mediaError && (
        <Alert>
          <AlertTitle className="text-xs">External Player Recommended for This Format</AlertTitle>
          <AlertDescription className="text-xs">{mediaError}</AlertDescription>
        </Alert>
      )}

      {/* Timeline Scrubber & Buffered Progress */}
      <div className="w-full min-w-0 space-y-2.5 rounded-xl border bg-muted/20 p-3.5">
        <div className="flex flex-wrap items-center justify-between gap-2 text-xs tabular-nums">
          <div className="flex items-center gap-2 font-mono">
            <span className="font-medium text-foreground">{formatMediaTime(currentTime)}</span>
            <span className="text-muted-foreground">/</span>
            <span className="text-muted-foreground">
              {duration > 0 ? formatMediaTime(duration) : "--:--"}
            </span>
          </div>
          <div className="flex flex-wrap items-center gap-1.5">
            <Badge variant="outline" className="gap-1 font-mono text-[10px]">
              <ZapIcon className="size-2.5 text-emerald-500" />
              206 Range Seek
            </Badge>
            {isHls && (
              <Badge variant="secondary" className="font-mono text-[10px]">
                HLS Rewritten
              </Badge>
            )}
            <Badge variant="secondary" className="font-mono text-[10px] tabular-nums">
              {rate}x · Buf {bufferedPct}%
            </Badge>
          </div>
        </div>

        <Slider
          min={0}
          max={duration > 0 ? duration : 100}
          step={0.5}
          value={[duration > 0 ? Math.min(duration, currentTime) : 0]}
          disabled={duration <= 0}
          onValueChange={(val) => {
            const next = Array.isArray(val) ? val[0] : val;
            if (typeof next === "number") seekTo(next);
          }}
        />
        <Progress value={bufferedPct} className="h-1 gap-0 opacity-60" />

        {/* Transport Controls Row */}
        <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
          <div className="flex flex-wrap items-center gap-1">
            <Tooltip>
              <TooltipTrigger render={<Button variant="outline" size="xs" onClick={() => seekBy(-60)} />}>
                <SkipBackIcon className="size-3.5" />
                -1m
              </TooltipTrigger>
              <TooltipContent>Back 1 minute</TooltipContent>
            </Tooltip>
            <Tooltip>
              <TooltipTrigger render={<Button variant="outline" size="xs" onClick={() => seekBy(-15)} />}>
                <RewindIcon className="size-3.5" />
                -15s
              </TooltipTrigger>
              <TooltipContent>Back 15 seconds</TooltipContent>
            </Tooltip>
            <Button size="sm" onClick={togglePlay}>
              {playing ? <PauseIcon className="size-3.5" /> : <PlayIcon className="size-3.5" />}
              {playing ? "Pause" : "Play"}
            </Button>
            <Tooltip>
              <TooltipTrigger render={<Button variant="outline" size="xs" onClick={() => seekBy(15)} />}>
                +15s
                <FastForwardIcon className="size-3.5" />
              </TooltipTrigger>
              <TooltipContent>Forward 15 seconds</TooltipContent>
            </Tooltip>
            <Tooltip>
              <TooltipTrigger render={<Button variant="outline" size="xs" onClick={() => seekBy(60)} />}>
                +1m
                <SkipForwardIcon className="size-3.5" />
              </TooltipTrigger>
              <TooltipContent>Forward 1 minute</TooltipContent>
            </Tooltip>
          </div>

          <div className="flex items-center gap-2">
            <Tooltip>
              <TooltipTrigger
                render={
                  <Button variant="ghost" size="icon-xs" onClick={toggleMute} aria-label={muted ? "Unmute" : "Mute"} />
                }
              >
                {muted || volume === 0 ? <VolumeXIcon className="size-3.5" /> : <Volume2Icon className="size-3.5" />}
              </TooltipTrigger>
              <TooltipContent>{muted || volume === 0 ? "Unmute" : "Mute"}</TooltipContent>
            </Tooltip>
            <div className="w-20">
              <Slider
                min={0}
                max={1}
                step={0.05}
                value={[muted ? 0 : volume]}
                onValueChange={(val) => {
                  const next = Array.isArray(val) ? val[0] : val;
                  if (typeof next === "number") handleVolumeChange(next);
                }}
              />
            </div>
            <Tooltip>
              <TooltipTrigger
                render={
                  <Button
                    variant={loop ? "secondary" : "ghost"}
                    size="icon-xs"
                    onClick={toggleLoop}
                    aria-label="Toggle loop"
                  />
                }
              >
                <RepeatIcon className="size-3.5" />
              </TooltipTrigger>
              <TooltipContent>{loop ? "Disable loop" : "Loop playback"}</TooltipContent>
            </Tooltip>
            {kind === "video" && (
              <>
                <Tooltip>
                  <TooltipTrigger
                    render={
                      <Button
                        variant="ghost"
                        size="icon-xs"
                        aria-label="Picture-in-Picture"
                        onClick={() => void handlePiP()}
                      />
                    }
                  >
                    <PictureInPicture2Icon className="size-3.5" />
                  </TooltipTrigger>
                  <TooltipContent>Picture-in-Picture</TooltipContent>
                </Tooltip>
                <Tooltip>
                  <TooltipTrigger
                    render={
                      <Button
                        variant="ghost"
                        size="icon-xs"
                        aria-label="Fullscreen"
                        onClick={handleFullscreen}
                      />
                    }
                  >
                    <Maximize2Icon className="size-3.5" />
                  </TooltipTrigger>
                  <TooltipContent>Fullscreen</TooltipContent>
                </Tooltip>
              </>
            )}
          </div>
        </div>

        <Separator />

        {/* Playback Speed + Exact Timestamp Jump Row */}
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex max-w-full flex-wrap items-center gap-1.5">
            <span className="flex items-center gap-1 text-[11px] font-medium text-muted-foreground">
              <GaugeIcon className="size-3" />
              Speed
            </span>
            <ToggleGroup
              variant="outline"
              size="sm"
              spacing={0}
              className="max-w-full flex-wrap"
              value={[rate]}
              onValueChange={(vals) => {
                if (vals[0]) handleRateChange(vals[0]);
              }}
            >
              {PLAYBACK_RATES.map((r) => (
                <ToggleGroupItem key={r} value={r} className="h-6 px-1.5 font-mono text-[11px]">
                  {r}x
                </ToggleGroupItem>
              ))}
            </ToggleGroup>
          </div>

          <form onSubmit={handleJumpSubmit} className="flex min-w-0 items-center gap-1.5">
            <TimerIcon className="size-3.5 shrink-0 text-muted-foreground" />
            <Input
              value={jumpInput}
              onChange={(e) => setJumpInput(e.target.value)}
              placeholder="00:42:15"
              className="h-7 w-28 font-mono text-xs sm:w-32"
              aria-label="Jump to timestamp (mm:ss or hh:mm:ss)"
            />
            <Button type="submit" variant="secondary" size="xs">
              Jump
            </Button>
          </form>
        </div>

        {/* External Native Players (VLC / MPV / Infuse / Kodi) */}
        <div className="flex flex-wrap items-center justify-between gap-2 border-t pt-2.5">
          <span className="text-[11px] text-muted-foreground">
            Direct encrypted stream · works in VLC, MPV, IINA, Infuse &amp; Kodi
          </span>
          <div className="flex flex-wrap items-center gap-1.5">
            <Button variant="outline" size="xs" onClick={() => void handleCopyStreamUrl()}>
              {copiedUrl ? <CheckIcon className="size-3 text-emerald-500" /> : <CopyIcon className="size-3" />}
              {copiedUrl ? "Copied URL" : "Copy Stream URL"}
            </Button>
            {vlcCommand && (
              <Button
                variant="ghost"
                size="xs"
                onClick={() => {
                  void copyToClipboard(vlcCommand);
                  toast.success("VLC stream command copied");
                }}
              >
                <TerminalIcon className="size-3" />
                VLC
              </Button>
            )}
            {mpvCommand && (
              <Button
                variant="ghost"
                size="xs"
                onClick={() => {
                  void copyToClipboard(mpvCommand);
                  toast.success("MPV stream command copied");
                }}
              >
                <TerminalIcon className="size-3" />
                MPV
              </Button>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
