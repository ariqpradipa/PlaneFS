import * as React from "react";
import { cn } from "@/lib/utils";

interface PlanefsLogoProps {
  className?: string;
  /** "tile" renders the obsidian squircle app icon; "mark" renders the standalone transparent emblem. */
  variant?: "tile" | "mark";
}

export function PlanefsLogo({ className, variant = "tile" }: PlanefsLogoProps) {
  const uid = React.useId().replace(/:/g, "");
  const bgId = `${uid}-bg`;
  const glowId = `${uid}-glow`;
  const vaultLeftId = `${uid}-vl`;
  const vaultRightId = `${uid}-vr`;
  const creaseId = `${uid}-cr`;
  const wingLeftId = `${uid}-wl`;
  const wingRightId = `${uid}-wr`;

  if (variant === "mark") {
    return (
      <svg
        viewBox="0 0 64 64"
        fill="none"
        className={cn("size-7 shrink-0", className)}
        aria-hidden="true"
      >
        <defs>
          <linearGradient id={vaultLeftId} x1="18" y1="25" x2="18" y2="54" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stopColor="#0284C7" />
            <stop offset="100%" stopColor="#0369A1" />
          </linearGradient>
          <linearGradient id={vaultRightId} x1="35" y1="35" x2="35" y2="54" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stopColor="#0369A1" />
            <stop offset="100%" stopColor="#075985" />
          </linearGradient>
          <linearGradient id={creaseId} x1="53" y1="10" x2="24" y2="43" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stopColor="#38BDF8" />
            <stop offset="100%" stopColor="#0EA5E9" />
          </linearGradient>
          <linearGradient id={wingLeftId} x1="32" y1="10" x2="32" y2="33" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stopColor="#FFFFFF" />
            <stop offset="100%" stopColor="#F1F5F9" />
          </linearGradient>
          <linearGradient id={wingRightId} x1="41" y1="10" x2="41" y2="44" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stopColor="#F8FAFC" />
            <stop offset="100%" stopColor="#E2E8F0" />
          </linearGradient>
        </defs>
        <polygon points="10.8,25.4 23.3,32.4 26.4,42.6 26.4,54.1 10.8,45.2" fill={`url(#${vaultLeftId})`} />
        <polygon points="26.4,42.6 29.2,35.7 44.0,44.0 26.4,54.1" fill={`url(#${vaultRightId})`} />
        <polygon points="23.3,32.4 53.5,10.5 26.4,42.6" fill={`url(#${creaseId})`} />
        <polygon points="26.4,42.6 53.5,10.5 29.2,35.7" fill="#0EA5E9" />
        <polygon points="10.8,25.4 53.5,10.5 23.3,32.4" fill={`url(#${wingLeftId})`} />
        <polygon points="29.2,35.7 53.5,10.5 44.0,44.0" fill={`url(#${wingRightId})`} />
      </svg>
    );
  }

  return (
    <svg
      viewBox="0 0 64 64"
      fill="none"
      className={cn(
        "size-7 shrink-0 rounded-[22%] shadow-xs ring-1 ring-black/10 dark:ring-white/10",
        className,
      )}
      aria-hidden="true"
    >
      <defs>
        <linearGradient id={bgId} x1="32" y1="0" x2="32" y2="64" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#121621" />
          <stop offset="100%" stopColor="#09090B" />
        </linearGradient>
        <radialGradient id={glowId} cx="65%" cy="22%" r="65%">
          <stop offset="0%" stopColor="#38BDF8" stopOpacity="0.14" />
          <stop offset="100%" stopColor="#38BDF8" stopOpacity="0" />
        </radialGradient>
        <linearGradient id={vaultLeftId} x1="18" y1="25" x2="18" y2="54" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#0284C7" />
          <stop offset="100%" stopColor="#0369A1" />
        </linearGradient>
        <linearGradient id={vaultRightId} x1="35" y1="35" x2="35" y2="54" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#0369A1" />
          <stop offset="100%" stopColor="#075985" />
        </linearGradient>
        <linearGradient id={creaseId} x1="53" y1="10" x2="24" y2="43" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#38BDF8" />
          <stop offset="100%" stopColor="#0EA5E9" />
        </linearGradient>
        <linearGradient id={wingLeftId} x1="32" y1="10" x2="32" y2="33" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#FFFFFF" />
          <stop offset="100%" stopColor="#F1F5F9" />
        </linearGradient>
        <linearGradient id={wingRightId} x1="41" y1="10" x2="41" y2="44" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#F8FAFC" />
          <stop offset="100%" stopColor="#E2E8F0" />
        </linearGradient>
      </defs>
      <rect width="64" height="64" rx="14.5" fill={`url(#${bgId})`} />
      <rect width="64" height="64" rx="14.5" fill={`url(#${glowId})`} />
      <rect
        x="0.75"
        y="0.75"
        width="62.5"
        height="62.5"
        rx="13.75"
        fill="none"
        stroke="#FFFFFF"
        strokeOpacity="0.13"
        strokeWidth="1.5"
      />
      <polygon points="10.8,25.4 23.3,32.4 26.4,42.6 26.4,54.1 10.8,45.2" fill={`url(#${vaultLeftId})`} />
      <polygon points="26.4,42.6 29.2,35.7 44.0,44.0 26.4,54.1" fill={`url(#${vaultRightId})`} />
      <polygon points="23.3,32.4 53.5,10.5 26.4,42.6" fill={`url(#${creaseId})`} />
      <polygon points="26.4,42.6 53.5,10.5 29.2,35.7" fill="#0EA5E9" />
      <polygon points="10.8,25.4 53.5,10.5 23.3,32.4" fill={`url(#${wingLeftId})`} />
      <polygon points="29.2,35.7 53.5,10.5 44.0,44.0" fill={`url(#${wingRightId})`} />
    </svg>
  );
}
