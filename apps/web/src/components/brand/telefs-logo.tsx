import { cn } from "cn";

export function TelefsLogo({ className }: { className?: string }) {
  return (
    <div
      className={cn(
        "flex size-7 shrink-0 items-center justify-center rounded-lg bg-zinc-950 text-sky-400 shadow-xs ring-1 ring-white/15 dark:bg-zinc-900 dark:ring-white/12",
        className
      )}
    >
      <svg
        viewBox="0 0 24 24"
        fill="none"
        stroke="currentColor"
        strokeWidth="2.1"
        strokeLinecap="round"
        strokeLinejoin="round"
        className="size-4"
        aria-hidden="true"
      >
        <path d="M21 5 2 12.5l7 1.75L19 7l-7.5 8.5V20l3.25-3.25L19 19l2-14Z" />
      </svg>
    </div>
  );
}
