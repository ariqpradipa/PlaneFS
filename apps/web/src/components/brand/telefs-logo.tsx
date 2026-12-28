import { cn } from "cn";

export function TelefsLogo({ className }: { className?: string }) {
  return (
    <div
      className={cn(
        "flex size-7 shrink-0 items-center justify-center rounded-lg bg-gradient-to-br from-sky-500 via-cyan-500 to-indigo-600 text-white shadow-sm ring-1 ring-white/20",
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
