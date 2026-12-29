import * as React from "react"
import { cn } from "cn"
import { CheckIcon, CopyIcon, TerminalIcon } from "lucide-react"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"

export interface CodeBlockProps {
  code: string
  language?: string
  title?: string
  maxHeightClassName?: string
  wrap?: boolean
  className?: string
}

function CodeBlock({
  code,
  language,
  title,
  maxHeightClassName = "max-h-96",
  wrap = false,
  className,
}: CodeBlockProps) {
  const [copied, setCopied] = React.useState(false)

  const handleCopy = React.useCallback(async () => {
    try {
      await navigator.clipboard.writeText(code)
      setCopied(true)
      window.setTimeout(() => setCopied(false), 1800)
    } catch {
      // Fallback for non-HTTPS contexts
      const el = document.createElement("textarea")
      el.value = code
      el.style.position = "fixed"
      el.style.opacity = "0"
      document.body.appendChild(el)
      el.select()
      document.execCommand("copy")
      document.body.removeChild(el)
      setCopied(true)
      window.setTimeout(() => setCopied(false), 1800)
    }
  }, [code])

  return (
    <div
      data-slot="code-block"
      className={cn(
        "w-full min-w-0 max-w-full overflow-hidden rounded-xl border bg-muted/40 text-card-foreground",
        className
      )}
    >
      <div className="flex min-w-0 items-center justify-between gap-2 border-b bg-muted/60 px-3.5 py-2">
        <div className="flex min-w-0 items-center gap-2">
          <TerminalIcon className="size-3.5 shrink-0 text-muted-foreground" />
          {title && (
            <span className="truncate font-mono text-xs font-medium text-foreground">
              {title}
            </span>
          )}
          {language && (
            <Badge variant="secondary" className="h-4 shrink-0 px-1.5 font-mono text-[10px] uppercase">
              {language}
            </Badge>
          )}
        </div>
        <Button
          type="button"
          variant="ghost"
          size="xs"
          onClick={handleCopy}
          className="h-6 shrink-0 gap-1 px-2 text-xs text-muted-foreground hover:text-foreground"
        >
          {copied ? (
            <>
              <CheckIcon className="size-3 text-emerald-500" />
              <span>Copied</span>
            </>
          ) : (
            <>
              <CopyIcon className="size-3" />
              <span>Copy</span>
            </>
          )}
        </Button>
      </div>
      <div className={cn("w-full max-w-full overflow-auto p-3.5", maxHeightClassName)}>
        <pre
          className={cn(
            "font-mono text-xs leading-relaxed text-foreground/90 tabular-nums",
            wrap ? "w-full break-all whitespace-pre-wrap" : "w-max min-w-full whitespace-pre"
          )}
        >
          <code>{code}</code>
        </pre>
      </div>
    </div>
  )
}

export { CodeBlock }
