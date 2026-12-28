import * as React from "react"
import { cn } from "cn"
import { UploadCloudIcon } from "lucide-react"
import { Button } from "@/components/ui/button"

export interface FileDropzoneProps {
  onFilesSelected: (files: File[]) => void
  multiple?: boolean
  accept?: string
  disabled?: boolean
  title?: string
  description?: string
  compact?: boolean
  className?: string
}

function FileDropzone({
  onFilesSelected,
  multiple = true,
  accept,
  disabled = false,
  title = "Drop files to upload to Telegram S3",
  description = "Supports resumable multipart uploads with automatic TFENC1 encryption",
  compact = false,
  className,
}: FileDropzoneProps) {
  const inputRef = React.useRef<HTMLInputElement | null>(null)
  const [dragging, setDragging] = React.useState(false)

  const handleFiles = React.useCallback(
    (list: FileList | null) => {
      if (!list || list.length === 0 || disabled) return
      const files = Array.from(list)
      onFilesSelected(files)
      if (inputRef.current) {
        inputRef.current.value = ""
      }
    },
    [disabled, onFilesSelected]
  )

  return (
    <div
      data-slot="file-dropzone"
      data-dragging={dragging}
      onDragOver={(e) => {
        e.preventDefault()
        if (!disabled) setDragging(true)
      }}
      onDragEnter={(e) => {
        e.preventDefault()
        if (!disabled) setDragging(true)
      }}
      onDragLeave={(e) => {
        e.preventDefault()
        if (!e.currentTarget.contains(e.relatedTarget as Node | null)) {
          setDragging(false)
        }
      }}
      onDrop={(e) => {
        e.preventDefault()
        setDragging(false)
        handleFiles(e.dataTransfer.files)
      }}
      onClick={() => {
        if (!disabled) inputRef.current?.click()
      }}
      role="button"
      tabIndex={disabled ? -1 : 0}
      onKeyDown={(e) => {
        if (!disabled && (e.key === "Enter" || e.key === " ")) {
          e.preventDefault()
          inputRef.current?.click()
        }
      }}
      className={cn(
        "group relative flex cursor-pointer flex-col items-center justify-center rounded-xl border border-dashed border-border bg-card/60 text-center transition-all outline-none hover:border-ring/70 hover:bg-muted/40 focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/40",
        dragging && "border-ring bg-primary/5 ring-3 ring-ring/30",
        disabled && "pointer-events-none opacity-50",
        compact ? "gap-2 px-4 py-4 sm:flex-row sm:justify-between sm:text-left" : "gap-3 px-6 py-8",
        className
      )}
    >
      <input
        ref={inputRef}
        type="file"
        multiple={multiple}
        accept={accept}
        disabled={disabled}
        className="sr-only"
        onChange={(e) => handleFiles(e.target.files)}
      />
      <div className={cn("flex items-center gap-3", !compact && "flex-col")}>
        <div
          className={cn(
            "flex shrink-0 items-center justify-center rounded-lg border bg-background text-muted-foreground shadow-xs transition-colors group-hover:text-foreground",
            dragging && "border-ring text-primary",
            compact ? "size-9" : "size-11"
          )}
        >
          <UploadCloudIcon className={compact ? "size-4" : "size-5"} />
        </div>
        <div className="space-y-0.5">
          <div className="text-sm font-medium text-foreground">{title}</div>
          <div className="text-xs text-muted-foreground">{description}</div>
        </div>
      </div>
      <Button
        type="button"
        variant="outline"
        size="sm"
        disabled={disabled}
        onClick={(e) => {
          e.stopPropagation()
          inputRef.current?.click()
        }}
      >
        Browse files
      </Button>
    </div>
  )
}

export { FileDropzone }
