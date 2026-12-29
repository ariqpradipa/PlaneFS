import * as React from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  ArrowDownIcon,
  ArrowUpIcon,
  CheckCircle2Icon,
  ChevronDownIcon,
  GlobeIcon,
  PencilIcon,
  PlusIcon,
  ShieldAlertIcon,
  Trash2Icon,
  XCircleIcon,
} from "lucide-react";
import { toast } from "sonner";
import {
  CORS_METHODS,
  CORS_RULE_PRESETS,
  corsOriginError,
  corsRequestOriginError,
  findMatchingCorsRule,
  normalizeCorsRules,
  parseRequestedHeaders,
  type BucketCorsRule,
  type CorsMethod,
} from "@planefs/contracts/cors";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Empty, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty";
import { Field, FieldDescription, FieldError, FieldGroup, FieldLabel } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Sheet, SheetContent, SheetDescription, SheetFooter, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Skeleton } from "@/components/ui/skeleton";
import { Spinner } from "@/components/ui/spinner";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";

const WRITE_METHODS: CorsMethod[] = ["PUT", "POST", "DELETE"];

function splitLines(value: string): string[] {
  return value
    .split(/[\n,]/)
    .map((v) => v.trim())
    .filter(Boolean);
}

function rulesToJson(rules: BucketCorsRule[]): string {
  return rules.length ? JSON.stringify({ CORSRules: rules }, null, 2) : "";
}

function parseRulesJson(text: string): { rules: BucketCorsRule[] | null; error: string | null } {
  if (!text.trim()) return { rules: [], error: null };
  try {
    const parsed = JSON.parse(text) as unknown;
    const list = Array.isArray(parsed) ? parsed : (parsed as { CORSRules?: unknown } | null)?.CORSRules;
    if (Array.isArray(list) && list.length === 0) return { rules: [], error: null };
    return { rules: normalizeCorsRules(parsed), error: null };
  } catch (err) {
    return { rules: null, error: errorMessage(err, "Invalid JSON") };
  }
}

function errorMessage(err: unknown, fallback: string): string {
  return err instanceof Error ? err.message : fallback;
}

interface RuleFormState {
  id: string;
  origins: string;
  methods: CorsMethod[];
  allowedHeaders: string;
  exposeHeaders: string;
  maxAge: string;
}

function ruleToForm(rule?: BucketCorsRule): RuleFormState {
  if (rule) {
    return {
      id: rule.ID ?? "",
      origins: rule.AllowedOrigins.join("\n"),
      methods: rule.AllowedMethods,
      allowedHeaders: (rule.AllowedHeaders ?? []).join("\n"),
      exposeHeaders: (rule.ExposeHeaders ?? []).join("\n"),
      maxAge: rule.MaxAgeSeconds !== undefined ? String(rule.MaxAgeSeconds) : "",
    };
  }
  return {
    id: "",
    origins: "",
    methods: ["GET", "HEAD"],
    allowedHeaders: "",
    exposeHeaders: "ETag",
    maxAge: "3600",
  };
}

function formToRule(form: RuleFormState): { rule: BucketCorsRule | null; error: string | null } {
  try {
    const [rule] = normalizeCorsRules([
      {
        ...(form.id.trim() ? { ID: form.id } : {}),
        AllowedOrigins: splitLines(form.origins),
        AllowedMethods: form.methods,
        AllowedHeaders: splitLines(form.allowedHeaders),
        ExposeHeaders: splitLines(form.exposeHeaders),
        ...(form.maxAge.trim() ? { MaxAgeSeconds: form.maxAge.trim() } : {}),
      },
    ]);
    return { rule: rule ?? null, error: null };
  } catch (err) {
    return { rule: null, error: errorMessage(err, "Invalid rule").replace(/^CORSRules\[0\]\./, "") };
  }
}

function RuleEditorDialog({
  open,
  initial,
  title,
  onOpenChange,
  onSave,
}: {
  open: boolean;
  initial?: BucketCorsRule;
  title: string;
  onOpenChange: (open: boolean) => void;
  onSave: (rule: BucketCorsRule) => void;
}) {
  // Mounted fresh (keyed) for every add/edit, so the form starts from `initial`.
  const [form, setForm] = React.useState<RuleFormState>(() => ruleToForm(initial));
  const [submitted, setSubmitted] = React.useState(false);

  const originLines = splitLines(form.origins);
  const originErrors = originLines
    .map((o) => ({ origin: o, error: corsOriginError(o) }))
    .filter((o): o is { origin: string; error: string } => Boolean(o.error));
  const { rule, error } = formToRule(form);
  const anyOrigin = originLines.includes("*");
  const allowsWrites = form.methods.some((m) => WRITE_METHODS.includes(m));

  const toggleMethod = (method: CorsMethod, checked: boolean) => {
    setForm((f) => ({
      ...f,
      methods: checked ? CORS_METHODS.filter((m) => m === method || f.methods.includes(m)) : f.methods.filter((m) => m !== method),
    }));
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitted(true);
    if (!rule) return;
    onSave(rule);
    onOpenChange(false);
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-lg">
        <form onSubmit={handleSubmit}>
          <DialogHeader>
            <DialogTitle>{title}</DialogTitle>
            <DialogDescription>
              A browser on one of these origins may call this bucket with the methods and headers you allow.
            </DialogDescription>
          </DialogHeader>
          <FieldGroup className="my-4 max-h-[60vh] overflow-y-auto pr-1">
            <Field>
              <FieldLabel htmlFor="cors-origins">Allowed origins</FieldLabel>
              <Textarea
                id="cors-origins"
                className="min-h-20 font-mono text-xs"
                placeholder={"https://photos.example.com\nhttps://*.example.com"}
                value={form.origins}
                onChange={(e) => setForm((f) => ({ ...f, origins: e.target.value }))}
                aria-invalid={originErrors.length > 0 || (submitted && originLines.length === 0)}
              />
              {originErrors.length > 0 ? (
                <FieldError>{originErrors[0]!.error}</FieldError>
              ) : (
                <FieldDescription>
                  One per line, as scheme://host[:port] with no path. Use * for any site,
                  https://*.example.com for any subdomain, or http://localhost:* for any port.
                </FieldDescription>
              )}
            </Field>

            {anyOrigin && allowsWrites && (
              <Alert>
                <ShieldAlertIcon />
                <AlertTitle>Any website can send write requests</AlertTitle>
                <AlertDescription>
                  Requests still need a valid signature or presigned URL, but listing the exact app origin is safer than *.
                </AlertDescription>
              </Alert>
            )}

            <Field>
              <FieldLabel>Allowed methods</FieldLabel>
              <div className="flex flex-wrap gap-3">
                {CORS_METHODS.map((m) => (
                  <div key={m} className="flex items-center gap-1.5">
                    <Checkbox
                      id={`cors-method-${m}`}
                      checked={form.methods.includes(m)}
                      onCheckedChange={(v) => toggleMethod(m, Boolean(v))}
                    />
                    <FieldLabel htmlFor={`cors-method-${m}`} className="font-mono text-xs font-normal">
                      {m}
                    </FieldLabel>
                  </div>
                ))}
              </div>
              {submitted && form.methods.length === 0 && <FieldError>Pick at least one method.</FieldError>}
            </Field>

            <div className="grid gap-3 sm:grid-cols-2">
              <Field>
                <FieldLabel htmlFor="cors-allowed-headers">Allowed headers</FieldLabel>
                <Textarea
                  id="cors-allowed-headers"
                  className="min-h-16 font-mono text-xs"
                  placeholder={"*\ncontent-type\nx-amz-*"}
                  value={form.allowedHeaders}
                  onChange={(e) => setForm((f) => ({ ...f, allowedHeaders: e.target.value }))}
                />
                <FieldDescription>Request headers the browser may send. Leave empty to allow none.</FieldDescription>
              </Field>
              <Field>
                <FieldLabel htmlFor="cors-expose-headers">Expose headers</FieldLabel>
                <Textarea
                  id="cors-expose-headers"
                  className="min-h-16 font-mono text-xs"
                  placeholder={"ETag\nx-amz-version-id"}
                  value={form.exposeHeaders}
                  onChange={(e) => setForm((f) => ({ ...f, exposeHeaders: e.target.value }))}
                />
                <FieldDescription>Response headers the app can read. ETag is always exposed.</FieldDescription>
              </Field>
            </div>

            <div className="grid gap-3 sm:grid-cols-2">
              <Field>
                <FieldLabel htmlFor="cors-max-age">Max age (seconds)</FieldLabel>
                <Input
                  id="cors-max-age"
                  type="number"
                  min={0}
                  value={form.maxAge}
                  onChange={(e) => setForm((f) => ({ ...f, maxAge: e.target.value }))}
                />
                <FieldDescription>How long a browser may cache the preflight answer.</FieldDescription>
              </Field>
              <Field>
                <FieldLabel htmlFor="cors-rule-id">Rule ID (optional)</FieldLabel>
                <Input
                  id="cors-rule-id"
                  placeholder="ente-web"
                  value={form.id}
                  onChange={(e) => setForm((f) => ({ ...f, id: e.target.value }))}
                />
              </Field>
            </div>

            {submitted && error && originErrors.length === 0 && <FieldError>{error}</FieldError>}
          </FieldGroup>
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>
              Cancel
            </Button>
            <Button type="submit" disabled={submitted && !rule}>
              Save rule
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

function RuleCard({
  rule,
  index,
  count,
  onEdit,
  onDelete,
  onMove,
}: {
  rule: BucketCorsRule;
  index: number;
  count: number;
  onEdit: () => void;
  onDelete: () => void;
  onMove: (delta: -1 | 1) => void;
}) {
  return (
    <div className="rounded-lg border p-3" data-testid="cors-rule">
      <div className="flex items-start justify-between gap-2">
        <div className="min-w-0 space-y-2">
          <div className="flex items-center gap-2 text-xs text-muted-foreground">
            <span className="font-medium text-foreground">Rule {index + 1}</span>
            {rule.ID && <span className="font-mono">{rule.ID}</span>}
          </div>
          <div className="flex flex-wrap gap-1">
            {rule.AllowedOrigins.map((o) => (
              <Badge key={o} variant={o === "*" ? "secondary" : "outline"} className="max-w-full truncate font-mono text-[11px]">
                {o === "*" ? "* any origin" : o}
              </Badge>
            ))}
          </div>
          <div className="flex flex-wrap gap-1">
            {rule.AllowedMethods.map((m) => (
              <Badge key={m} variant="secondary" className="font-mono text-[10px]">
                {m}
              </Badge>
            ))}
          </div>
          <div className="grid gap-x-4 gap-y-0.5 text-xs text-muted-foreground sm:grid-cols-3 [&>*]:min-w-0 [&>*]:break-words">
            <span>
              Headers: <span className="font-mono">{rule.AllowedHeaders?.join(", ") || "none"}</span>
            </span>
            <span>
              Expose: <span className="font-mono">{rule.ExposeHeaders?.join(", ") || "defaults"}</span>
            </span>
            <span>
              Max age: <span className="font-mono">{rule.MaxAgeSeconds !== undefined ? `${rule.MaxAgeSeconds}s` : "browser default"}</span>
            </span>
          </div>
        </div>
        <div className="flex shrink-0 items-center gap-0.5">
          <Button variant="ghost" size="icon-xs" aria-label={`Move rule ${index + 1} up`} disabled={index === 0} onClick={() => onMove(-1)}>
            <ArrowUpIcon />
          </Button>
          <Button
            variant="ghost"
            size="icon-xs"
            aria-label={`Move rule ${index + 1} down`}
            disabled={index === count - 1}
            onClick={() => onMove(1)}
          >
            <ArrowDownIcon />
          </Button>
          <Button variant="ghost" size="icon-xs" aria-label={`Edit rule ${index + 1}`} onClick={onEdit}>
            <PencilIcon />
          </Button>
          <Button variant="ghost" size="icon-xs" aria-label={`Delete rule ${index + 1}`} onClick={onDelete}>
            <Trash2Icon className="text-destructive" />
          </Button>
        </div>
      </div>
    </div>
  );
}

function OriginTester({ rules }: { rules: BucketCorsRule[] }) {
  const [origin, setOrigin] = React.useState("");
  const [method, setMethod] = React.useState<CorsMethod>("PUT");
  const [headers, setHeaders] = React.useState("content-type");
  const trimmed = origin.trim();
  const originError = trimmed ? corsRequestOriginError(trimmed) : null;
  const match = trimmed && !originError
    ? findMatchingCorsRule(rules, { origin: trimmed, method, requestHeaders: parseRequestedHeaders(headers) })
    : null;
  const matchIndex = match ? rules.indexOf(match) : -1;

  return (
    <div className="space-y-2 rounded-lg border border-dashed p-3">
      <div className="text-sm font-medium">Test a request</div>
      <div className="grid gap-2 sm:grid-cols-[minmax(0,1fr)_7rem_minmax(0,1fr)]">
        <Input
          aria-label="Origin to test"
          className="font-mono text-xs"
          placeholder="https://photos.example.com"
          value={origin}
          onChange={(e) => setOrigin(e.target.value)}
        />
        <Select value={method} onValueChange={(v) => v && setMethod(v as CorsMethod)}>
          <SelectTrigger className="w-full" aria-label="Method to test">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {CORS_METHODS.map((m) => (
              <SelectItem key={m} value={m}>
                {m}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <Input
          aria-label="Request headers to test"
          className="font-mono text-xs"
          placeholder="content-type, x-amz-date"
          value={headers}
          onChange={(e) => setHeaders(e.target.value)}
        />
      </div>
      {trimmed &&
        (originError ? (
          <p className="text-xs text-destructive">{originError}</p>
        ) : match ? (
          <p className="flex items-center gap-1.5 text-xs text-emerald-600 dark:text-emerald-400">
            <CheckCircle2Icon className="size-3.5" />
            Allowed by rule {matchIndex + 1}
            {match.ID ? ` (${match.ID})` : ""}. The browser gets Access-Control-Allow-Origin:{" "}
            <span className="font-mono">{match.AllowedOrigins.includes("*") ? "*" : trimmed}</span>
          </p>
        ) : (
          <p className="flex items-center gap-1.5 text-xs text-destructive">
            <XCircleIcon className="size-3.5" />
            Blocked: no rule allows this origin, method and headers together.
          </p>
        ))}
    </div>
  );
}

export function BucketCorsSheet({ bucket, onOpenChange }: { bucket: string | null; onOpenChange: (open: boolean) => void }) {
  const open = Boolean(bucket);
  const corsQuery = useQuery({
    queryKey: ["bucket-cors", bucket],
    queryFn: () => api.getBucketCors(bucket!),
    enabled: open,
    // Unsaved edits live in the editor below; don't swap the rules under the user while they edit.
    refetchOnWindowFocus: false,
    staleTime: 30_000,
  });
  const [saving, setSaving] = React.useState(false);

  return (
    <Sheet open={open} onOpenChange={(o) => !o && !saving && onOpenChange(false)}>
      <SheetContent side="right" className="w-full gap-0 data-[side=right]:sm:max-w-2xl">
        <SheetHeader className="border-b">
          <SheetTitle className="flex items-center gap-2">
            <GlobeIcon className="size-4 text-sky-500" />
            CORS rules
          </SheetTitle>
          <SheetDescription>
            Choose which websites can read from or upload to <span className="font-mono text-foreground">{bucket}</span> from
            a browser. The first rule that matches the origin, method and headers decides the Access-Control-Allow-Origin
            answer.
          </SheetDescription>
        </SheetHeader>
        {corsQuery.isLoading || !bucket ? (
          <div className="flex-1 space-y-3 p-4">
            <Skeleton className="h-24 w-full" />
            <Skeleton className="h-24 w-full" />
          </div>
        ) : corsQuery.isError || !corsQuery.data ? (
          <div className="flex-1 p-4">
            <Alert variant="destructive">
              <XCircleIcon />
              <AlertTitle>Couldn't load CORS rules</AlertTitle>
              <AlertDescription>{errorMessage(corsQuery.error, "Request failed")}</AlertDescription>
            </Alert>
          </div>
        ) : (
          <CorsRulesEditor
            key={`${bucket}:${corsQuery.dataUpdatedAt}`}
            bucket={bucket}
            initialRules={corsQuery.data.rules}
            saving={saving}
            setSaving={setSaving}
            onClose={() => onOpenChange(false)}
          />
        )}
      </SheetContent>
    </Sheet>
  );
}

function CorsRulesEditor({
  bucket,
  initialRules,
  saving,
  setSaving,
  onClose,
}: {
  bucket: string;
  initialRules: BucketCorsRule[];
  saving: boolean;
  setSaving: (saving: boolean) => void;
  onClose: () => void;
}) {
  const queryClient = useQueryClient();
  const [draft, setDraft] = React.useState<BucketCorsRule[]>(initialRules);
  const [dirty, setDirty] = React.useState(false);
  const [tab, setTab] = React.useState("rules");
  const [jsonText, setJsonText] = React.useState(() => rulesToJson(initialRules));
  const [editor, setEditor] = React.useState<{ key: number; index: number; initial?: BucketCorsRule } | null>(null);
  const [confirmRemoveAll, setConfirmRemoveAll] = React.useState(false);

  const jsonCheck = React.useMemo(() => parseRulesJson(jsonText), [jsonText]);

  const updateDraft = (next: BucketCorsRule[]) => {
    setDraft(next);
    setJsonText(rulesToJson(next));
    setDirty(true);
  };

  const [editorSeq, setEditorSeq] = React.useState(0);
  const openEditor = (index: number, initial?: BucketCorsRule) => {
    setEditorSeq((n) => n + 1);
    setEditor({ key: editorSeq + 1, index, initial });
  };

  const saveRule = (rule: BucketCorsRule) => {
    if (!editor) return;
    if (editor.index < 0) updateDraft([...draft, rule]);
    else updateDraft(draft.map((r, i) => (i === editor.index ? rule : r)));
  };

  const moveRule = (index: number, delta: -1 | 1) => {
    const next = [...draft];
    const [r] = next.splice(index, 1);
    next.splice(index + delta, 0, r!);
    updateDraft(next);
  };

  const handleTabChange = (value: unknown) => {
    const v = String(value);
    if (v === "rules" && tab === "json") {
      if (!jsonCheck.rules) {
        toast.error("Fix the JSON validation error before switching back to Rules.");
        return;
      }
      setDraft(jsonCheck.rules);
    }
    setTab(v);
  };

  const pendingRules = tab === "json" ? jsonCheck.rules : draft;

  const persist = async (rules: BucketCorsRule[]) => {
    setSaving(true);
    try {
      const res = rules.length > 0 ? await api.putBucketCors(bucket, rules) : await api.deleteBucketCors(bucket);
      toast.success(
        res.configured
          ? `Saved ${res.rules.length} CORS rule${res.rules.length === 1 ? "" : "s"} for "${bucket}"`
          : `Removed CORS rules from "${bucket}"`,
      );
      setSaving(false);
      // Remounts this editor with the saved, server-normalized rules.
      queryClient.setQueryData(["bucket-cors", bucket], res);
      await queryClient.invalidateQueries({ queryKey: ["buckets"] });
    } catch (err) {
      toast.error(errorMessage(err, "Failed to save CORS rules"));
      setSaving(false);
    }
  };

  const serverCount = initialRules.length;
  const canSave = Boolean(pendingRules) && dirty;

  return (
    <>
      <div className="min-h-0 flex-1 overflow-x-hidden overflow-y-auto p-5">
        <Tabs value={tab} onValueChange={handleTabChange}>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <TabsList>
              <TabsTrigger value="rules">Rules ({draft.length})</TabsTrigger>
              <TabsTrigger value="json">JSON</TabsTrigger>
            </TabsList>
            {tab === "rules" && (
              <div className="flex items-center gap-1">
                <DropdownMenu>
                  <DropdownMenuTrigger render={<Button variant="outline" size="sm" />}>
                    From template
                    <ChevronDownIcon className="size-3.5" />
                  </DropdownMenuTrigger>
                  <DropdownMenuContent align="end" className="w-72">
                    {CORS_RULE_PRESETS.map((p) => (
                      <DropdownMenuItem key={p.id} className="items-start" onClick={() => openEditor(-1, p.rule)}>
                        <div className="flex min-w-0 flex-col gap-0.5">
                          <span className="font-medium">{p.label}</span>
                          <span className="text-xs leading-snug text-muted-foreground">{p.description}</span>
                        </div>
                      </DropdownMenuItem>
                    ))}
                  </DropdownMenuContent>
                </DropdownMenu>
                <Button size="sm" onClick={() => openEditor(-1)}>
                  <PlusIcon className="size-4" />
                  Add rule
                </Button>
              </div>
            )}
          </div>

          <TabsContent value="rules" className="mt-4 space-y-3">
            {draft.length === 0 ? (
              <Empty className="border">
                <EmptyMedia variant="icon">
                  <GlobeIcon />
                </EmptyMedia>
                <EmptyHeader>
                  <EmptyTitle>No CORS rules</EmptyTitle>
                  <EmptyDescription>
                    Web apps on other sites can't read upload responses from this bucket. Add a rule for each app that
                    talks to it from the browser.
                  </EmptyDescription>
                </EmptyHeader>
              </Empty>
            ) : (
              draft.map((rule, i) => (
                <RuleCard
                  key={`${i}-${rule.ID ?? ""}-${rule.AllowedOrigins.join(",")}`}
                  rule={rule}
                  index={i}
                  count={draft.length}
                  onEdit={() => openEditor(i, rule)}
                  onDelete={() => updateDraft(draft.filter((_, j) => j !== i))}
                  onMove={(d) => moveRule(i, d)}
                />
              ))
            )}
            {draft.length > 0 && <OriginTester rules={draft} />}
          </TabsContent>

          <TabsContent value="json" className="mt-4 space-y-2">
            <Field>
              <FieldLabel htmlFor="cors-json">CORS configuration (AWS S3 CORSRules)</FieldLabel>
              <Textarea
                id="cors-json"
                className="min-h-80 font-mono text-xs"
                spellCheck={false}
                placeholder={'{\n  "CORSRules": [\n    { "AllowedOrigins": ["https://app.example.com"], "AllowedMethods": ["GET", "PUT"] }\n  ]\n}'}
                value={jsonText}
                onChange={(e) => {
                  setJsonText(e.target.value);
                  setDirty(true);
                }}
                aria-invalid={Boolean(jsonCheck.error)}
              />
              {jsonCheck.error ? (
                <FieldError>{jsonCheck.error}</FieldError>
              ) : (
                <FieldDescription>Same format as aws s3api put-bucket-cors. Empty means no rules.</FieldDescription>
              )}
            </Field>
          </TabsContent>
        </Tabs>
      </div>

      <SheetFooter className="flex-row items-center justify-between border-t">
        <Button variant="destructive" size="sm" disabled={saving || serverCount === 0} onClick={() => setConfirmRemoveAll(true)}>
          <Trash2Icon className="size-3.5" />
          Remove all
        </Button>
        <div className="flex items-center gap-2">
          {dirty && <span className="text-xs text-muted-foreground">Unsaved changes</span>}
          <Button variant="outline" size="sm" disabled={saving} onClick={onClose}>
            Cancel
          </Button>
          <Button size="sm" disabled={saving || !canSave} onClick={() => pendingRules && void persist(pendingRules)}>
            {saving && <Spinner className="size-3.5" />}
            Save rules
          </Button>
        </div>
      </SheetFooter>

      {editor && (
        <RuleEditorDialog
          key={editor.key}
          open
          initial={editor.initial}
          title={editor.index >= 0 ? `Edit rule ${editor.index + 1}` : "Add CORS rule"}
          onOpenChange={(o) => !o && setEditor(null)}
          onSave={saveRule}
        />
      )}

      <AlertDialog open={confirmRemoveAll} onOpenChange={setConfirmRemoveAll}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Remove all CORS rules from &quot;{bucket}&quot;?</AlertDialogTitle>
            <AlertDialogDescription>
              Web apps on other sites will stop being able to read responses from this bucket. Signed requests from
              servers and CLI tools are not affected.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              onClick={() => {
                setConfirmRemoveAll(false);
                void persist([]);
              }}
            >
              Remove rules
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </>
  );
}
