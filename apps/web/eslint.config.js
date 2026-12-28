import js from "@eslint/js";
import reactHooks from "eslint-plugin-react-hooks";
import tseslint from "typescript-eslint";

const BANNED_HTML_ELEMENTS = {
  button: "Use <Button> from '@/components/ui/button'.",
  input: "Use <Input>, <InputGroup>, <Checkbox>, <Switch>, <Slider>, or <FileDropzone> from '@/components/ui/*'.",
  select: "Use <Select>, <NativeSelect>, or <Combobox> from '@/components/ui/*'.",
  option: "Use <SelectItem> or <NativeSelectOption> from '@/components/ui/*'.",
  optgroup: "Use <SelectGroup> or <NativeSelectOptGroup> from '@/components/ui/*'.",
  textarea: "Use <Textarea> from '@/components/ui/textarea'.",
  label: "Use <FieldLabel> from '@/components/ui/field' or <Label> from '@/components/ui/label'.",
  fieldset: "Use <FieldSet> from '@/components/ui/field'.",
  legend: "Use <FieldLegend> from '@/components/ui/field'.",
  table: "Use <Table> from '@/components/ui/table'.",
  thead: "Use <TableHeader> from '@/components/ui/table'.",
  tbody: "Use <TableBody> from '@/components/ui/table'.",
  tfoot: "Use <TableFooter> from '@/components/ui/table'.",
  tr: "Use <TableRow> from '@/components/ui/table'.",
  th: "Use <TableHead> from '@/components/ui/table'.",
  td: "Use <TableCell> from '@/components/ui/table'.",
  dialog: "Use <Dialog>, <AlertDialog>, or <Sheet> from '@/components/ui/*'.",
  progress: "Use <Progress> from '@/components/ui/progress'.",
  meter: "Use <Progress> or <ChartContainer> from '@/components/ui/*'.",
  hr: "Use <Separator> from '@/components/ui/separator'.",
  kbd: "Use <Kbd> / <KbdGroup> from '@/components/ui/kbd'.",
  details: "Use <Accordion> or <Collapsible> from '@/components/ui/*'.",
  summary: "Use <AccordionTrigger> or <CollapsibleTrigger> from '@/components/ui/*'.",
  pre: "Use <CodeBlock> from '@/components/ui/code-block'.",
};

const bannedTagRules = Object.entries(BANNED_HTML_ELEMENTS).map(([tag, msg]) => ({
  selector: `JSXOpeningElement[name.name='${tag}']`,
  message: `Raw <${tag}> is forbidden outside src/components/ui/. ${msg}`,
}));

export default tseslint.config(
  js.configs.recommended,
  ...tseslint.configs.recommended,
  {
    files: ["src/**/*.{ts,tsx}"],
    ignores: ["src/components/ui/**"],
    plugins: { "react-hooks": reactHooks },
    rules: {
      ...reactHooks.configs.recommended.rules,
      "@typescript-eslint/no-explicit-any": "off",
      "@typescript-eslint/no-unused-vars": ["warn", { argsIgnorePattern: "^_", varsIgnorePattern: "^_" }],
      "no-restricted-syntax": [
        "error",
        ...bannedTagRules,
        {
          selector: "CallExpression[callee.object.name='window'][callee.property.name=/^(alert|confirm|prompt)$/]",
          message: "Use shadcn <AlertDialog> or Sonner toast() instead of native browser dialogs.",
        },
      ],
      "no-restricted-imports": [
        "error",
        {
          patterns: [
            {
              group: ["@radix-ui/*", "radix-ui", "@base-ui/*"],
              message: "Import UI primitives through '@/components/ui/*' rather than raw headless libraries.",
            },
          ],
        },
      ],
    },
  },
  {
    files: ["src/components/ui/**/*.{ts,tsx}"],
    rules: {
      "@typescript-eslint/no-explicit-any": "off",
      "@typescript-eslint/no-unused-vars": "off",
      "@typescript-eslint/no-empty-object-type": "off",
    },
  },
);
