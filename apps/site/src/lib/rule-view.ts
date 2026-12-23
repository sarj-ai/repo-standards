import { changedLineMarks } from "@sarj/design/line-diff";

import type { Rule } from "./catalog";

export interface RuleExampleView {
  readonly exampleId: string;
  readonly title: string;
  readonly before: string;
  readonly after: string;
  readonly expectedSeverity: string;
  readonly language: string;
  readonly marks: {
    readonly before: { readonly range: string } | undefined;
    readonly after: { readonly range: string } | undefined;
  };
}

const DESCRIPTIONS = {
  "repository/artifacts/bespoke-iac-verifiers":
    "Keep verifiers in owned tools.",
  "repository/artifacts/conflicting-frontend-configs":
    "Keep one lockfile and frontend config per package root.",
  "repository/artifacts/cross-package-duplicates":
    "Share files copied across packages.",
  "repository/artifacts/legacy-stylesheets":
    "Use native CSS or Tailwind instead of legacy preprocessors.",
  "repository/artifacts/local-residue":
    "Review tracked caches, backups and logs.",
  "repository/artifacts/makefile-growth":
    "New or larger Makefiles need an exception.",
  "repository/artifacts/migration-consolidation":
    "Review multiple new SQL revisions and duplicate dbmate versions per stream.",
  "repository/artifacts/operational-script-tests":
    "Review tests in operational directories.",
  "repository/artifacts/script-test-directories":
    "Block new code in script test directories.",
  "repository/artifacts/schema-derived-config-examples":
    "Generate config examples from schemas.",
  "repository/artifacts/terraform-examples": "Document inputs in variables.tf.",
  "repository/artifacts/terraform-test-files":
    "Declare the roots that keep .tftest files.",
  "repository/artifacts/undeclared-images":
    "Declare each tracked image’s purpose.",
  "repository/artifacts/unmanaged-lint-baselines":
    "Keep lint debt in managed baselines.",
  "repository/artifacts/unreferenced-public-assets":
    "Keep tracked public assets referenced.",
  "repository/artifacts/unreferenced-script":
    "Connect scripts to tracked callers.",
  "repository/artifacts/untyped-javascript":
    "Use TypeScript or declare required JS.",
  "repository/documentation/added-markdown": "Review new Markdown pages.",
  "repository/documentation/generated-sources":
    "Regenerate docs from their declared source.",
  "repository/documentation/local-links":
    "Point relative links at tracked paths.",
  "repository/documentation/make-targets": "Name Make targets that exist.",
  "repository/documentation/markdown-only-change":
    "Review standalone documentation changes.",
  "repository/documentation/markdown-word-growth":
    "Keep net Markdown growth within budget.",
  "repository/documentation/placement": "Keep Markdown in owned locations.",
  "repository/documentation/pull-request-template-sections":
    "Include required PR template headings.",
  "repository/frontend/nextjs-route-boundaries":
    "Provide Next.js App Router root and segment boundaries.",
  "repository/frontend/nextjs-router-topology":
    "Avoid Next.js App Router collisions and pages drift.",
  "repository/terraform/module-cluster":
    "Review cohesion behind Terraform filename clusters.",
  "repository/terraform/module-layout":
    "Keep interfaces inside their owning module.",
} as const satisfies Record<Rule["rule_id"], string>;

export function ruleDescription(rule: Rule): string {
  return DESCRIPTIONS[rule["rule_id"]];
}

export function ruleExamples(rule: Rule): readonly RuleExampleView[] {
  return rule.examples.map((example) => ({
    exampleId: example.id,
    title: example.title,
    before: example.before,
    after: example.after,
    expectedSeverity: example["expected_severity"],
    language: example.language,
    marks: changedLineMarks(example.before, example.after),
  }));
}
