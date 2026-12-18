import { readFileSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const SCRIPT_DIR = dirname(__filename);

interface FileSummary {
  file: string;
  added: number;
  removed: number;
  riskTags: string[];
}

interface CliOptions {
  inputPath: string | null;
  staged: boolean;
  json: boolean;
  maxTokens: number;
}

const RISK_PATTERNS: Array<{ tag: string; regex: RegExp }> = [
  { tag: "auth", regex: /\b(auth|jwt|oauth|session|login|password|passwd)\b/i },
  { tag: "secret-var", regex: /\b(secret|api_key|apikey|access_token|private_key)\b/i },
  { tag: "sql", regex: /\b(SELECT|INSERT|UPDATE|DELETE|DROP|ALTER)\b/i },
  { tag: "exec-sink", regex: /\b(eval|exec|shell\s*=\s*True|os\.system|child_process)\b/i },
  { tag: "xss-sink", regex: /(innerHTML|dangerouslySetInnerHTML)/i },
  { tag: "vn-pii", regex: /\b(cccd|cmnd|mst|ma_so_thue|0[0-9]{11})\b/i },
  { tag: "db-uri", regex: /(postgres|mysql|mongodb|redis):\/\//i },
];

function parseArgs(argv: string[]): CliOptions {
  const opts: CliOptions = {
    inputPath: null,
    staged: false,
    json: false,
    maxTokens: 340,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--input" && argv[i + 1]) {
      opts.inputPath = argv[i + 1];
      i += 1;
    } else if (arg === "--staged") {
      opts.staged = true;
    } else if (arg === "--json") {
      opts.json = true;
    } else if (arg === "--max-tokens" && argv[i + 1]) {
      const parsed = Number.parseInt(argv[i + 1], 10);
      if (Number.isFinite(parsed) && parsed > 50) {
        opts.maxTokens = Math.min(parsed, 349);
      }
      i += 1;
    }
  }
  return opts;
}

function loadDiffText(opts: CliOptions): string {
  if (opts.staged) {
    return execFileSync("git", ["diff", "--cached"], { encoding: "utf8" });
  }
  if (opts.inputPath === "-") {
    return readFileSync(0, "utf8");
  }
  if (opts.inputPath) {
    const resolved = resolve(process.cwd(), opts.inputPath);
    return readFileSync(resolved, "utf8");
  }
  const defaultSample = resolve(SCRIPT_DIR, "..", "templates", "sample-risky-changes.diff");
  return readFileSync(defaultSample, "utf8");
}

function summarizeDiff(diffText: string): FileSummary[] {
  const summaries: FileSummary[] = [];
  let current: FileSummary | null = null;
  const tagSet = new Set<string>();

  const flush = (): void => {
    if (current) {
      current.riskTags = Array.from(tagSet).sort();
      summaries.push(current);
      tagSet.clear();
    }
  };

  for (const line of diffText.split(/\r?\n/)) {
    if (line.startsWith("diff --git ")) {
      flush();
      const parts = line.split(" ");
      const bPath = parts[3] ? parts[3].replace(/^b\//, "") : "unknown";
      current = { file: bPath, added: 0, removed: 0, riskTags: [] };
      continue;
    }
    if (line.startsWith("+++ b/")) {
      if (!current) {
        current = { file: line.slice(6).trim(), added: 0, removed: 0, riskTags: [] };
      } else {
        current.file = line.slice(6).trim();
      }
      continue;
    }
    if (!current) {
      current = { file: "patch.diff", added: 0, removed: 0, riskTags: [] };
    }
    if (line.startsWith("+") && !line.startsWith("+++")) {
      current.added += 1;
      const body = line.slice(1);
      for (const rule of RISK_PATTERNS) {
        if (rule.regex.test(body)) {
          tagSet.add(rule.tag);
        }
      }
    } else if (line.startsWith("-") && !line.startsWith("---")) {
      current.removed += 1;
    }
  }
  flush();
  return summaries;
}

function estimateTokens(text: string): number {
  return Math.ceil(text.length / 4);
}

function buildCompactBrief(summaries: FileSummary[], maxTokens: number): string {
  const totalAdded = summaries.reduce((acc, s) => acc + s.added, 0);
  const totalRemoved = summaries.reduce((acc, s) => acc + s.removed, 0);
  const allTags = Array.from(new Set(summaries.flatMap((s) => s.riskTags))).sort();

  const header = [
    "# AI PR Security Brief",
    `Files: ${summaries.length} | Diff: +${totalAdded} / -${totalRemoved}`,
    `Risk Tags: ${allTags.length > 0 ? allTags.join(", ") : "none"}`,
    "",
    "## Changed Files",
  ];

  const lines = [...header];
  const charBudget = maxTokens * 4;
  let included = 0;

  for (const item of summaries) {
    const tags = item.riskTags.length > 0 ? ` [${item.riskTags.join(",")}]` : "";
    const entry = `- ${item.file} (+${item.added}/-${item.removed})${tags}`;
    const candidate = [...lines, entry, "", "## Focus: Verify flagged sinks & secrets locally."].join("\n");
    if (candidate.length > charBudget) {
      break;
    }
    lines.push(entry);
    included += 1;
  }

  const remaining = summaries.length - included;
  if (remaining > 0) {
    lines.push(`- ... +${remaining} more file(s) omitted to stay <${maxTokens} tokens`);
  }
  lines.push("");
  lines.push("## Focus: Run secret_pii_scanner.py before merge.");
  return lines.join("\n");
}

function main(): void {
  const opts = parseArgs(process.argv.slice(2));
  const diffText = loadDiffText(opts);
  const summaries = summarizeDiff(diffText);

  if (opts.json) {
    const brief = buildCompactBrief(summaries, opts.maxTokens);
    console.log(
      JSON.stringify(
        {
          files: summaries,
          estimatedTokens: estimateTokens(brief),
          maxTokens: opts.maxTokens,
          brief,
        },
        null,
        2,
      ),
    );
    return;
  }

  const brief = buildCompactBrief(summaries, opts.maxTokens);
  const est = estimateTokens(brief);
  console.log(`${brief}\n<!-- est_tokens: ${est} (< ${opts.maxTokens}) -->`);
}

main();
