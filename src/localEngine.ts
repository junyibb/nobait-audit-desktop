import { invoke } from "@tauri-apps/api/core";
import { open, save } from "@tauri-apps/plugin-dialog";
import type { LicenseStatus, LocalFinding, LocalScanResult, ScannedFileItem } from "./types";

export function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

export async function pickAndScanDirectory(): Promise<LocalScanResult | null> {
  if (!isTauriRuntime()) return null;
  const selected = await open({
    directory: true,
    multiple: false,
    title: "选择要进行本地零上传审计的源码目录",
  });
  if (!selected || Array.isArray(selected)) return null;
  return invoke<LocalScanResult>("scan_local_path", { targetPath: selected });
}

export async function pickAndScanArchive(): Promise<LocalScanResult | null> {
  if (!isTauriRuntime()) return null;
  const selected = await open({
    directory: false,
    multiple: false,
    title: "选择 .jar / .war / .zip 进行本地静态审计",
    filters: [{ name: "Archives", extensions: ["jar", "war", "zip"] }],
  });
  if (!selected || Array.isArray(selected)) return null;
  return invoke<LocalScanResult>("scan_local_path", { targetPath: selected });
}

export async function readSourceFile(rootPath: string, relPath: string): Promise<string> {
  return invoke<string>("read_local_file", { rootPath, relPath });
}

export async function exportReportNative(defaultName: string, content: string): Promise<string | null> {
  if (isTauriRuntime()) {
    const outPath = await save({
      defaultPath: defaultName,
      filters: [{ name: "Report", extensions: ["md", "json", "sarif"] }],
    });
    if (!outPath) return null;
    return invoke<string>("save_report_file", { outputPath: outPath, content });
  }
  const blob = new Blob([content], { type: "text/plain;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = defaultName;
  a.click();
  URL.revokeObjectURL(url);
  return defaultName;
}

export async function verifyLicenseToken(token: string): Promise<LicenseStatus> {
  if (isTauriRuntime()) {
    return invoke<LicenseStatus>("verify_nobait_license", { token });
  }
  if (!token.trim()) {
    return { authenticated: false, tier: "FREE", offlineMode: true };
  }
  const res = await fetch("https://nobait.org/api/v1/audit/quota", {
    headers: { Authorization: `Bearer ${token.trim()}` },
  });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  const data = await res.json();
  return {
    authenticated: Boolean(data.authenticated),
    tier: String(data.tier || "FREE"),
    userEmail: data.userEmail || null,
    offlineMode: false,
  };
}

// Browser-preview local zero-upload scanner (uses FileList from webkitdirectory)
const BROWSER_RULES: Array<{
  ruleId: string;
  category: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
  title: string;
  description: string;
  standard: string;
  sink: string;
  re: RegExp;
  remediation: string;
  diff: string;
}> = [
  {
    ruleId: "JAVA-SQLI-MYBATIS",
    category: "SQL Injection",
    severity: "CRITICAL",
    title: "MyBatis ${...} Unescaped SQL Interpolation",
    description: "MyBatis ${...} directly concatenates input into SQL without parameterization.",
    standard: "CWE-89 / OWASP A03",
    sink: "MyBatis ${...}",
    re: /(select|insert|update|delete|order\s+by|where)\b.*\$\{[a-zA-Z0-9_.]+\}/i,
    remediation: "Use #{param} instead of ${param}, or validate ORDER BY columns via an allowlist.",
    diff: "- WHERE name = '${name}'\n+ WHERE name = #{name}",
  },
  {
    ruleId: "CMDI-EXEC",
    category: "Command Injection",
    severity: "CRITICAL",
    title: "Dynamic OS Command Execution",
    description: "Executing shell commands with dynamic parameters can lead to RCE.",
    standard: "CWE-78 / OWASP A03",
    sink: "exec / Runtime.exec",
    re: /(Runtime\.getRuntime\(\)\.exec|execSync\s*\(\s*`[^`]*\$\{|subprocess\.(Popen|run)\([^)]*shell\s*=\s*True)/,
    remediation: "Avoid invoking a shell; pass a fixed executable and argument array.",
    diff: "- execSync(`cmd ${arg}`)\n+ execFileSync('cmd', [arg], { shell: false })",
  },
  {
    ruleId: "SECRET-HARDCODED-KEY",
    category: "Hardcoded Secret",
    severity: "CRITICAL",
    title: "Hardcoded Cloud / Stripe / Private Key",
    description: "Credentials committed into source code can be extracted for account takeover.",
    standard: "CWE-798 / OWASP A07",
    sink: "Secret Literal",
    re: /(AKIA[0-9A-Z]{16}|LTAI[0-9A-Za-z]{16,24}|sk_live_[0-9a-zA-Z]{20,}|-----BEGIN (RSA |EC )?PRIVATE KEY-----)/,
    remediation: "Revoke the key immediately and move secrets to environment variables.",
    diff: "- const key = 'sk_live_...';\n+ const key = process.env.STRIPE_SECRET_KEY;",
  },
  {
    ruleId: "JS-XSS-INNERHTML",
    category: "XSS",
    severity: "HIGH",
    title: "Unsanitized HTML Injection (dangerouslySetInnerHTML / innerHTML)",
    description: "Raw HTML injection enables client-side script execution.",
    standard: "CWE-79 / OWASP A03",
    sink: "innerHTML",
    re: /(dangerouslySetInnerHTML|\.innerHTML\s*=)/,
    remediation: "Sanitize HTML using DOMPurify before rendering.",
    diff: "- el.innerHTML = raw;\n+ el.innerHTML = DOMPurify.sanitize(raw);",
  },
];

export async function scanBrowserFileList(
  fileList: FileList,
): Promise<{ result: LocalScanResult; fileContents: Record<string, string> }> {
  const started = performance.now();
  const files: ScannedFileItem[] = [];
  const findings: LocalFinding[] = [];
  const fileContents: Record<string, string> = {};
  const languages: Record<string, number> = {};
  let totalLines = 0;

  const list = Array.from(fileList).slice(0, 600);
  const rootName = list[0]?.webkitRelativePath?.split("/")[0] || "LocalProject";

  for (const f of list) {
    const rel = f.webkitRelativePath || f.name;
    if (/(node_modules|\.git|dist|build|target)\//.test(rel)) continue;
    const ext = rel.split(".").pop()?.toLowerCase() || "";
    if (!["java", "jsp", "xml", "go", "ts", "tsx", "js", "jsx", "py", "php", "yml", "yaml", "properties"].includes(ext)) {
      continue;
    }
    if (f.size > 1024 * 1024) continue;
    const text = await f.text();
    fileContents[rel] = text;
    const lines = text.split(/\r?\n/);
    totalLines += lines.length;
    languages[ext] = (languages[ext] || 0) + 1;

    let fc = 0;
    lines.forEach((line, idx) => {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith("//") || trimmed.startsWith("#")) return;
      for (const r of BROWSER_RULES) {
        if (r.re.test(line)) {
          fc++;
          findings.push({
            id: `${r.ruleId}-${rel}-${idx + 1}`,
            ruleId: r.ruleId,
            category: r.category,
            severity: r.severity,
            title: r.title,
            description: r.description,
            standard: r.standard,
            filePath: rel,
            lineNumber: idx + 1,
            language: ext,
            sourcePoint: "Local Entry / Parameter",
            sinkPoint: r.sink,
            matchedLine: trimmed.slice(0, 160),
            codeSnippet: lines.slice(Math.max(0, idx - 3), idx + 4).join("\n"),
            remediation: r.remediation,
            suggestedDiff: r.diff,
            status: "OPEN",
            dataflow: [
              {
                role: "SOURCE",
                label: "Input / Request Parameter",
                filePath: rel,
                lineNumber: Math.max(1, idx - 4),
                expression: (lines[Math.max(0, idx - 4)] || "").trim().slice(0, 100),
              },
              {
                role: "SINK",
                label: `Dangerous Sink (${r.sink})`,
                filePath: rel,
                lineNumber: idx + 1,
                expression: trimmed.slice(0, 120),
              },
            ],
          });
        }
      }
    });

    files.push({ path: rel, language: ext, lines: lines.length, findingsCount: fc });
  }

  const critical = findings.filter((x) => x.severity === "CRITICAL").length;
  const high = findings.filter((x) => x.severity === "HIGH").length;
  const medium = findings.filter((x) => x.severity === "MEDIUM").length;
  const low = findings.filter((x) => x.severity === "LOW").length;
  const score = Math.max(0, 100 - critical * 18 - high * 9 - medium * 4 - low);
  const grade = score >= 95 ? "A+" : score >= 85 ? "A" : score >= 70 ? "B" : score >= 50 ? "C" : "D";

  return {
    result: {
      id: `local-${Date.now()}`,
      taskName: rootName,
      rootPath: rootName,
      sourceKind: "directory",
      scannedAt: new Date().toISOString(),
      durationMs: Math.round(performance.now() - started),
      filesScanned: files.length,
      linesScanned: totalLines,
      languages,
      files,
      summary: { score, grade, critical, high, medium, low },
      findings,
    },
    fileContents,
  };
}
