import React, { useMemo, useRef, useState } from "react";
import {
  CheckCircle2,
  Crown,
  Download,
  FileArchive,
  FileCode2,
  FolderOpen,
  GitCommitVertical,
  ShieldCheck,
  Trash2,
} from "lucide-react";
import {
  exportReportNative,
  isTauriRuntime,
  pickAndScanArchive,
  pickAndScanDirectory,
  readSourceFile,
  scanBrowserFileList,
  verifyLicenseToken,
} from "./localEngine";
import type { LicenseStatus, LocalFinding, LocalScanResult } from "./types";

export default function App() {
  const [tasks, setTasks] = useState<LocalScanResult[]>([]);
  const [activeTaskId, setActiveTaskId] = useState<string | null>(null);
  const [leftTab, setLeftTab] = useState<"tasks" | "files">("tasks");
  const [rightTab, setRightTab] = useState<"dataflow" | "outline">("dataflow");
  const [detailTab, setDetailTab] = useState<"desc" | "fix">("desc");
  const [searchText, setSearchText] = useState("");
  const [sevFilter, setSevFilter] = useState<string>("ALL");

  const [selectedFinding, setSelectedFinding] = useState<LocalFinding | null>(null);
  const [openFilePath, setOpenFilePath] = useState<string | null>(null);
  const [openFileContent, setOpenFileContent] = useState<string>("");
  const [browserFilesCache, setBrowserFilesCache] = useState<Record<string, string>>({});
  const [scanning, setScanning] = useState(false);
  const [statusMsg, setStatusMsg] = useState("就绪 · 100% 本地静态分析，代码零上传");

  // License dialog state
  const [license, setLicense] = useState<LicenseStatus>({
    authenticated: false,
    tier: "FREE",
    offlineMode: true,
  });
  const [showLicenseModal, setShowLicenseModal] = useState(false);
  const [licenseTokenInput, setLicenseTokenInput] = useState("");
  const [licenseError, setLicenseError] = useState<string | null>(null);

  const dirInputRef = useRef<HTMLInputElement | null>(null);

  const activeTask = useMemo(
    () => tasks.find((t) => t.id === activeTaskId) || null,
    [tasks, activeTaskId],
  );

  const filteredFindings = useMemo(() => {
    if (!activeTask) return [];
    return activeTask.findings.filter((f) => {
      if (sevFilter !== "ALL" && f.severity !== sevFilter) return false;
      if (searchText.trim()) {
        const q = searchText.toLowerCase();
        return (
          f.title.toLowerCase().includes(q) ||
          f.filePath.toLowerCase().includes(q) ||
          f.ruleId.toLowerCase().includes(q) ||
          f.category.toLowerCase().includes(q)
        );
      }
      return true;
    });
  }, [activeTask, sevFilter, searchText]);

  const fileOutline = useMemo(() => {
    if (!openFileContent) return [];
    const out: Array<{ line: number; label: string }> = [];
    const lines = openFileContent.split(/\r?\n/);
    const symRe =
      /^\s*(public|private|protected|export|async|func|def|class|interface|@GetMapping|@PostMapping|@RequestMapping)\b/;
    lines.forEach((l, i) => {
      if (symRe.test(l)) {
        out.push({ line: i + 1, label: l.trim().slice(0, 72) });
      }
    });
    return out.slice(0, 80);
  }, [openFileContent]);

  async function handleNewFolderScan() {
    if (!isTauriRuntime()) {
      dirInputRef.current?.click();
      return;
    }
    setScanning(true);
    setStatusMsg("正在本地扫描源码目录...");
    try {
      const res = await pickAndScanDirectory();
      if (res) {
        setTasks((prev) => [res, ...prev]);
        setActiveTaskId(res.id);
        setSelectedFinding(res.findings[0] || null);
        if (res.findings[0]) {
          await openSourceForFinding(res, res.findings[0]);
        }
        setStatusMsg(
          `完成：${res.taskName}（${res.filesScanned} 文件 / ${res.linesScanned.toLocaleString()} 行 / ${res.findings.length} 漏洞，耗时 ${res.durationMs}ms）`,
        );
      } else {
        setStatusMsg("已取消目录选择");
      }
    } catch (err) {
      setStatusMsg(`扫描失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setScanning(false);
    }
  }

  async function handleBrowserDirSelect(e: React.ChangeEvent<HTMLInputElement>) {
    const fl = e.target.files;
    if (!fl || fl.length === 0) return;
    setScanning(true);
    setStatusMsg("浏览器本地模式扫描中（零上传）...");
    try {
      const { result, fileContents } = await scanBrowserFileList(fl);
      setBrowserFilesCache((prev) => ({ ...prev, ...fileContents }));
      setTasks((prev) => [result, ...prev]);
      setActiveTaskId(result.id);
      setSelectedFinding(result.findings[0] || null);
      if (result.findings[0]) {
        setOpenFilePath(result.findings[0].filePath);
        setOpenFileContent(fileContents[result.findings[0].filePath] || "");
      }
      setStatusMsg(
        `完成：${result.taskName}（${result.filesScanned} 文件 / ${result.findings.length} 漏洞，耗时 ${result.durationMs}ms）`,
      );
    } finally {
      setScanning(false);
      e.target.value = "";
    }
  }

  async function handleNewArchiveScan() {
    if (!isTauriRuntime()) {
      setStatusMsg("JAR / WAR / ZIP 原生二进制归档扫描请在 Tauri 桌面客户端中运行。");
      return;
    }
    setScanning(true);
    setStatusMsg("正在本地解析并审计归档包...");
    try {
      const res = await pickAndScanArchive();
      if (res) {
        setTasks((prev) => [res, ...prev]);
        setActiveTaskId(res.id);
        setSelectedFinding(res.findings[0] || null);
        if (res.findings[0]) {
          await openSourceForFinding(res, res.findings[0]);
        }
        setStatusMsg(`完成归档审计：${res.taskName}（发现 ${res.findings.length} 处风险）`);
      }
    } catch (err) {
      setStatusMsg(`归档审计失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setScanning(false);
    }
  }

  async function openSourceForFinding(task: LocalScanResult, f: LocalFinding) {
    setSelectedFinding(f);
    setOpenFilePath(f.filePath);
    try {
      if (isTauriRuntime()) {
        const text = await readSourceFile(task.rootPath, f.filePath);
        setOpenFileContent(text);
      } else {
        setOpenFileContent(browserFilesCache[f.filePath] || f.codeSnippet);
      }
    } catch {
      setOpenFileContent(f.codeSnippet);
    }
  }

  async function openFileDirectly(relPath: string) {
    if (!activeTask) return;
    setOpenFilePath(relPath);
    try {
      if (isTauriRuntime()) {
        const text = await readSourceFile(activeTask.rootPath, relPath);
        setOpenFileContent(text);
      } else {
        setOpenFileContent(browserFilesCache[relPath] || "// Preview unavailable");
      }
    } catch {
      setOpenFileContent("// Failed to read local file");
    }
  }

  function updateFindingStatus(findingId: string, nextStatus: LocalFinding["status"]) {
    if (!activeTask) return;
    setTasks((prev) =>
      prev.map((t) =>
        t.id === activeTask.id
          ? {
              ...t,
              findings: t.findings.map((f) =>
                f.id === findingId ? { ...f, status: nextStatus } : f,
              ),
            }
          : t,
      ),
    );
    if (selectedFinding?.id === findingId) {
      setSelectedFinding({ ...selectedFinding, status: nextStatus });
    }
  }

  async function handleExportMarkdown() {
    if (!activeTask) return;
    const lines = [
      `# NoBait Audit Desktop 安全审计报告 — ${activeTask.taskName}`,
      "",
      `- **审计模式**: 100% 本地零上传静态审计 (${activeTask.sourceKind})`,
      `- **扫描规模**: ${activeTask.filesScanned} 文件 / ${activeTask.linesScanned.toLocaleString()} 行代码`,
      `- **安全评分**: ${activeTask.summary.score}/100 (Grade **${activeTask.summary.grade}**)`,
      `- **漏洞统计**: Critical ${activeTask.summary.critical} | High ${activeTask.summary.high} | Medium ${activeTask.summary.medium} | Low ${activeTask.summary.low}`,
      `- **审计时间**: ${activeTask.scannedAt}`,
      "",
      "## 漏洞明细与数据流 (Source → Sink)",
      "",
    ];
    activeTask.findings.forEach((f, idx) => {
      lines.push(`### ${idx + 1}. [${f.severity}] ${f.title} (${f.filePath}:${f.lineNumber})`);
      lines.push(`- **规则**: \`${f.ruleId}\` | **标准**: ${f.standard} | **状态**: ${f.status}`);
      lines.push(`- **Source**: ${f.sourcePoint} → **Sink**: ${f.sinkPoint}`);
      lines.push(`- **修复建议**: ${f.remediation}`);
      lines.push("```diff");
      lines.push(f.suggestedDiff);
      lines.push("```");
      lines.push("");
    });
    const saved = await exportReportNative(
      `nobait-local-audit-${activeTask.taskName.replace(/[^a-zA-Z0-9._-]/g, "_")}.md`,
      lines.join("\n"),
    );
    if (saved) setStatusMsg(`审计报告已导出：${saved}`);
  }

  async function handleVerifyLicense(e: React.FormEvent) {
    e.preventDefault();
    setLicenseError(null);
    try {
      const res = await verifyLicenseToken(licenseTokenInput);
      setLicense(res);
      setShowLicenseModal(false);
      setStatusMsg(`已同步 NoBait 订阅授权：${res.tier} PLAN`);
    } catch (err) {
      setLicenseError(err instanceof Error ? err.message : "授权校验失败");
    }
  }

  const sinkLine =
    selectedFinding && selectedFinding.filePath === openFilePath
      ? selectedFinding.lineNumber
      : -1;
  const sourceLine =
    selectedFinding &&
    selectedFinding.filePath === openFilePath &&
    selectedFinding.dataflow[0]?.role === "SOURCE"
      ? selectedFinding.dataflow[0].lineNumber
      : -1;

  return (
    <div className="app-shell">
      <input
        ref={dirInputRef}
        type="file"
        webkitdirectory=""
        multiple
        style={{ display: "none" }}
        onChange={(e) => void handleBrowserDirSelect(e)}
      />

      {/* Top IDE Toolbar */}
      <header className="topbar">
        <div className="topbar-left">
          <span className="brand">
            <ShieldCheck size={16} color="#018742" />
            NoBait Audit Desktop
          </span>
          <span className="badge-zero">100% 本地零上传 · 代码不出本机</span>

          <button
            type="button"
            className="btn btn-primary"
            disabled={scanning}
            onClick={() => void handleNewFolderScan()}
          >
            <FolderOpen size={14} />
            {scanning ? "扫描中..." : "新建源码目录任务"}
          </button>

          <button
            type="button"
            className="btn"
            disabled={scanning}
            onClick={() => void handleNewArchiveScan()}
          >
            <FileArchive size={14} />
            扫描 JAR / WAR / ZIP
          </button>

          {activeTask && (
            <button type="button" className="btn" onClick={() => void handleExportMarkdown()}>
              <Download size={14} />
              导出审计报告 (.md)
            </button>
          )}
        </div>

        <div className="topbar-right">
          <button type="button" className="btn" onClick={() => setShowLicenseModal(true)}>
            <Crown size={14} color={license.tier === "FREE" ? "#64748b" : "#018742"} />
            <span>{license.tier} 会员</span>
          </button>
        </div>
      </header>

      {/* Main 3-Column IDE Workspace */}
      <div className="workspace-main">
        {/* Left Sidebar: Tasks & File Tree */}
        <aside className="pane pane-left">
          <div className="pane-tabs">
            <div className="tab-group">
              <button
                type="button"
                className={`tab-btn ${leftTab === "tasks" ? "active" : ""}`}
                onClick={() => setLeftTab("tasks")}
              >
                任务 ({tasks.length})
              </button>
              <button
                type="button"
                className={`tab-btn ${leftTab === "files" ? "active" : ""}`}
                onClick={() => setLeftTab("files")}
              >
                文件 ({activeTask?.files.length || 0})
              </button>
            </div>
            {tasks.length > 0 && leftTab === "tasks" && (
              <button
                type="button"
                className="tab-btn"
                title="清空任务"
                onClick={() => {
                  setTasks([]);
                  setActiveTaskId(null);
                  setSelectedFinding(null);
                  setOpenFilePath(null);
                }}
              >
                <Trash2 size={13} />
              </button>
            )}
          </div>

          <div className="pane-scroll">
            <input
              className="search-input"
              placeholder={leftTab === "tasks" ? "搜索任务或漏洞..." : "过滤项目文件..."}
              value={searchText}
              onChange={(e) => setSearchText(e.target.value)}
            />

            {leftTab === "tasks" ? (
              tasks.length === 0 ? (
                <div style={{ color: "var(--muted)", fontSize: 12, padding: 8 }}>
                  暂无审计任务。点击左上角「新建源码目录任务」或「扫描 JAR / WAR / ZIP」开始本地审计。
                </div>
              ) : (
                tasks.map((t) => (
                  <button
                    key={t.id}
                    type="button"
                    className={`list-item ${t.id === activeTaskId ? "active" : ""}`}
                    onClick={() => {
                      setActiveTaskId(t.id);
                      setSelectedFinding(t.findings[0] || null);
                    }}
                  >
                    <div style={{ fontWeight: 700, marginBottom: 4 }}>{t.taskName}</div>
                    <div className="mono" style={{ fontSize: 11, color: "var(--muted)" }}>
                      已完成 ({t.filesScanned}/{t.filesScanned}) | 漏洞(
                      <span style={{ color: "var(--red)" }}>{t.summary.critical}</span>/
                      <span style={{ color: "var(--orange)" }}>{t.summary.high}</span>/
                      <span style={{ color: "var(--amber)" }}>{t.summary.medium}</span>)
                    </div>
                  </button>
                ))
              )
            ) : (
              (activeTask?.files || [])
                .filter((f) => !searchText || f.path.toLowerCase().includes(searchText.toLowerCase()))
                .slice(0, 200)
                .map((f) => (
                  <button
                    key={f.path}
                    type="button"
                    className={`list-item mono ${openFilePath === f.path ? "active" : ""}`}
                    style={{ fontSize: 11, display: "flex", justifyContent: "space-between", gap: 6 }}
                    onClick={() => void openFileDirectly(f.path)}
                  >
                    <span style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                      {f.path}
                    </span>
                    {f.findingsCount > 0 && (
                      <span className="sev-pill sev-CRITICAL">{f.findingsCount}</span>
                    )}
                  </button>
                ))
            )}
          </div>
        </aside>

        {/* Center Pane: Quick Start / Code Editor */}
        <section className="pane">
          <div className="pane-tabs">
            <div className="tab-group">
              <button
                type="button"
                className={`tab-btn ${!openFilePath ? "active" : ""}`}
                onClick={() => setOpenFilePath(null)}
              >
                快速开始
              </button>
              {openFilePath && (
                <button type="button" className="tab-btn active mono" style={{ fontSize: 11 }}>
                  <FileCode2 size={12} style={{ marginRight: 4, verticalAlign: -2 }} />
                  {openFilePath}
                </button>
              )}
            </div>
          </div>

          {!openFilePath ? (
            <div className="pane-scroll" style={{ padding: "24px 32px", lineHeight: 1.8 }}>
              <h2 style={{ margin: "0 0 8px", fontSize: 20, color: "var(--green)" }}>
                NoBait Audit Desktop — 本地零上传源码安全审计工作台
              </h2>
              <p style={{ color: "var(--muted)", marginTop: 0 }}>
                专为安全审计工程师、研发团队与政企交付场景打造。所有扫描、污点数据流追踪与报告导出均在本机完成，源码绝不离开本地磁盘。
              </p>

              <div
                style={{
                  display: "grid",
                  gridTemplateColumns: "repeat(2, minmax(0, 1fr))",
                  gap: 12,
                  marginTop: 18,
                }}
              >
                <div className="flow-card" onClick={() => void handleNewFolderScan()}>
                  <div style={{ fontWeight: 700, marginBottom: 4 }}>1. 多语言本地目录审计</div>
                  <div style={{ color: "var(--muted)", fontSize: 12 }}>
                    支持 Java (Spring / MyBatis / Dubbo / Shiro / Log4j / JSP)、Go、TypeScript/Next.js、Python、PHP 源码一键本地扫描。
                  </div>
                </div>
                <div className="flow-card" onClick={() => void handleNewArchiveScan()}>
                  <div style={{ fontWeight: 700, marginBottom: 4 }}>2. JAR / WAR / ZIP 归档扫描</div>
                  <div style={{ color: "var(--muted)", fontSize: 12 }}>
                    直接本地解压内存扫描 `.jar` / `.war` / `.zip` 归档中的源码、XML Mapper、YAML 与配置文件。
                  </div>
                </div>
                <div className="flow-card">
                  <div style={{ fontWeight: 700, marginBottom: 4 }}>3. Source → Sink 污点数据流</div>
                  <div style={{ color: "var(--muted)", fontSize: 12 }}>
                    右侧实时可视化展示入口点（Source）、传播节点与危险汇点（Sink），点击即可高亮跳转源码行。
                  </div>
                </div>
                <div className="flow-card">
                  <div style={{ fontWeight: 700, marginBottom: 4 }}>4. 合规报告导出 & Stripe 授权</div>
                  <div style={{ color: "var(--muted)", fontSize: 12 }}>
                    支持一键导出 Markdown 安全审计报告（附 CWE/OWASP 映射与修复 Diff），可选同步 NoBait PRO/MAX 订阅。
                  </div>
                </div>
              </div>
            </div>
          ) : (
            <div className="code-view mono">
              {openFileContent.split(/\r?\n/).map((line, i) => {
                const ln = i + 1;
                const cls =
                  ln === sinkLine
                    ? "code-line sink-hit"
                    : ln === sourceLine
                      ? "code-line source-hit"
                      : "code-line";
                return (
                  <div key={ln} className={cls}>
                    <span className="line-num">{ln}</span>
                    <span>{line || " "}</span>
                  </div>
                );
              })}
            </div>
          )}
        </section>

        {/* Right Sidebar: Dataflow & Outline */}
        <aside className="pane pane-right">
          <div className="pane-tabs">
            <div className="tab-group">
              <button
                type="button"
                className={`tab-btn ${rightTab === "dataflow" ? "active" : ""}`}
                onClick={() => setRightTab("dataflow")}
              >
                数据流
              </button>
              <button
                type="button"
                className={`tab-btn ${rightTab === "outline" ? "active" : ""}`}
                onClick={() => setRightTab("outline")}
              >
                大纲 ({fileOutline.length})
              </button>
            </div>
          </div>

          <div className="pane-scroll">
            {rightTab === "dataflow" ? (
              selectedFinding ? (
                <div>
                  <div style={{ fontSize: 11, color: "var(--muted)", marginBottom: 8 }}>
                    Source → Sink 污点传播路径
                  </div>
                  {selectedFinding.dataflow.map((step, idx) => (
                    <div
                      key={`${step.role}-${idx}`}
                      className="flow-card"
                      onClick={() => {
                        if (activeTask) void openSourceForFinding(activeTask, selectedFinding);
                      }}
                    >
                      <div style={{ display: "flex", alignItems: "center", gap: 6, marginBottom: 4 }}>
                        <GitCommitVertical
                          size={13}
                          color={
                            step.role === "SINK"
                              ? "#dc2626"
                              : step.role === "SOURCE"
                                ? "#b45309"
                                : "#0284c7"
                          }
                        />
                        <span className="mono" style={{ fontSize: 11, fontWeight: 700 }}>
                          {step.role} · L{step.lineNumber}
                        </span>
                      </div>
                      <div style={{ fontSize: 12, fontWeight: 600 }}>{step.label}</div>
                      <div
                        className="mono"
                        style={{
                          fontSize: 11,
                          color: "var(--muted)",
                          marginTop: 4,
                          wordBreak: "break-all",
                        }}
                      >
                        {step.expression}
                      </div>
                    </div>
                  ))}
                </div>
              ) : (
                <div style={{ color: "var(--muted)", fontSize: 12, padding: 8 }}>
                  在底部漏洞表中选择任意告警，即可在此查看 Source → Sink 数据流。
                </div>
              )
            ) : fileOutline.length === 0 ? (
              <div style={{ color: "var(--muted)", fontSize: 12, padding: 8 }}>
                打开任意代码文件后显示类/方法/路由大纲。
              </div>
            ) : (
              fileOutline.map((sym) => (
                <div key={`${sym.line}-${sym.label}`} className="list-item mono" style={{ fontSize: 11 }}>
                  <span style={{ color: "var(--green)", marginRight: 6 }}>L{sym.line}</span>
                  <span>{sym.label}</span>
                </div>
              ))
            )}
          </div>
        </aside>
      </div>

      {/* Bottom Split Dock: Findings Table + Description & Patch Diff */}
      <section className="bottom-dock">
        <div className="findings-pane">
          <div className="pane-tabs">
            <div className="tab-group">
              <span style={{ fontWeight: 700, fontSize: 12, marginRight: 8 }}>
                扫描结果 ({filteredFindings.length})
              </span>
              {["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW"].map((s) => (
                <button
                  key={s}
                  type="button"
                  className={`tab-btn ${sevFilter === s ? "active" : ""}`}
                  style={{ fontSize: 11, padding: "0 7px" }}
                  onClick={() => setSevFilter(s)}
                >
                  {s}
                </button>
              ))}
            </div>
          </div>

          <div style={{ flex: 1, minHeight: 0, overflow: "auto" }}>
            <table className="findings-table">
              <thead>
                <tr>
                  <th>漏洞级别</th>
                  <th>漏洞类型</th>
                  <th>规则名称</th>
                  <th>Source 点</th>
                  <th>Sink 点</th>
                  <th>所在文件</th>
                  <th>状态</th>
                </tr>
              </thead>
              <tbody>
                {filteredFindings.length === 0 ? (
                  <tr>
                    <td colSpan={7} style={{ textAlign: "center", color: "var(--muted)", padding: 28 }}>
                      表中无内容
                    </td>
                  </tr>
                ) : (
                  filteredFindings.map((f) => (
                    <tr
                      key={f.id}
                      className={selectedFinding?.id === f.id ? "selected" : ""}
                      onClick={() => {
                        if (activeTask) void openSourceForFinding(activeTask, f);
                      }}
                    >
                      <td>
                        <span className={`sev-pill sev-${f.severity}`}>{f.severity}</span>
                      </td>
                      <td>{f.category}</td>
                      <td className="mono">{f.ruleId}</td>
                      <td className="mono" style={{ color: "var(--amber)" }}>
                        {f.sourcePoint}
                      </td>
                      <td className="mono" style={{ color: "var(--red)" }}>
                        {f.sinkPoint}
                      </td>
                      <td className="mono">
                        {f.filePath}:{f.lineNumber}
                      </td>
                      <td>
                        <select
                          value={f.status}
                          onClick={(e) => e.stopPropagation()}
                          onChange={(e) =>
                            updateFindingStatus(f.id, e.target.value as LocalFinding["status"])
                          }
                          style={{
                            background: "var(--bg)",
                            color: "var(--text)",
                            border: "1px solid var(--border)",
                            borderRadius: 4,
                            fontSize: 11,
                          }}
                        >
                          <option value="OPEN">待确认</option>
                          <option value="CONFIRMED">已确认</option>
                          <option value="FALSE_POSITIVE">误报</option>
                        </select>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>

        {/* Bottom-Right: Vulnerability Description & Remediation Diff */}
        <div className="pane">
          <div className="pane-tabs">
            <div className="tab-group">
              <button
                type="button"
                className={`tab-btn ${detailTab === "desc" ? "active" : ""}`}
                onClick={() => setDetailTab("desc")}
              >
                漏洞描述
              </button>
              <button
                type="button"
                className={`tab-btn ${detailTab === "fix" ? "active" : ""}`}
                onClick={() => setDetailTab("fix")}
              >
                修复建议 &amp; Diff
              </button>
            </div>
          </div>

          <div className="pane-scroll">
            {!selectedFinding ? (
              <div style={{ color: "var(--muted)", fontSize: 12, padding: 8 }}>
                选择一条漏洞告警以查看详细描述、CWE 映射与修复 Diff。
              </div>
            ) : detailTab === "desc" ? (
              <div style={{ lineHeight: 1.65 }}>
                <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 6 }}>
                  <span className={`sev-pill sev-${selectedFinding.severity}`}>
                    {selectedFinding.severity}
                  </span>
                  <strong>{selectedFinding.title}</strong>
                </div>
                <div className="mono" style={{ fontSize: 11, color: "var(--muted)", marginBottom: 8 }}>
                  {selectedFinding.standard} · {selectedFinding.filePath}:{selectedFinding.lineNumber}
                </div>
                <p style={{ margin: "0 0 10px" }}>{selectedFinding.description}</p>
                <pre
                  className="mono"
                  style={{
                    background: "#f8fafc",
                    color: "#0f172a",
                    padding: 10,
                    borderRadius: 6,
                    overflow: "auto",
                    fontSize: 11,
                    border: "1px solid var(--border)",
                  }}
                >
                  {selectedFinding.codeSnippet}
                </pre>
              </div>
            ) : (
              <div style={{ lineHeight: 1.65 }}>
                <div style={{ fontWeight: 700, marginBottom: 6, color: "var(--green)" }}>
                  修复建议
                </div>
                <p style={{ margin: "0 0 10px" }}>{selectedFinding.remediation}</p>
                <div style={{ fontWeight: 700, marginBottom: 6 }}>建议补丁 (Unified Diff)</div>
                <pre
                  className="mono"
                  style={{
                    background: "#f0fdf4",
                    padding: 10,
                    borderRadius: 6,
                    overflow: "auto",
                    fontSize: 11,
                    color: "#166534",
                    border: "1px solid rgba(1, 135, 66, 0.25)",
                  }}
                >
                  {selectedFinding.suggestedDiff}
                </pre>
              </div>
            )}
          </div>
        </div>
      </section>

      {/* Bottom Status Bar */}
      <footer className="statusbar mono">
        <span>{statusMsg}</span>
        <span>
          {isTauriRuntime() ? "Tauri Native Rust Engine" : "Local Browser Zero-Upload Preview"} · nobait.org
        </span>
      </footer>

      {/* License Activation Modal */}
      {showLicenseModal && (
        <div
          style={{
            position: "fixed",
            inset: 0,
            background: "rgba(15,23,42,0.45)",
            display: "flex",
            alignItems: "center",
            justifyContent: "center",
            zIndex: 50,
          }}
        >
          <form
            onSubmit={(e) => void handleVerifyLicense(e)}
            style={{
              width: 440,
              background: "var(--panel)",
              border: "1px solid var(--border)",
              borderRadius: 12,
              padding: 20,
              boxShadow: "0 16px 40px rgba(15,23,42,0.16)",
            }}
          >
            <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 8 }}>
              <CheckCircle2 size={16} color="#018742" />
              <strong>同步 NoBait PRO / MAX 订阅授权</strong>
            </div>
            <p style={{ color: "var(--muted)", fontSize: 12, marginTop: 0 }}>
              粘贴来自 https://nobait.org/audit 的账号 Token 即可激活 PRO/MAX 桌面权益。校验过程绝不上传任何代码或文件路径。
            </p>
            <input
              className="search-input mono"
              placeholder="粘贴 NoBait Bearer Token..."
              value={licenseTokenInput}
              onChange={(e) => setLicenseTokenInput(e.target.value)}
            />
            {licenseError && (
              <div style={{ color: "var(--red)", fontSize: 12, marginBottom: 8 }}>
                {licenseError}
              </div>
            )}
            <div style={{ display: "flex", justifyContent: "flex-end", gap: 8, marginTop: 8 }}>
              <button type="button" className="btn" onClick={() => setShowLicenseModal(false)}>
                取消
              </button>
              <button type="submit" className="btn btn-primary">
                验证并激活
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
}
