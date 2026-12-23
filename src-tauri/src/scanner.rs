use chrono::Utc;
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;
use std::time::Instant;
use walkdir::WalkDir;
use zip::ZipArchive;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DataflowStep {
    pub role: String, // SOURCE | PROPAGATOR | SINK
    pub label: String,
    pub file_path: String,
    pub line_number: usize,
    pub expression: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalFinding {
    pub id: String,
    pub rule_id: String,
    pub category: String,
    pub severity: String, // CRITICAL | HIGH | MEDIUM | LOW
    pub title: String,
    pub description: String,
    pub standard: String,
    pub file_path: String,
    pub line_number: usize,
    pub language: String,
    pub source_point: String,
    pub sink_point: String,
    pub matched_line: String,
    pub code_snippet: String,
    pub remediation: String,
    pub suggested_diff: String,
    pub status: String, // OPEN | CONFIRMED | FALSE_POSITIVE
    pub dataflow: Vec<DataflowStep>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScannedFileItem {
    pub path: String,
    pub language: String,
    pub lines: usize,
    pub findings_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditSummary {
    pub score: i32,
    pub grade: String,
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalScanResult {
    pub id: String,
    pub task_name: String,
    pub root_path: String,
    pub source_kind: String, // directory | archive
    pub scanned_at: String,
    pub duration_ms: u128,
    pub files_scanned: usize,
    pub lines_scanned: usize,
    pub languages: HashMap<String, usize>,
    pub files: Vec<ScannedFileItem>,
    pub summary: AuditSummary,
    pub findings: Vec<LocalFinding>,
}

struct SastRule {
    rule_id: &'static str,
    category: &'static str,
    severity: &'static str,
    title: &'static str,
    description: &'static str,
    standard: &'static str,
    sink_label: &'static str,
    langs: &'static [&'static str],
    pattern: Regex,
    remediation: &'static str,
    suggested_diff: &'static str,
}

fn build_rules() -> Vec<SastRule> {
    let defs: Vec<(
        &'static str,
        &'static str,
        &'static str,
        &'static str,
        &'static str,
        &'static str,
        &'static str,
        &'static [&'static str],
        &'static str,
        &'static str,
        &'static str,
    )> = vec![
        (
            "JAVA-SQLI-MYBATIS",
            "SQL Injection",
            "CRITICAL",
            "MyBatis ${...} Unescaped SQL Interpolation",
            "MyBatis ${...} injects raw strings directly into SQL queries without PreparedStatement parameterization, enabling SQL injection.",
            "CWE-89 / OWASP A03",
            "MyBatis ${...}",
            &["java", "xml"],
            r"(?i)(select|insert|update|delete|order\s+by|where|like)\b.*\$\{[a-zA-Z0-9_.]+\}",
            "Replace ${param} with #{param}. For dynamic ORDER BY columns, enforce a strict server-side allowlist.",
            "- SELECT * FROM users WHERE name = '${name}'\n+ SELECT * FROM users WHERE name = #{name}",
        ),
        (
            "JAVA-SQLI-CONCAT",
            "SQL Injection",
            "CRITICAL",
            "Dynamic SQL Concatenation in JDBC / JPA Statement",
            "Concatenating variables directly into executeQuery/executeUpdate/createNativeQuery permits arbitrary SQL execution.",
            "CWE-89 / OWASP A03",
            "Statement.executeQuery",
            &["java", "jsp"],
            r"(?i)(executeQuery|executeUpdate|createNativeQuery|prepareStatement)\s*\([^)]*\+",
            "Use PreparedStatement with '?' positional placeholders or JPA named parameters (:param).",
            "- stmt.executeQuery(\"SELECT * FROM orders WHERE id=\" + id);\n+ PreparedStatement ps = conn.prepareStatement(\"SELECT * FROM orders WHERE id=?\");\n+ ps.setString(1, id);",
        ),
        (
            "JAVA-CMDI-RUNTIME",
            "Command Injection",
            "CRITICAL",
            "OS Command Execution via Runtime.exec / ProcessBuilder",
            "Passing untrusted input into Runtime.getRuntime().exec() or ProcessBuilder allows arbitrary OS command execution.",
            "CWE-78 / OWASP A03",
            "Runtime.exec",
            &["java", "jsp"],
            r"(Runtime\.getRuntime\(\)\.exec|new\s+ProcessBuilder)\s*\(",
            "Avoid invoking system shells. Pass fixed executable paths and validate arguments against strict regex allowlists.",
            "- Runtime.getRuntime().exec(\"sh -c \" + cmd);\n+ new ProcessBuilder(\"/usr/bin/safe-tool\", validatedArg).start();",
        ),
        (
            "JAVA-DESER-UNSAFE",
            "Insecure Deserialization",
            "CRITICAL",
            "Unsafe Java Deserialization (ObjectInputStream / Fastjson / XMLDecoder)",
            "Deserializing untrusted byte streams or enabling Fastjson AutoType can lead directly to remote code execution (RCE).",
            "CWE-502 / OWASP A08",
            "readObject / parseObject",
            &["java"],
            r"(ObjectInputStream|XMLDecoder|JSON\.parseObject\s*\(|setAutoTypeSupport\s*\(\s*true\s*\))",
            "Use Jackson with safe DTO binding, disable Fastjson AutoType, or enforce an ObjectInputFilter allowlist.",
            "- ObjectInputStream ois = new ObjectInputStream(in);\n- Object obj = ois.readObject();\n+ MySafeDto dto = objectMapper.readValue(in, MySafeDto.class);",
        ),
        (
            "JAVA-SHIRO-DEFAULT-KEY",
            "Cryptographic Weakness",
            "CRITICAL",
            "Hardcoded Default Apache Shiro RememberMe AES Key",
            "Using the public default Apache Shiro cipher key allows unauthenticated attackers to forge rememberMe cookies and achieve RCE.",
            "CWE-798 / CVE-2016-4437",
            "Shiro CipherKey",
            &["java", "xml", "yaml", "properties"],
            r"kPH\+bIxk5D2deZiIxcaaaA==|4AvVhmFLUs0KTA3Kprsdag==|2AvVhdsgUs0FSA3SDFAdag==",
            "Rotate the Shiro cipher key to a freshly generated 256-bit random AES key stored in environment secrets.",
            "- cookieRememberMeManager.setCipherKey(Base64.decode(\"kPH+bIxk5D2deZiIxcaaaA==\"));\n+ cookieRememberMeManager.setCipherKey(Base64.decode(System.getenv(\"SHIRO_AES_KEY\")));",
        ),
        (
            "JAVA-JNDI-LOOKUP",
            "JNDI / Log4j Injection",
            "CRITICAL",
            "Dynamic JNDI Context Lookup",
            "Passing user-controlled strings to InitialContext.lookup() enables remote class loading and RCE.",
            "CWE-917 / CVE-2021-44228",
            "InitialContext.lookup",
            &["java"],
            r"InitialContext\(\)\.lookup\s*\(|ctx\.lookup\s*\(",
            "Restrict JNDI names to a static local allowlist and upgrade Log4j2 to >= 2.17.1.",
            "- Object obj = new InitialContext().lookup(jndiName);\n+ if (!ALLOWED_JNDI.contains(jndiName)) throw new SecurityException(\"Blocked\");",
        ),
        (
            "JAVA-XXE-PARSER",
            "XXE Injection",
            "HIGH",
            "XML Parser Instantiated Without XXE Hardening",
            "DocumentBuilderFactory or SAXParserFactory created without disallow-doctype-decl is vulnerable to external entity file disclosure.",
            "CWE-611 / OWASP A05",
            "DocumentBuilderFactory",
            &["java"],
            r"(DocumentBuilderFactory|SAXParserFactory|XMLInputFactory)\.newInstance\s*\(",
            "Set feature 'http://apache.org/xml/features/disallow-doctype-decl' to true immediately after creating the factory.",
            "+ dbf.setFeature(\"http://apache.org/xml/features/disallow-doctype-decl\", true);\n+ dbf.setXIncludeAware(false);",
        ),
        (
            "JAVA-SPEL-INJECTION",
            "Expression Injection",
            "CRITICAL",
            "Spring SpEL Dynamic Expression Evaluation",
            "Evaluating untrusted strings via SpelExpressionParser with StandardEvaluationContext leads to arbitrary Java code execution.",
            "CWE-917 / OWASP A03",
            "SpelExpressionParser",
            &["java"],
            r"SpelExpressionParser|parseExpression\s*\(",
            "Use SimpleEvaluationContext.forReadOnlyDataBinding().build() instead of StandardEvaluationContext.",
            "- parser.parseExpression(expr).getValue();\n+ parser.parseExpression(expr).getValue(SimpleEvaluationContext.forReadOnlyDataBinding().build());",
        ),
        (
            "JAVA-SSRF-HTTP",
            "SSRF",
            "HIGH",
            "Server-Side Outbound Request with Potential User URL",
            "Opening HTTP connections to user-supplied URLs allows probing internal cloud metadata (169.254.169.254) and private subnets.",
            "CWE-918 / OWASP A10",
            "URL.openConnection / RestTemplate",
            &["java"],
            r"(new\s+URL\s*\([^)]+\)\.openConnection|restTemplate\.(getForObject|exchange)\s*\()",
            "Resolve DNS and block private/loopback/link-local IP ranges before issuing outbound HTTP requests.",
            "+ validatePublicHostAndIP(targetUrl);\n  restTemplate.getForObject(targetUrl, String.class);",
        ),
        (
            "JAVA-PATH-TRAVERSAL",
            "Path Traversal",
            "HIGH",
            "File Path Constructed from Variable Input",
            "Constructing File or Path objects from user input without canonical root-prefix checks allows reading/writing arbitrary files.",
            "CWE-22 / OWASP A01",
            "new File / Paths.get",
            &["java", "jsp"],
            r"(new\s+File\s*\([^)]*,\s*[a-zA-Z_]|Paths\.get\s*\([^)]*(req|param|file|name|path))",
            "Resolve canonical path and verify it starts with the intended base directory.",
            "+ Path target = baseDir.resolve(fileName).normalize();\n+ if (!target.startsWith(baseDir)) throw new SecurityException(\"Path traversal\");",
        ),
        (
            "GO-SQLI-SPRINTF",
            "SQL Injection",
            "CRITICAL",
            "Go SQL Query Built with fmt.Sprintf",
            "Formatting SQL strings with fmt.Sprintf bypasses database/sql parameterization.",
            "CWE-89 / OWASP A03",
            "db.Query(fmt.Sprintf)",
            &["go"],
            r"\.(Query|QueryRow|Exec)\s*\(\s*fmt\.Sprintf\s*\(",
            "Pass parameterized placeholders ($1 / ?) as separate arguments to db.Query/db.Exec.",
            "- db.Query(fmt.Sprintf(\"SELECT * FROM users WHERE id=%s\", id))\n+ db.Query(\"SELECT * FROM users WHERE id=$1\", id)",
        ),
        (
            "GO-CMDI-EXEC",
            "Command Injection",
            "HIGH",
            "Go exec.Command Shell Execution",
            "Invoking sh -c or cmd /c with dynamic strings risks shell metacharacter injection.",
            "CWE-78 / OWASP A03",
            "exec.Command",
            &["go"],
            r#"exec\.Command\s*\(\s*"(sh|bash|cmd)"\s*,"#,
            "Execute the target binary directly with argument slice instead of a shell wrapper.",
            "- exec.Command(\"sh\", \"-c\", \"ls \" + dir)\n+ exec.Command(\"ls\", \"--\", dir)",
        ),
        (
            "JS-XSS-INNERHTML",
            "Cross-Site Scripting (XSS)",
            "HIGH",
            "Unsanitized HTML Injection (dangerouslySetInnerHTML / innerHTML)",
            "Injecting raw HTML strings into the DOM can execute attacker-controlled JavaScript.",
            "CWE-79 / OWASP A03",
            "dangerouslySetInnerHTML",
            &["typescript", "javascript"],
            r"(dangerouslySetInnerHTML|\.innerHTML\s*=)",
            "Sanitize untrusted HTML with DOMPurify before rendering, or render plain text via React JSX.",
            "- <div dangerouslySetInnerHTML={{ __html: userHtml }} />\n+ <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(userHtml) }} />",
        ),
        (
            "JS-EVAL-INJECTION",
            "Code Injection",
            "CRITICAL",
            "Dynamic Code Evaluation via eval / new Function",
            "Passing user input to eval() or new Function() enables arbitrary JavaScript execution.",
            "CWE-95 / OWASP A03",
            "eval / Function",
            &["typescript", "javascript"],
            r"\b(eval\s*\(|new\s+Function\s*\()",
            "Replace eval() with JSON.parse() or a safe expression parser.",
            "- const data = eval(\"(\" + raw + \")\");\n+ const data = JSON.parse(raw);",
        ),
        (
            "JS-CMDI-CHILDPROC",
            "Command Injection",
            "CRITICAL",
            "Node.js child_process.exec Shell Invocation",
            "child_process.exec / execSync spawns a shell and is vulnerable to command injection if arguments include user input.",
            "CWE-78 / OWASP A03",
            "child_process.exec",
            &["typescript", "javascript"],
            r"\b(exec|execSync)\s*\(\s*`[^`]*\$\{",
            "Use execFile / spawn with an explicit arguments array and shell: false.",
            "- execSync(`convert ${inputFile} out.png`);\n+ execFileSync(\"convert\", [inputFile, \"out.png\"], { shell: false });",
        ),
        (
            "PY-CMDI-SHELL",
            "Command Injection",
            "CRITICAL",
            "Python Subprocess with shell=True / os.system",
            "Running shell commands with shell=True or os.system() allows arbitrary command execution.",
            "CWE-78 / OWASP A03",
            "subprocess(shell=True)",
            &["python"],
            r"(subprocess\.(Popen|run|call|check_output)\s*\([^)]*shell\s*=\s*True|os\.system\s*\()",
            "Pass a list of arguments to subprocess.run(..., shell=False).",
            "- subprocess.run(f\"tar -xf {archive}\", shell=True)\n+ subprocess.run([\"tar\", \"-xf\", archive], shell=False, check=True)",
        ),
        (
            "PY-DESER-PICKLE",
            "Insecure Deserialization",
            "CRITICAL",
            "Unsafe Python pickle.loads / yaml.load",
            "pickle.loads() and yaml.load() without SafeLoader execute arbitrary Python objects during deserialization.",
            "CWE-502 / OWASP A08",
            "pickle.loads / yaml.load",
            &["python"],
            r"(pickle\.loads?\s*\(|yaml\.load\s*\([^)]*\))",
            "Use json.loads() or yaml.safe_load() for untrusted input.",
            "- cfg = yaml.load(raw)\n+ cfg = yaml.safe_load(raw)",
        ),
        (
            "PHP-CMDI-RCE",
            "Command / Code Injection",
            "CRITICAL",
            "PHP Dangerous Sink with Request Superglobal",
            "Passing $_GET/$_POST/$_REQUEST directly into system/exec/eval/unserialize leads to immediate RCE.",
            "CWE-78 / OWASP A03",
            "system / eval / unserialize",
            &["php"],
            r"(?i)\b(system|exec|shell_exec|passthru|eval|unserialize)\s*\([^)]*\$_(GET|POST|REQUEST|COOKIE)",
            "Never pass user superglobals into OS execution or unserialize; use json_decode and strict allowlists.",
            "- system($_GET['cmd']);\n+ // Remove dynamic OS execution or map fixed command IDs via allowlist.",
        ),
        (
            "SECRET-HARDCODED-KEY",
            "Hardcoded Secret",
            "CRITICAL",
            "Hardcoded Cloud / API Secret Key Detected",
            "Live cloud access keys, Stripe secret keys, or PEM private keys committed into source code can be harvested for account takeover.",
            "CWE-798 / OWASP A07",
            "Secret Literal",
            &["java", "go", "typescript", "javascript", "python", "php", "xml", "yaml", "properties", "jsp"],
            r"(AKIA[0-9A-Z]{16}|LTAI[0-9A-Za-z]{16,24}|sk_live_[0-9a-zA-Z]{20,}|ghp_[0-9A-Za-z]{36}|-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----)",
            "Revoke the exposed credential immediately and load secrets from environment variables or a vault.",
            "- const secret = \"sk_live_...\";\n+ const secret = process.env.STRIPE_SECRET_KEY;",
        ),
    ];

    defs.into_iter()
        .filter_map(|d| {
            Regex::new(d.8).ok().map(|pattern| SastRule {
                rule_id: d.0,
                category: d.1,
                severity: d.2,
                title: d.3,
                description: d.4,
                standard: d.5,
                sink_label: d.6,
                langs: d.7,
                pattern,
                remediation: d.9,
                suggested_diff: d.10,
            })
        })
        .collect()
}

fn detect_language(path: &str) -> Option<&'static str> {
    let lower = path.to_lowercase();
    if lower.ends_with(".java") {
        Some("java")
    } else if lower.ends_with(".jsp") || lower.ends_with(".jspx") {
        Some("jsp")
    } else if lower.ends_with(".go") {
        Some("go")
    } else if lower.ends_with(".ts") || lower.ends_with(".tsx") {
        Some("typescript")
    } else if lower.ends_with(".js") || lower.ends_with(".jsx") || lower.ends_with(".mjs") {
        Some("javascript")
    } else if lower.ends_with(".py") {
        Some("python")
    } else if lower.ends_with(".php") {
        Some("php")
    } else if lower.ends_with(".xml") {
        Some("xml")
    } else if lower.ends_with(".yml") || lower.ends_with(".yaml") {
        Some("yaml")
    } else if lower.ends_with(".properties") || lower.ends_with(".env") {
        Some("properties")
    } else {
        None
    }
}

fn should_skip_dir(name: &str) -> bool {
    matches!(
        name,
        ".git"
            | "node_modules"
            | "target"
            | "dist"
            | "build"
            | ".next"
            | "vendor"
            | "__pycache__"
            | ".idea"
            | ".vscode"
    )
}

fn extract_source_and_flow(
    lines: &[&str],
    sink_idx: usize,
    file_path: &str,
    sink_label: &str,
) -> (String, Vec<DataflowStep>) {
    let source_re = Regex::new(
        r"(@RequestParam|@PathVariable|@RequestBody|HttpServletRequest|getParameter\s*\(|req\.(query|body|params)|r\.URL\.Query|request\.(args|form|json)|\$_(GET|POST|REQUEST))",
    )
    .unwrap();

    let start = sink_idx.saturating_sub(45);
    let mut flow = Vec::new();
    let mut source_point = "Local Variable / Parameter".to_string();

    for i in start..sink_idx {
        let trimmed = lines[i].trim();
        if let Some(m) = source_re.find(trimmed) {
            source_point = m.as_str().to_string();
            flow.push(DataflowStep {
                role: "SOURCE".to_string(),
                label: format!("Untrusted Entry ({})", source_point),
                file_path: file_path.to_string(),
                line_number: i + 1,
                expression: trimmed.chars().take(120).collect(),
            });
            break;
        }
    }

    if flow.is_empty() {
        flow.push(DataflowStep {
            role: "SOURCE".to_string(),
            label: "Function Parameter / External Input".to_string(),
            file_path: file_path.to_string(),
            line_number: start + 1,
            expression: lines
                .get(start)
                .map(|s| s.trim().chars().take(120).collect())
                .unwrap_or_default(),
        });
    }

    if sink_idx > start + 2 {
        let mid = (start + sink_idx) / 2;
        if let Some(mid_line) = lines.get(mid) {
            let trimmed = mid_line.trim();
            if !trimmed.is_empty() && !trimmed.starts_with("//") {
                flow.push(DataflowStep {
                    role: "PROPAGATOR".to_string(),
                    label: "Data Propagation / String Transform".to_string(),
                    file_path: file_path.to_string(),
                    line_number: mid + 1,
                    expression: trimmed.chars().take(120).collect(),
                });
            }
        }
    }

    flow.push(DataflowStep {
        role: "SINK".to_string(),
        label: format!("Dangerous Sink ({})", sink_label),
        file_path: file_path.to_string(),
        line_number: sink_idx + 1,
        expression: lines[sink_idx].trim().chars().take(140).collect(),
    });

    (source_point, flow)
}

fn scan_content(
    rel_path: &str,
    lang: &str,
    content: &str,
    rules: &[SastRule],
    findings: &mut Vec<LocalFinding>,
) -> (usize, usize) {
    let lines: Vec<&str> = content.lines().collect();
    let mut file_findings = 0usize;

    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("//") || trimmed.starts_with('#') || trimmed.starts_with('*') {
            continue;
        }
        for rule in rules {
            if !rule.langs.contains(&lang) {
                continue;
            }
            if rule.pattern.is_match(line) {
                let snippet_start = idx.saturating_sub(3);
                let snippet_end = (idx + 4).min(lines.len());
                let snippet = lines[snippet_start..snippet_end]
                    .iter()
                    .enumerate()
                    .map(|(offset, l)| {
                        let ln = snippet_start + offset + 1;
                        let marker = if ln == idx + 1 { ">" } else { " " };
                        format!("{} {:4} | {}", marker, ln, l)
                    })
                    .collect::<Vec<_>>()
                    .join("\n");

                let (source_point, dataflow) =
                    extract_source_and_flow(&lines, idx, rel_path, rule.sink_label);

                let mut hasher = Sha256::new();
                hasher.update(format!("{}:{}:{}", rule.rule_id, rel_path, idx + 1));
                let id_hex = hex::encode(hasher.finalize());

                findings.push(LocalFinding {
                    id: id_hex[..12].to_string(),
                    rule_id: rule.rule_id.to_string(),
                    category: rule.category.to_string(),
                    severity: rule.severity.to_string(),
                    title: rule.title.to_string(),
                    description: rule.description.to_string(),
                    standard: rule.standard.to_string(),
                    file_path: rel_path.to_string(),
                    line_number: idx + 1,
                    language: lang.to_string(),
                    source_point,
                    sink_point: rule.sink_label.to_string(),
                    matched_line: trimmed.chars().take(180).collect(),
                    code_snippet: snippet,
                    remediation: rule.remediation.to_string(),
                    suggested_diff: rule.suggested_diff.to_string(),
                    status: "OPEN".to_string(),
                    dataflow,
                });
                file_findings += 1;
                if findings.len() >= 500 {
                    return (lines.len(), file_findings);
                }
            }
        }
    }

    (lines.len(), file_findings)
}

fn summarize(findings: &[LocalFinding]) -> AuditSummary {
    let mut critical = 0;
    let mut high = 0;
    let mut medium = 0;
    let mut low = 0;

    for f in findings {
        match f.severity.as_str() {
            "CRITICAL" => critical += 1,
            "HIGH" => high += 1,
            "MEDIUM" => medium += 1,
            _ => low += 1,
        }
    }

    let penalty = (critical as i32 * 18) + (high as i32 * 9) + (medium as i32 * 4) + (low as i32);
    let score = (100 - penalty).clamp(0, 100);
    let grade = match score {
        95..=100 => "A+",
        85..=94 => "A",
        70..=84 => "B",
        50..=69 => "C",
        30..=49 => "D",
        _ => "F",
    }
    .to_string();

    AuditSummary {
        score,
        grade,
        critical,
        high,
        medium,
        low,
    }
}

pub fn run_local_audit(target_path: &str) -> Result<LocalScanResult, String> {
    let started = Instant::now();
    let path = Path::new(target_path);
    if !path.exists() {
        return Err(format!("Path does not exist: {}", target_path));
    }

    let rules = build_rules();
    let mut findings = Vec::new();
    let mut files = Vec::new();
    let mut languages: HashMap<String, usize> = HashMap::new();
    let mut total_lines = 0usize;

    let task_name = path
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| target_path.to_string());

    let source_kind = if path.is_dir() {
        for entry in WalkDir::new(path)
            .max_depth(12)
            .into_iter()
            .filter_entry(|e| {
                if e.file_type().is_dir() {
                    let name = e.file_name().to_string_lossy();
                    return !should_skip_dir(&name);
                }
                true
            })
            .flatten()
        {
            if !entry.file_type().is_file() {
                continue;
            }
            if let Ok(meta) = entry.metadata() {
                if meta.len() > 2 * 1024 * 1024 {
                    continue;
                }
            }
            let rel = entry
                .path()
                .strip_prefix(path)
                .unwrap_or(entry.path())
                .to_string_lossy()
                .replace('\\', "/");

            let Some(lang) = detect_language(&rel) else {
                continue;
            };
            let Ok(content) = fs::read_to_string(entry.path()) else {
                continue;
            };

            let (lc, fc) = scan_content(&rel, lang, &content, &rules, &mut findings);
            total_lines += lc;
            *languages.entry(lang.to_string()).or_insert(0) += 1;
            files.push(ScannedFileItem {
                path: rel,
                language: lang.to_string(),
                lines: lc,
                findings_count: fc,
            });
            if files.len() >= 2500 {
                break;
            }
        }
        "directory"
    } else {
        let file = File::open(path).map_err(|e| format!("Failed to open archive: {}", e))?;
        let mut archive =
            ZipArchive::new(file).map_err(|e| format!("Unsupported archive (expected .zip/.jar/.war): {}", e))?;

        for i in 0..archive.len().min(3000) {
            let Ok(mut entry) = archive.by_index(i) else {
                continue;
            };
            if entry.is_dir() || entry.size() > 2 * 1024 * 1024 {
                continue;
            }
            let name = entry.name().replace('\\', "/");
            let Some(lang) = detect_language(&name) else {
                continue;
            };
            let mut content = String::new();
            if entry.read_to_string(&mut content).is_err() {
                continue;
            }
            let (lc, fc) = scan_content(&name, lang, &content, &rules, &mut findings);
            total_lines += lc;
            *languages.entry(lang.to_string()).or_insert(0) += 1;
            files.push(ScannedFileItem {
                path: name,
                language: lang.to_string(),
                lines: lc,
                findings_count: fc,
            });
        }
        "archive"
    };

    let summary = summarize(&findings);
    let mut id_hasher = Sha256::new();
    id_hasher.update(format!("{}:{}", target_path, Utc::now().timestamp_nanos_opt().unwrap_or(0)));
    let scan_id = hex::encode(id_hasher.finalize())[..12].to_string();

    Ok(LocalScanResult {
        id: scan_id,
        task_name,
        root_path: target_path.to_string(),
        source_kind: source_kind.to_string(),
        scanned_at: Utc::now().to_rfc3339(),
        duration_ms: started.elapsed().as_millis(),
        files_scanned: files.len(),
        lines_scanned: total_lines,
        languages,
        files,
        summary,
        findings,
    })
}

pub fn read_local_source(root_path: &str, rel_path: &str) -> Result<String, String> {
    let root = Path::new(root_path);
    if root.is_dir() {
        let joined = root.join(rel_path);
        let canonical_root = root.canonicalize().map_err(|e| e.to_string())?;
        let canonical_target = joined.canonicalize().map_err(|e| e.to_string())?;
        if !canonical_target.starts_with(&canonical_root) {
            return Err("Blocked path traversal outside scanned directory".to_string());
        }
        fs::read_to_string(canonical_target).map_err(|e| e.to_string())
    } else {
        let file = File::open(root).map_err(|e| e.to_string())?;
        let mut archive = ZipArchive::new(file).map_err(|e| e.to_string())?;
        let mut entry = archive.by_name(rel_path).map_err(|e| e.to_string())?;
        let mut out = String::new();
        entry.read_to_string(&mut out).map_err(|e| e.to_string())?;
        Ok(out)
    }
}
