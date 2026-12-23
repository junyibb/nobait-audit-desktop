# NoBait Audit Desktop (Tauri v2 + Rust SAST)

对标「铲子」形态的 **100% 本地零上传源代码安全审计桌面客户端**，隶属于 NoBait (`https://nobait.org/audit`) 全栈 DevSecOps 产品矩阵。

## 核心特性
- **零上传安全承诺**：所有源码目录扫描、`.jar` / `.war` / `.zip` 归档静态审计、污点数据流分析均在本地 Rust 引擎内完成，代码不出本机。
- **四窗格专业审计工作台**：
  - 左侧：任务列表 & 项目文件树（带漏洞角标）
  - 中间：多标签源码查看器（Source 琥珀高亮 / Sink 红色高亮）
  - 右侧：Source → Propagator → Sink 污点数据流图 & 文件符号大纲
  - 底部：可筛选漏洞表格（支持人工标记待确认/已确认/误报）+ 漏洞描述 & 修复 Diff
- **多语言与框架规则**：覆盖 Java (Spring / MyBatis `${}` / Shiro 默认密钥 / Log4j JNDI / SpEL / XXE / 反序列化)、Go、TypeScript/JS、Python、PHP 及云密钥泄露。
- **NoBait Stripe 授权同步**：可选粘贴 `nobait.org/audit` Token 激活 PRO / MAX 会员，校验过程不传输任何源码。

## 本地开发与构建安装包
```bash
# 1. 安装前端依赖 & 浏览器本地零上传预览
npm install
npm run dev

# 2. 编译桌面安装包（需本机安装 Rust 工具链 https://rustup.rs）
npm run tauri build
```

或将本目录推送至 GitHub 仓库并打标签 `desktop-v1.0.0`，内置的 `.github/workflows/release-desktop.yml` 将自动构建 Windows (`.msi`/`.exe`)、macOS (`.dmg`) 与 Linux (`.AppImage`) 安装包。
