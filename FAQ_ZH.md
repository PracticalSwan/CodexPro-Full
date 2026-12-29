# 常见问题

[English](FAQ.md) · [安装指南](GETTING_STARTED.md)

## 安装与更新

### 我的 ChatGPT 账号能使用 CodexPro Full 吗？

需要账号及工作区具备自定义 MCP 权限。参见 [OpenAI 连接指南](https://developers.openai.com/plugins/deploy/connect-chatgpt)。CodexPro Full 不会解锁模型或绕过使用限制。

### CodexPro Full 支持哪些客户端？

ChatGPT（通过 OpenAI Secure MCP Tunnel）、Claude Desktop 和 ZCode（均通过本地 stdio 配置连接）。Grok 与 Gemini 为未来目标，目前并非受支持的客户端。

### 支持哪些 Node.js 版本？如何升级旧版？

必须使用 Node.js 22 或更高版本，推荐 Node.js 24 LTS。启动旧版自动更新器前先升级 Node.js。参见[迁移步骤](GETTING_STARTED.md#nodejs-compatibility-migration)。

### 为什么更新安装包后，运行中的服务版本没有改变？

已安装的软件包、保存的配置及运行实例是不同的状态。分别检查 `codexpro --version`、`codexpro status` 和 `server_config`。需要应用变更时，停止指定实例后手动启动。

### 如何卸载或重新安装？

按照[卸载指南](GETTING_STARTED.md#uninstall-or-reinstall)确认并停止指定实例，卸载全局软件包。默认保留配置、信任记录与凭据。

## 连接与工作区

### 为什么 ChatGPT 无法连接？

运行 `codexpro doctor` 和 `codexpro status`，确认 Tunnel ID、目标工作区、运行密钥及 tunnel-client 可用性。保持 CSP 启用。HTTP 问题参见[连接排查](DOMAIN_SETUP.md#verify-and-troubleshoot)。

### 能否复用连接或同时使用多个项目？

可以。复用已保存的配置及 Tunnel ID。一个实例可授权多个明确的目录；同时运行的独立实例需要不同端口和 Tunnel ID。见[多项目配置](docs/usage-workflows.md#multiple-projects)。

### 为什么工作区或工具不可用？

工作区 ID 失效时，重新打开目标工作区。检查 `server_config`、`tool_surface_diagnostics` 和 `effective_policy`。仅在配置中增加必要目录或能力，并在需要时手动重新启动。

### 访问配置与 Bash 或工具模式有什么区别？

`--access-profile` 用于手动启动时选择原生访问范围。Safe 限制在已配置的工作区，Full 扩大已授权的独立项目根目录内的普通文件访问。修复候选版本中，经本地确认的 Unrestricted 通过其授权范围根目录管理显式绝对路径，普通主机操作无需登记目录或切换所选工作区；带独立工作区策略的目录必须先打开以使该策略生效。旧版已保存的范围在再次确认前不会扩大。数值型工作区上限在所有模式下都强制执行；仓库工具规则、模式限制和屏蔽通配符在 Safe 与 Full 下强制执行，而在 Unrestricted 下不适用——操作员开关、受保护路径和受保护操作检查仍然生效。拒绝会标明来源。参见[访问模式](FEATURES.md#access-modes)。

### 能否记住工作区的 Full 或 Unrestricted 配置？

在本地执行 `settings set --access-profile full` 或 `settings set --access-profile unrestricted`，确认后直接执行 `codexpro start` 即可恢复配置。启动参数仅覆盖当次启动。运行时按 `o`，选择 **Settings → Manage projects and access**，可跨驱动器浏览、导入、添加、移除及确认独立项目根目录。Unrestricted 无需单独的主机范围列表，原有项目列表保留给 Safe 和 Full 使用。旧版 Unrestricted 范围不会在本地再次确认前自动扩大。本地编辑器也支持 Bash/Git 运行时及全局偏好。共享 HTTP 设置不能直接授予更大的访问权限。参见[工作区配置与使用流程](docs/usage-workflows.md)。请从 [GitHub Latest](https://github.com/PracticalSwan/CodexPro-Full/releases/latest) 安装已验证的稳定版本。历史发布验证失败记录见[版本历史](CHANGELOG.md)。

### 隧道断开时会怎样？

启动器可能在不替换 MCP 服务的情况下恢复 tunnel-client。检查 `codexpro status` 和 `connection_diagnostics`。响应丢失不代表原操作失败。

## 工具使用

### 如果工具调用超时或客户端断开连接，应该怎么办？

重试前检查操作回执、任务或进程状态，以及实际文件或远端状态。参见[长时间运行与恢复](docs/usage-workflows.md#long-running-work-and-recovery)。

### 为什么之前的 Bash 输出不可见？

ChatGPT 控制活动分组及保留。需要详细的已保留输出时指定 `transcript: "full"`；不要仅为恢复输出而重跑命令。参见 [Bash 输出](docs/usage-workflows.md#bash-transcript-selection)。

### Windows 使用哪种 Bash？

自动模式优先使用 Git for Windows，WSL 需要显式选择。通过 `codexpro doctor` 或 `codexpro_self_test` 检查。可执行文件配置见[配置参考](FEATURES.md#configuration-reference)。

### 为什么未安装 Ripgrep 仍能搜索？

服务提供有资源上限的 JavaScript 搜索回退，支持普通文本及 JavaScript 正则表达式。部分 Ripgrep 特有语法不同。参见[文件访问与搜索](FEATURES.md#file-access-and-search)。

### 为什么有权限的图片未显示？

检查工作区 ID、策略、格式和大小，等待图片写入完成。默认最多 2 MB；`max_bytes` 最多可请求 6 MB 原始图片数据，仍受客户端限制。不得绕过合法拒绝。仅有元数据不能证明图片已显示。

### 能否导入附件或检查较大的截图？

`import_file` 接受受支持的 ChatGPT 文件引用，而非任意 URL。`view_image` 支持 PNG、JPEG、GIF、WebP，不会缩放。参见[结构化项目数据](FEATURES.md#structured-project-evidence)。

### 能否控制正在运行的 Codex 会话？

不能。可选 Codex 会话工具读取本地历史，不控制正在运行的代理。Bash 会话标签不是 Codex 会话 ID。见[可选功能](FEATURES.md#optional-capabilities)。

### 如何停止、更新或处理中断的交接任务？

使用 `codexpro stop` 停止目标实例。交接状态见[交接工作流](docs/usage-workflows.md#handoff-workflows)。不要盲目重复具有外部副作用的操作。

## 安全与配置

### 如何防止并发编辑冲突？

使用 SHA-256 前置条件；较大的并行工作使用独立工作树。重试前核对已有回执。参见[编辑工作流](docs/usage-workflows.md#inspect-edit-and-verify)。

### 如何管理钩子？

打开 **Settings > Hooks** 获取本地终端命令。创建或编辑钩子不会授予信任。启用前审查实际脚本。参见[可信项目钩子](docs/hooks.md)。

### 如何开启脚本审批门控？

门控默认关闭。可通过启动参数 `--script-approval on`、环境变量 `CODEXPRO_SCRIPT_EXECUTION_APPROVAL`、`codexpro settings user-default --script-approval on` 或启动器编辑器的全局偏好复选框开启；保存的默认值在下次手动启动时生效。参见[脚本执行审批门控](docs/usage-workflows.md#optional-script-execution-approval-gate)。

### 在哪里修改最大读取大小或屏蔽路径等限制？

按项目在工作区策略中修改：在启动器按 `o`，打开 **Settings** 并使用工作区策略编辑器（写入 `.codexpro-policy.json`，每次保存都交由打包的校验器验证，被拒时回滚）。策略只能收紧当前生效配置——更低的限额和屏蔽路径生效，更宽泛的值会被忽略。参见[工作区策略](docs/workspace-policy.md)。

### 仅环境变量形式的配置项在哪里查看？

服务器 `/setup` 页面的**高级环境参考**面板列出每个 `CODEXPRO_*` 配置项的当前值、默认值和取值范围，并提供可直接复制的启动命令。该面板仅供参考；环境变量在启动时设置，不能通过网页界面修改。参见[配置参考](FEATURES.md#configuration-reference)。

### 为什么密钥扫描会阻止编辑？

扫描检测新引入或重复的疑似密钥，不公开其值。检测是启发式的；发布前仍需审查暂存变更。参见[安全说明](SECURITY.md#data-handling)。

### 设置保存在哪里？

默认在 `~/.codexpro` 下，`profiles/` 保存配置，`runtime/` 保存运行记录。可用 `CODEXPRO_HOME` 覆盖位置。使用 `codexpro settings` 查看配置而不公开凭据。

### 能否安全地用于生产环境？

CodexPro Full 面向可信本地开发，不提供操作系统隔离或共享生产授权。授权 Full Bash 或使用公开 HTTP 前请阅读[安全说明](SECURITY.md)。
