# 安全政策

## 报告漏洞

请不要通过公开 issue 报告安全问题。请使用 GitHub 仓库的 **Security → Report a vulnerability**
私下提交，或通过仓库主页列出的维护者邮箱联系。

报告中请包含：

- 受影响的版本或提交范围
- 复现步骤或最小复现样例
- 影响评估（能读到什么、能执行什么）
- 可选：修复建议

## 响应约定

- 3 个工作日内确认收到报告
- 30 天内给出修复或缓解方案
- 修复发布后会在 CHANGELOG 中说明（如需匿名请提前告知）

## 范围

本政策适用于本仓库的源代码与官方发布的构建产物。第三方依赖自身的漏洞请直接反馈给上游项目。

## 已知的设计边界

- 扫描器不主动运行被扫仓库的脚本、测试或包管理器；Git 读取统一禁用
  fsmonitor、hooks、外部协议和自动维护，并固定 `GIT_DIR` / `GIT_WORK_TREE`。
- 网络请求仅发往公开元数据接口的精确主机白名单；拒绝内网/回环/链路本地地址、
  IP 字面量、userinfo 和自动重定向，并限制响应大小。`--offline` 不发起网络请求。
- 本仓库自带的 CI 同样受这条边界约束：凡是响应 `pull_request` 的 job，其中的
  `provemark scan`（含 base 树对比扫描）一律带 `--offline`，不让 PR 内容借构建机去查公开元数据接口；
  workflow 的 `run` 脚本不内插 `${{ }}`，shell 变量只从 `env:` 注入并加引号；第三方 actions 全部固定到
  commit SHA，且不使用 `pull_request_target`。以上由 `tests/adversarial/test_action_hardening.py`
  做纯文本静态断言，不需要 bash 也能在本地验证。
- 自动发现的仓库配置默认是 **UNTRUSTED**：只能收紧扫描策略，不能降低门禁、
  追加 ignore、降级规则、扩大排除或许可证放行。放宽项产生 `CFG-001..009` 高危告警。
  可信 CI 可显式使用 `--config`、`PROVEMARK_CONFIG`，或明确传入
  `--trust-repo-config`。
- 扫描器异常、清单解析失败、超限/截断文件和暂存区与工作区不一致都会进入完整性
  字段与报告。默认门禁在扫描不完整时失败；只有显式 `--allow-partial` 才按已检出
  问题继续判定，且报告仍保留“不完整”提示。
- `Finding` 的 title/message/evidence/remediation/detail、`Package` 与 stats notes
  统一经过已知凭据脱敏和控制字符清理。该机制不能保证识别所有未知格式的秘密；
  检测规则的覆盖盲区仍应视为启发式扫描的固有限制。
- SARIF、JSON、Markdown、HTML、AI 修复提示和 diff 评论默认使用相对路径；
  dashboard/board 只显示项目路径 basename。本机 history 为项目分组保留内部 root，
  文件权限为 `0600`；cache/history 目录以 `0700` 为目标权限。
- 缓存条目带 schema、键绑定和 HMAC，可发现离线篡改；签名密钥与缓存位于同一用户
  目录，因此它不防御已经以同一 OS 用户执行的攻击者。OSV 缓存键还绑定仓库作用域。
