# Vault 凭证轮换与连接池联动验收报告

- UID: `66788`
- 日期: `2026-12-05`（Asia/Shanghai）
- 命令: `bash artifacts/vault-pool-rotation-acceptance.sh`
- 日志: `artifacts/vault-pool-rotation-acceptance.log`
- 结果: `ACCEPTANCE RESULT: PASS`（5/5 步骤通过）

## 验收标准映射

| 需求 | 实现与验证 |
| --- | --- |
| 凭证轮换与连接池联动 | `helper/database/poolrotation/Coordinator` 维护凭证代际与池代际；`Notify`/`Rotate`/轮询触发 `Apply`，先打开并 Ping 新池，再原子切换当前池并回收旧池。 |
| 失效通知 | 支持外部轮换事件/SIGHUP/文件监听调用 `Notify`；`VaultCredentialProvider` 读取 `database/creds/:role` 与 `database/static-creds/:role`；Vault `database/rotate` 事件新增 `username`、`rotation_at`、`credential_generation` 元数据。 |
| 优雅回收 | 旧池先按 `sql.DBStats().InUse` 等待排空窗口，再调用 `Close`；测试用追踪版 fake SQL driver 记录物理连接，三轮轮换后旧代际连接均在 2s 阈值内关闭。 |
| 回收失败兜底 | Close 失败按指数退避重试；耗尽快速重试后调用可选 `ForceCloser`，并进入长期重试；每次失败/严重耗尽都发送 `Alert`，测试断言告警包含失败错误和 critical 级别。 |
| 与现有 database engine 兼容 | 使用标准 `database/sql` `Pool` 抽象和 Vault 既有数据库密钥响应字段；集成测试直接调用内置 `builtin/logical/database` 的 `rotate-role` 三次并驱动同一协调器。 |
| 业务不断 | 每轮切换后连续 5 次查询新池成功，三轮后通过协调器 `QueryContext` 查询当前 `rotation-4` 成功；happy path 无告警。 |
| 并发安全 | `go test -race ./helper/database/poolrotation/...` 通过。 |

## 关键测试

- `TestAcceptance_ThreeRotationsInvalidateOldPools`：三轮轮换、4 个空闲连接、旧物理连接阈值内全部关闭、业务查询持续成功。
- `TestAcceptance_ReclaimFailureAlertsAndRetries`：前两次 Close 失败后第三次成功，断言失败告警与恢复告警。
- `TestAcceptance_PersistentReclaimFailureUsesForceFallbackAndAlerts`：Close 持续失败，ForceClose 兜底成功，断言 critical 告警。
- `TestAcceptance_DatabaseEngineThreeRotationsDrivesPoolCoordinator`：真实数据库后端 static role `rotate-role` 三次，协调器完成三次切换和回收。
- `TestAcceptance_DatabaseRotateEventContainsGenerationMetadata`：周期轮换成功事件包含代际元数据。
- `TestCoordinator_AuthenticationErrorForcesRefreshAndRetries`：访问被拒错误触发强制刷新和一次新池重试。

## 复现

```bash
bash artifacts/vault-pool-rotation-acceptance.sh
```

脚本使用本机 Go 1.27.4、模块缓存和 `GOCACHE=.tmp/go-cache`；测试不依赖 Docker 或真实数据库，fake SQL driver 与 in-memory Vault storage 覆盖完整链路。
