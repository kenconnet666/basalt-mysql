# basalt-mysql 计划

| 步 | 内容 | 状态 |
|---|---|---|
| 0 | 协议编解码（`protocol.bsl`：包、lenenc、握手 v10、OK / ERR、native / caching_sha2 的加密，和 Python hashlib 对过） | ✅（2026-12-20） |
| 1 | 连接、握手、认证（native、caching_sha2 的快速认证）、文本查询（`conn.bsl`；对 WSL 里的 MySQL 9.7 实测：select、NULL、DDL、多行、错误码 1146）；caching_sha2 的完整认证（TLS 升级或 RSA-OAEP）还没做，服务器缓存里没有用户时报 full_auth_needed | 🟡 |
| 2 | 查询、按位置解码一行（类型映射的默认规则，design.md 第 2 节） | ⬜ |
| 3 | 参数绑定：COM_STMT_PREPARE / EXECUTE / CLOSE 二进制协议（`query_params` / `query_args`，参数按文本送，结果的二进制值转成文本放进 Result；对 MySQL 9.7 测过 u64 最大值、datetime(3)、double、NULL）✅；语句缓存、参数按类型编码 ⬜ | 🟡 |
| 4 | 事务（`begin` / `commit` / `rollback`，`defer` / `errdefer` 的写法） | ⬜ |
| 5 | 连接池、超时、取消 | ⬜ |
| 6 | 真数据库的测试（CI 的 services），和内存查询的差分测试 | ⬜ |
