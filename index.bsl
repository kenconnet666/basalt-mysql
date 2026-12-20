//*
basalt-mysql：纯 basalt 实现协议，不用 libmysqlclient：握手 v10、认证插件（`caching_sha2_password`、`mysql_native_password`）、握手里 TLS 升级；`COM_QUERY`（文本）和 `COM_STMT_PREPARE / EXECUTE`（二进制，参数带类型和 NULL 位图）；`IN (…)` 按 1、2、4、8… 分档生成语句变体、参数补齐（没有数组参数）；连接池。

骨架：接口和实现按 docs/plan.md 的顺序做。
*//
