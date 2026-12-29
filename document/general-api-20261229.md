# 通用 API 入口扩展

已将 JS 元数据入口从三项扩展为十项：getDeviceInfo/getNetworkType/getPrivacySetting/getSystemInfoSync/getSystemInfo/getRendererUserAgent/readFile/readFileSync/copyFile/copyFileSync。

文件方法在 getFileSystemManager 返回时包装，安装不主动调用工厂。保留原有 appId、租约、任务/会话隔离与有界缓冲；不读取参数或返回正文。Runner 专用钩子已移除。

新增 tools/test-mini-general-api.cjs 验证无 getApp/Runner 条件下的公开 API 语义、重复入口和元数据脱敏。其余会话/生命周期检查保持通过。

2026-12-29 真机：七项各 3 次通用入口命中；另回归原有 13 项，共 20 API、34 次目标调用，缺失/重复/跨任务均 0。详细报告位于 pecker-agent/docs/api-general-20261229.md，构建与备份位于 pecker-agent/build/api-general-20261229。

通用入口仍受自有 probe appId 与当前任务范围约束，不等于任意第三方小程序覆盖。
