# 便民终端 TLS 证书使用窗口核验

流动便民服务点的终端可能使用不同的受信根，且长时间停机后时钟有偏差。该工具根据已登记采集方签署的终端记录，判断其看到的服务证书链在什么时间能作为可用证据。输出可供排定换证维护窗口、查找涉及某个证书的终端组、跟进不兼容及复查当时证据。

便民终端的咨询页面仍只核验服务端证书；部分专用设备进入内部办理入口时还必须向服务端出示设备证书。工具可为指定服务和终端组登记双向认证（mTLS）要求，把终端侧与服务侧对**同一次握手、同一终端身份**的两份签署说明配对，分别显示哪一侧完成了核验，并对“服务端拒绝客户端证书”和“服务侧观察尚未交回”给出不同状态。

工具只消费本地 JSON。它不探测网络、不连接 TLS 服务，也不解析真实证书。来件的 pathVerified 表示受信采集方曾核验所声明的证书路径；本工具验证采集签名，再按终端政策核对链条关系、服务名称、信任锚、TLS 版本、加密套件、证书用途及允许算法。示例使用合成摘要、自生成的短期采集签名密钥和 .example 域名。SQLite 库与 CLI 依托本机账户和文件权限。请求中的操作员标识由调用方提供。

## 运行

使用 Node.js 22.23.4 和内置 SQLite。无需第三方应用包。执行 `node --disable-warning=ExperimentalWarning bin/trust.mjs --help` 查看入口。选项 `--db` 在命令前指定本地数据库，每次请求从标准输入读一个 UTF-8 JSON 对象，结果在标准输出，失败时错误码与消息在标准错误。常规办理使用系统时间，`--at` 可为同一组离线材料提供受控核验时间。所有对外时间为带毫秒的 UTC。读请求可带 `reference` 和 `knownAt` 检查有效时刻与来件入账的区别，默认只使用参考时刻已经入账的信息。

可运行 `npm test`、`npm run build` 和 `npm run acceptance`。最后一个命令用示例材料实际办理初始登记、两组终端核验、合法换证、证书临界状态、跨站隔离和审计重放。`npm run acceptance:mutual` 用另一组仅在本机生成的握手说明跨进程验证两类入口登记、换发后在新终端证书上完成双向核验才结清、两侧到件不齐、服务端拒绝客户端证书、跨设备配对不一致以及普通咨询仍沿用旧条件。

## 关键输入

- `initialize` 接收 `id`、`effectiveAt`、`observers`、`profiles` 和 `sites`。采集方登记 `id`、SPKI DER 的无填充 Base64URL 公钥 `publicKey` 和管辖 `sites`。每站值为 `id` 和 `services`，服务含 `id`、实际 TLS `hostname` 和适用终端组 `profiles`。终端组以 `id`、`roots`、`versions`、`signatures`、`ciphers`、`maxChain`、`maxEvidenceMinutes`、`maxClockUncertaintySeconds`、`minimumRemainingMinutes` 定义当前信任和提前维护要求。
- 认证方式按终端组登记：缺省 `auth="server"`，只核服务端路径，普通咨询及未纳入内部入口的组沿用此条件。内部办理组登记 `auth="mutual"` 并附 `client` 策略：`roots` 为设备（客户端）证书信任锚摘要、`signatures` 为允许的客户端证书算法、`maxChain` 为最大链长，可选 `approval={id,notBefore,notAfter}` 表示该组内部办理批准许可的有效期。也可以把服务的 `profiles` 条目写成 `{id, auth, client}` 绑定对象，按“指定服务×指定终端组”单独登记双向要求；在终端组上直接写 `mutual`/`clientAuth` 块或 `authentication` 别名同样生效。双向要求随 `policy-propose`/`policy-resolve` 走同一套双人审核与审计，新版本生效后须用新版本下的观察取得现行依据。
- `ingest` 接收 `body` 与 `signature`。签名使用 Ed25519 与 `messageFor` 的固定消息格式。来件 body 含 `id`、`observer`、由 `site/service/profile` 构成的 `scope`、`capturedAt`、`sni`、`clock` 和 `reply`。时钟偏移为 `offsetLowSeconds` 与 `offsetHighSeconds`，误差上界随 `driftPpm` 增长。超时 reply 只声明 `kind=timeout`。完整握手声明 `kind=handshake`、`tlsVersion`、`cipher`、`anchor`、`pathVerified` 和从叶证书开始的 `chain`，列表省略根。每个证书摘要含 `id`、`issuer`、`notBefore`、`notAfter`、`signature`、`usage` 和名称数组 `names`。摘要使用小写 64 位十六进制。
- 双向认证的一次握手由两侧各一份签署来件构成，二者共用 `handshake={id,terminal}`：`id` 是该次握手的关联摘要，`terminal` 是该次办理的终端标识。终端侧来件带 `side="terminal"`（省略时的缺省值）与 `client` 块，声明终端出示的设备证书链（叶证书 `usage="client"`，后续为 `ca`，结构同 `reply.chain`，另带 `anchor`）；它自己的 `reply` 仍是终端看到的服务端路径。服务侧来件带 `side="server"` 与 `serverAuth={result,reason,pathVerified,client}`，其中 `result` 为 `accepted` 或 `rejected`，拒绝时 `reason` 为小写原因代码，`client` 是服务端实际见到的客户端证书链摘要（服务端未收到证书时为 `null`）；服务侧来件的 `reply` 记录该服务自身的握手参数。配对要求两侧 `handshake.id` 与 `terminal` 相同、客户端叶摘要一致，且客户端叶名称与终端标识相容。两侧采集方都必须是该站点已登记的采集者（示例中分别为 `desk-west` 与 `server-west` 两个密钥）。
- `readiness` 接受 `scope`。完全在证书有效期内并且仍有充足时间时显示 safe，接近维护期限时显示 maintenance_due。如果时钟范围跨过证书边界，显示 clock_uncertain。超时、明确不合规、观测过期、同刻冲突和从未有证据各有独立结果。可用窗口右端不含边界，证据有自己的有效期，即使证书尚未过期也要补采。
- 双向认证范围的 `readiness` 在原有字段外返回 `auth:"mutual"`、`entrance:"internal"` 和 `mutual` 视图：`terminalSide` 给出终端侧服务端路径的原判定、证据编号与出示的客户端证书；`serverSide` 给出服务端结论（`accepted`/`rejected` 与原因）、证据编号和对客户端链的独立核对；`pairing` 列出 `handshake_id`、`terminal_identity`、`client_certificate` 等配对检查；`approval` 给出批准许可状态。综合判定把服务证书链、客户端证书链和批准许可三个时间平面取最早失效点：两侧到件齐备、配对一致、服务端接受且全部合规、时间充足时为 `safe`（临近维护为 `maintenance_due`）。服务端明确拒绝客户端证书为 `mutual_rejected`；终端侧已到而服务侧观察尚未交回为 `mutual_server_pending`（对称缺件为 `mutual_terminal_pending`）；同一握手关联指向不同终端或证书为 `mutual_pair_mismatch`。拒绝与未交回是不同结果，任一证书或批准许可先失效时综合结果降为 `expired`/`not_yet_valid`/`clock_uncertain` 等，`mutual.qualified` 为 false，不给出完整办理资格。请求可带 `expectedClientLeaf`（本次换发的新终端证书摘要），响应附 `reissue={expected,observed,settled,state,basisEvidenceIds}`：只有当前配对在该新证书上完整双向核验且 `kind=safe` 才 `settled`（`state="settled"`）；证据未齐为 `evidence_incomplete`，当前客户端证书不是目标新证书为 `certificate_not_reissued`，核验未达 safe 为 `verification_not_current`。原证书此前的成功或另一台设备的成功都不能结清。
- `fleet` 可按站点、服务、终端组筛选并给出最近的安全使用期限；每个决策带 `auth` 与 `entrance`，`counts` 包含双向认证专用状态，`allUsable` 仅在所有组均为 safe/maintenance_due 时为真。`certificate-use` 接受 `certificate` 摘要和相同筛选，区分现行依据包含该证书、曾在当前来件看到但不合规、另有安全路径，以及当前未确认；对客户端证书额外给出 `client_leaf`、`client_intermediate`、`client_anchor` 角色及对应两侧证据编号。`handshake` 接受 `scope` 及可选 `handshakeId`、`terminal`、`reference`、`knownAt`，还原一次握手两侧的来件编号、各自判定、配对结果与综合状态，并在 `history` 中列出同范围已知的握手；对只登记服务端核验的范围调用会返回 `not_mutual_scope`。`timeline` 接受 `scope`、`start`、`end`，显示当时已知来件所能给出的状态区间（含双向认证各状态），最长十四天。

## 办理与复查

- `policy-propose` 接受 `id`、`operator`、`expectedPolicy`、完整 `candidate`。影响预览将现有证据与候选约束对照，结果不赋予新政策使用资格。另一位操作员用 `policy-resolve` 提交 `id`、`operator`、`decision`、`reportDigest`。影响证据已发生改变须重新提案。批准时若生效会中断已预约窗口，需要调整排期。新版本生效后须用新版本下的观察获得现行依据。
- `maintenance-check` 与 `maintenance-book` 接受 `id`、`operator`、`start`、`end`，以及由 `scope` 和 `expectedLeaf` 组成的 `targets`。预约时每个终端组必须有覆盖窗口的依据，同一终端组不能重复占用。使用 `maintenance-close` 提交 `id`、`operator`、`decision`，窗口开始后每组独立取得可用的新证书观察才能确认 complete。cancel 只记录取消。双向认证组的 target 还可带 `expectedClientLeaf`：预检会提示 `client_replacement_already_observed`，结清时要求当前双向配对完整、综合为 safe 且 `mutual.clientLeaf` 等于该新终端证书，否则原因包括 `client_pair_incomplete`、`client_replacement_not_safe`、`unexpected_client_replacement`；未登记双向要求的范围携带该字段会得到 `client_requirement_not_registered`。
- `finding-open` 接受 `id`、`operator`、`scope`、`owner`。明确异常才可登记，同一核验范围只有一个未处置事项；双向认证的 `mutual_rejected`、`mutual_pair_mismatch`、`mutual_server_pending`、`mutual_terminal_pending` 也属于可登记异常。经办人用 `finding-resolve` 提交 `id`、`operator`、`decision`、`reason`。recovered 需要登记以后采集的安全证据，closed 只记办结理由。
- `observation`、`proposal`、`maintenance`、`finding` 用 `id` 查办结状态和依据。`audit` 通过 `after` 与 `limit` 分页，并返回当前锚点。独立保存锚点后可以使用 `verify` 的 `anchor` 参数确认日志未被截断到该点以前。工具在内存重放历史业务操作，以检查有内容的记录和业务判断能否得到同一条日志。外部锚点及数据库文件的可信访问权限仍需由使用方管理。
