# 产业协作联调网关

园区开放本地合成试验台给合作单位短期试用。资源复核员发布可申请的开放窗，合作单位选择操作并在允许范围内缩小参数。资源方和独立安全方各批准一次以后，合作单位才可用自己的 TLS 证书领取短时凭据。网关只在回环地址运行，模拟器只计算内置样本和工序。

## 运行

需要支持 TLS 1.3 的 Python 3.11 和系统 OpenSSL。项目使用 SQLite 等标准库。OpenSSL 命令只用于为合成演示和测试生成临时证书，日常入口用已经登记的证书。

```sh
python3 -m jointgate demo
python3 -m unittest discover -s tests -v
python3 -m compileall -q jointgate tests
```

演示用真实双向 TLS 从三家合成单位完成独立审批、限时领证和并发额度约束；第四家合成受托厂商在企业委托、资源方确认后用自己的证书办理一件受托工作，并在委托撤销后停止在途受托工作。工作领取在断开后回到排队，由新执行代次提交结果。旧代次拒绝提交。开放窗关闭后在办项目停止，原有效结果也不能继续读取。

## 日常办理

- 系统管理员在受控工作目录中用 `init` 建立私有 SQLite 账本，用 `create-key` 建立中心签章密钥。把现有 CA 及不同角色的证书通过私有路径配置给服务与客户端，客户端证书用途为 clientAuth，服务端证书须可核验 localhost。
- `fingerprint` 计算叶证书 DER 的 SHA-256。管理员用 `local add-org`、`local add-peer` 和 `local add-bench` 分别登记单位、客户端和合成联调台。资源复核角色为 `steward`，安全复核角色为 `safety`，合作方角色为 `partner`。一份申请的安全角色来自资源机构和申请机构以外的独立机构。
- `serve` 使用本机账本和 TLS 配置提供网络服务。客户端用 `call` 指定操作、请求关联号和办理正文文件，可用 `--output` 写出私有结果。常用次序为资源方 `open-window`，合作方 `request-grant`，两方分别 `review-grant`，合作方 `issue-ticket` 和 `reserve-job`。改动请求使用已有的同一关联号和同一正文安全重试。
- 合作方可以看 `windows`、`grants`、`grant-state`、`job-state` 和 `job-list`。工作由本机 `work` 执行。已经产生的结果通过 `job-result` 在原许可中领取。现有合成操作包括读样本、比较批次、估算工序和核对容量。
- 企业可从已批准的申请中提出委托：`propose-delegation` 指定受托厂商、操作、收窄后的参数、用途和期限，正文为 `delegation`、`grant`、`vendor`、`operation`、`limits`、`ends`、`purpose`。资源方用 `review-delegation` 按提出的厂商、参数和期限确认，不能借确认扩大范围；`delegations` 和 `delegation-state` 查看委托及其剩余额度。受托厂商用自己的证书 `issue-delegated-ticket` 取得短时凭据再 `reserve-job`，凭据只绑定该厂商、该委托和确认的参数，不能再次转授。企业用 `revoke-delegation` 或资源方取消委托后，只有该委托的在途工作停止，企业原授权未办的工作照常继续，已扣额度不恢复。`job-result` 只归企业按原授权领取，厂商只可看自己的 `job-state` 和 `job-receipt`。
- 办理重试按合作方和操作编号归并。一个项目受理后消耗一份操作额度，取消和工作失败不会恢复额度。企业与受托厂商共用原申请的同一份额度，双方并发受理也按同一额度累计。排队与正在执行的项目共同占用联调台的并行位置，终态释放位置。短时凭据最长 90 秒，受托凭据最长 30 秒，已有工作时限不会因重新领证而延长。工作器持交接围栏至多 15 秒，失联后可在工作许可未到期时重新排队，最多领取三次。
- `local console` 可看活跃位置和预计回收情况，`local trace-job` 可追操作以及各执行代次。恢复耗尽进入安全席的 `alerts` 待办。办理回执用 `job-receipt`，不包含输入正文和结果内容。管理员可核查事件、回执和签章截点。SQLite 备份用 `freeze`，验证用 `verify-copy`，原清单丢失且复制件仍完整时可用 `attest-copy` 重新核查出具。各命令用 `--help` 查参数。

开放窗的正文包括 `window`、`bench`、`starts`、`ends`、`operations`、`quota`，可在 `limits` 中按操作约定最大值与允许项。申请正文包括 `grant`、`window`、`operation`、`starts`、`ends`、`quota`、`purpose`，可再用 `limits` 收窄。时间统一用 Unix 秒，起点包含，截止不包含。双向 TLS 中的证书是办理身份。业务正文不能指定代替证书的身份。

## 数据与信任边界

服务只认配置的信任锚和已登记叶证书，轮换生成新登记并停用旧登记，旧批件不转给新身份。撤回或证书停用会在权威事务中重新裁定未完成工作。客户端曾经导出的内容由持有者保管。SQLite、签章材料、输出和备份应由当前系统账号及其私有目录保护，应独立保存重要签章截点以核对已封存事件范围。
