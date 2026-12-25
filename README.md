# ttlbreach


[![ci](https://github.com/xuange-hu/ttlbreach/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/xuange-hu/ttlbreach/actions/workflows/ci.yml) [![v1](https://img.shields.io/badge/tag-v1-blue)](https://github.com/xuange-hu/ttlbreach/releases/tag/v1)

**PII 字段的 TTL 是 null（永久保留）、或实际留存超过策略上限？ttlbreach 把字段清单与策略对账，把超期与无删除路径的字段逐条点名。** 零依赖 Python 3.10+；text/json 双出口共用同一份 Report；每条结论带可复核证据。

## 三步跑通

```bash
cd ttlbreach
python -m pip install "ttlbreach @ git+https://github.com/xuange-hu/ttlbreach@v1"
python -m ttlbreach --manifest config/manifest.json
python -m ttlbreach --manifest config/manifest.json --format json
python -m ttlbreach --manifest config/manifest.json --fail-on critical
```

第一条命令输出：

```text
ttlbreach report
  scanned   : 3
  findings  : 4
  [critical] TB001 manifest.json:1 pii retained forever
             evidence: field=user_phone ttl=null delete=null
  [high    ] TB002 manifest.json:2 ttl exceeds policy cap
             evidence: field=user_email ttl=365 cap=90
  [high    ] TB003 manifest.json:3 no deletion path
             evidence: field=contact_address delete=none
  [medium  ] TB004 manifest.json:3 unmarked pii by name
             evidence: field=contact_address pii=false by name
```

## 规则表

| ID | 严重度 | 判据 |
|---|---|---|
| TB001 | critical | PII field has no TTL and no deletion path |
| TB002 | high | field ttl_days is above the policy maximum |
| TB003 | high | field has a TTL but no deletion job |
| TB004 | medium | field name looks like PII but flag is false |

## 设计要点

- ttl_days=null on PII is permanent retention, not an unknown that can be ignored.
- Name heuristics catch unmarked PII so a missing flag cannot hide a real field.
- Deletion path is a first-class field; a TTL without a job is not enforced retention.

## 输出契约

- 零命中必须写 note，明确「未命中 ≠ 安全」。
- 解析失败写 errors，不静默跳过。
- text/json 只消费同一个 Report，格式化阶段禁止二次筛选。
- `--fail-on` 控制 findings 退出码；`none` 对 findings 恒为 0；解析或 I/O 错误固定退出 2。

## 热点交叉

2026 合规主线：数据生命周期成为审计硬指标。与 ttllens（清单完整性）互补——ttlbreach 专注实际留存与策略的差值证明。

## 许可

MIT — xuange-hu
