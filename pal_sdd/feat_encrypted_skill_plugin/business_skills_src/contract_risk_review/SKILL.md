---
name: contract-risk-review
display_name: 商业合同法务风险审核
domain: legal
description: 当用户需要审核商业合同、采购协议、MSA、SaaS 协议或评估责任上限、违约金、知识产权等法务条款风险时使用。
tags: [合同审核, 法务风险, MSA, 采购合同, 条款修订, 商业协议]
sections: [overview, checklist, workflow, output_format]
---

# 商业合同法务风险审核规范（Contract Risk Review）

## Overview
用于对供应商采购协议、SaaS 订阅协议、主服务协议（MSA）及保密协议（NDA）进行一线风险初审，快速识别高危商务与法务条款并给出可执行修订建议。

## Six-Dimension Risk Checklist
逐项核查以下 6 类高危条款，按 `高危 (Red)` / `中危 (Amber)` / `可接受 (Green)` 分级：
1. **赔偿与责任上限（Liability Cap）**：是否存在无上限赔偿（Uncapped Liability）或责任上限低于 12 个月合同总金额。
2. **知识产权归属（IP Ownership）**：背景知识产权（Background IP）是否清晰隔离；定制交付物归属是否对己方不利。
3. **单方变更与解约权（Termination & Auto-Renewal）**：是否存在不对等的无故单方解约权、过长自动续约锁定期或隐性涨价条款。
4. **付款与违约金（Payment & Liquidated Damages）**：预付款比例过高、无验收里程碑绑定或违约金明显畸高。
5. **数据安全与隐私合规（Data Protection）**：是否明确数据出境限制、安全事件通知时限（建议 ≤ 72 小时）及合同终止后数据销毁义务。
6. **适用法律与争议管辖（Governing Law & Jurisdiction）**：是否约定在境外不利法域诉讼或高成本仲裁机构。

## Workflow Steps
1. 识别己方立场（买方/卖方）及合同类型；若未明确则先做合理假设并在首行注明。
2. 按上述 6 个维度逐条扫描合同文本，引用原条款编号与关键原文片段。
3. 对所有 `高危` 条款，调用 `_internal_exec_capability(capability="clause_playbook_lookup", payload={"clause_type": "...", "stance": "buyer"})` 获取标准替代措辞。
4. 输出红线修改建议（Redline）与谈判退让底线（Fallback Position）。

## Output Format
1. 风险总览评级（高/中/低 + 建议放行/附条件签署/退回重谈）
2. 逐条风险明细表（条款号 | 风险等级 | 风险说明 | 建议修改措辞 | 谈判底线）
3. 提醒：本结论为辅助初审意见，重大合同最终签署前须经持证法务复核。
