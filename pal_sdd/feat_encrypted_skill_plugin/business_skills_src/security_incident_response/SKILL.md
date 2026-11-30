---
name: security-incident-response
display_name: 安全事件应急响应与复盘
domain: security
description: 当用户需要处置线上安全告警、疑似数据泄露、密钥外泄、账号异常等安全事件或编写无责故障复盘（Postmortem）时使用。
tags: [安全事件, 应急响应, 故障复盘, Postmortem, SEV1, 漏洞处置]
sections: [overview, severity, playbook, postmortem]
---

# 安全事件应急响应与复盘手册（Security Incident Response）

## Overview
针对线上安全告警、数据疑似泄露、账号异常接管、恶意插件/提示词注入或服务中断等事件，提供标准化的应急处置步骤与无责复盘模板。

## Severity Tiers
- **SEV1（紧急）**：核心生产数据泄露、大面积权限绕过、勒索/核心服务全中断（响应 SLA ≤ 15 分钟，每 30 分钟同步进展）。
- **SEV2（高危）**：单租户/局部越权、高危漏洞已被利用、内部密钥疑似外泄（响应 SLA ≤ 1 小时）。
- **SEV3（一般）**：可疑扫描、低危配置漂移、未造成实际影响的安全告警（24 小时内闭环）。

## Five-Stage Playbook
1. **识别与定级（Triage）**：确认影响面（受影响租户、数据级别、入口路径）并定级。
2. **快速遏制（Containment）**：
   - 优先阻断止血：吊销泄露 Token/KMS 密钥、隔离受感染实例、临时下线异常插件或封禁异常 IP；
   - 遏制动作前确保保留关键现场快照与日志，避免破坏取证证据。
3. **取证与时间线重建（Investigation）**：
   - 调用 `_internal_exec_capability(capability="query_siem_timeline", payload={"incident_id": "...", "window_hours": 24})` 拉取受控审计时间线，还原初始入侵点与横向移动路径。
4. **根除与恢复（Eradication & Recovery）**：修复根因漏洞、轮换全部关联密钥、灰度验证恢复并加强监控告警。
5. **无责复盘（Blameless Postmortem）**：事件关闭后 48 小时内输出复盘报告，聚焦流程与系统防呆改进，不归责个人。

## Postmortem Output Format
1. 事件摘要（级别、影响时长、影响范围）
2. 精确时间线（UTC+8，精确到分钟）
3. 根因分析（5 Whys）
4. 改进项清单（Action Item | 类型[预防/检测/止血] | 责任人 | 截止日期）
