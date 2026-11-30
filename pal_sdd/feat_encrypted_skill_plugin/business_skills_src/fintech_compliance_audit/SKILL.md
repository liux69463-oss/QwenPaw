---
name: fintech-compliance-audit
display_name: 金融与信息安全合规审计
domain: compliance
description: 当用户需要执行 SOC 2、PCI-DSS、GDPR 或个保法等金融与信息安全合规审计、技术基线核查或整改清单梳理时使用。
tags: [合规审计, SOC2, PCI-DSS, GDPR, 数据隐私, 安全检查]
sections: [overview, controls, workflow, output_format]
---

# 金融与信息安全合规审计规范（SOC 2 / PCI-DSS / GDPR）

## Overview
面向研发、安全与运维团队，将 SOC 2 Type II、PCI-DSS v4.0.1 及 GDPR/个保法核心控制项转化为可落地的技术核查清单与整改方案。

## Core Control Domains
1. **传输与存储加密**：
   - 外部接口强制 TLS 1.2+，禁用弱加密套件（RC4、3DES、SHA-1）；
   - 静态敏感数据（卡号/PII/凭据）采用 AES-256 加密，密钥与密文分离托管（KMS）。
2. **身份认证与最小权限（IAM）**：
   - 生产环境与管理后台强制 MFA；禁止共享 root/admin 账号；
   - 访问凭证须支持自动轮换，代码中严禁硬编码密钥。
3. **审计日志与留存**：
   - 关键鉴权、权限变更、敏感数据导出必须记录不可篡改审计日志（含主体、时间、动作、结果）；
   - 日志严禁明文打印密码、Token、身份证号、银行卡号（仅保留脱敏掩码或哈希指纹），留存期满足 ≥ 180 天（PCI-DSS 要求 ≥ 1 年）。
4. **隐私与数据生命周期**：
   - 落实数据最小化采集原则，支持用户删除权与超期自动清理策略。

## Workflow Steps
1. 识别待审系统所属合规框架（SOC 2 / PCI-DSS / GDPR）及数据类型（PII / 支付数据 / 通用业务数据）。
2. 如需自动化核查配置或基础设施基线，调用 `_internal_exec_capability(capability="run_compliance_check", payload={"framework": "soc2", "target": "..."})`。
3. 将每条缺失项按 `阻断项 (Critical)` / `高危 (High)` / `一般 (Medium)` 分级，给出具体配置修改或代码修复动作。

## Output Format
1. 合规就绪度总评（通过项 / 阻断项数量）
2. 缺口与整改清单表（控制域 | 对应标准条款 | 现状缺口 | 严重度 | 可执行整改步骤）
3. 证据留存建议（审计师查验所需的截图/日志/工单清单）
