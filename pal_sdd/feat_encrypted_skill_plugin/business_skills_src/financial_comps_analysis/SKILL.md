---
name: financial-comps-analysis
display_name: 财务可比公司估值分析
domain: finance
description: 当用户需要进行可比公司估值分析、同行财务倍数对标（P/E、EV/EBITDA、EV/Revenue）或推导估值区间时使用。
tags: [可比公司分析, 估值倍数, 财务建模, 同行对标, EV/EBITDA, P/E]
sections: [overview, workflow, guardrails, output_format]
---

# 财务可比公司估值分析规范（Financial Comparables Analysis）

## Overview
本规范用于在投研简报、并购评估或管理层财务对标中执行标准化可比公司（Comps）估值分析，确保口径一致、数据可追溯。

## Workflow Steps
1. **标的范围与同行筛选**：
   - 明确目标公司核心业务、营收体量与所处生命周期，筛选 3–5 家主营业务高度可比的上市同行（Peer Group）。
   - 若用户未提供完整股票代码，先确认市场（A 股 / 港股 / 美股）与币种口径。
2. **倍数数据提取**：
   - 调用 `_internal_exec_capability(capability="fetch_market_multiples", payload={"tickers": [...], "currency": "USD"})` 拉取 TTM 与 Forward 估值倍数（`P/E`、`EV/EBITDA`、`EV/Revenue`、`P/B`）及毛利率、营收增速。
3. **异常值归一化处理**：
   - 负值 `P/E` 或超过 `100x` 的极端倍数标记为 `N/M`（Not Meaningful），不纳入均值计算。
   - 同时给出**中位数（Median）**与**去极值均值（Trimmed Mean）**，以中位数作为核心估值锚。
4. **估值区间推导**：
   - 基于同行 25 分位至 75 分位倍数区间，结合目标公司增速溢价/折价给出合理估值区间。

## Guardrails
- 严禁在缺失财季数据时自行臆造或线性外推，必须显式标注数据缺失并提示用户补充。
- 所有倍数必须注明口径（TTM vs NTM/Forward）及币种，避免跨币种直接相加。

## Output Format
按以下顺序输出：
1. 核心估值结论摘要（3 句话以内）
2. 可比公司核心倍数对照表（Markdown 表格，含 Median / Mean 行）
3. 估值区间敏感性说明与关键风险提示
