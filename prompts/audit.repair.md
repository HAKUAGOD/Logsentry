上次输出被本地验证器拒绝：${VALIDATION_ERROR}
只修复 JSON 格式与协议问题。允许的证据 ID 如下，必须逐字复制：${ALLOWED_EVIDENCE_IDS}

只返回一个修正后的 JSON 对象。顶层字段必须且只能是：risk_level、needs_attention、summary、findings、normal_observations、unresolved、data_quality。删除 evidence_ids 和其他任何顶层字段。每个 finding 必须且只能包含：title、severity、confidence、category、evidence、reasoning、recommendation。data_quality 必须且只能包含：complete、gaps、truncated。
risk_level 和每个 finding.severity 必须是 none、low、medium、high、critical 之一。needs_attention、data_quality.complete、data_quality.truncated 必须是布尔值。findings、normal_observations、unresolved、data_quality.gaps 和每个 finding.evidence/recommendation 必须是 JSON 数组，即使为空也不得改用 null 或对象。summary 必须是非空简体中文字符串。
summary 最多 3 句且禁止括号与技术证据清单。第一句只能是“未发现入侵。”“可能已被入侵。”“很可能已被入侵。”或“已确认被入侵。”；第二句通俗说明影响范围、阶段和程度；第三句只给首要建议。详细技术内容保留在 findings 和 unresolved。
