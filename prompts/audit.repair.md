上次输出被本地验证器拒绝：${VALIDATION_ERROR}
只修复 JSON 格式与协议问题。允许的证据 ID 如下，必须逐字复制：${ALLOWED_EVIDENCE_IDS}

顶层只能包含 risk_level、needs_attention、summary、findings、normal_observations、unresolved、data_quality，所有字段必填。needs_attention 为布尔值。normal_observations 和 unresolved 是字符串数组，禁止使用对象元素。data_quality 只包含布尔值 complete、truncated 和字符串数组 gaps。空数组写 []，不要用 null。
findings 为对象数组，每项必填 title、severity、confidence、category、evidence、reasoning、recommendation。title、category、reasoning 是非空字符串，recommendation 为字符串数组。confidence 只能是英文小写 low、medium 或 high。evidence 为不重复的证据 ID 字符串数组，至少一项。只引用能直接支持判断的记录，核对方法、状态码与返回结果。
risk_level 和 severity 只能为 none、low、medium、high、critical。总评级取各项最高值，无发现时为 none。medium 及以上才将 needs_attention 设为 true。high 或 critical 必须额外提供字符串 evidence_excerpt，从引用的某条 samples 中原样截取 8 到 256 字节的关键片段，并在 reasoning 中说明风险与影响。无法举证时不要给高评级。禁止添加其他字段。
风险表示需要关注的程度，入侵结论表示是否有成功入侵的证据。普通缓存响应、请求重复、个别未找到页面或服务错误不足以证明入侵。只有服务异常时应描述可用性影响，禁止推断入侵。

summary 最多 3 句且禁止括号与技术证据清单。第一句只能是“未发现入侵。”“可能已被入侵。”“很可能已被入侵。”或“已确认被入侵。”；第二句通俗说明影响范围、阶段和程度；第三句只给首要建议。详细技术内容保留在 findings 和 unresolved。
