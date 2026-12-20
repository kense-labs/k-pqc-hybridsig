# 混合后量子双签名接口草案

建议导入名为 `pqc_hybridsig`。以下为讨论用伪签名，未承诺 K ABI。

```text
hybrid_verify(input, options) -> Result
hybridsig_diagnostic(error) -> Diagnostic
```

| 契约 | 含义 |
| --- | --- |
| 输入 | 参数集与密钥密文材料，首个夹具使用「为混合后量子双签名构造最小有效参数集与密钥密文材料，调用 hybrid_verify。对照组覆盖有效参数集、损坏密文与篡改签名」 |
| 成功 | 返回共享密钥或签名验证结果，可按[验收用例](ACCEPTANCE.md)复核 |
| 失败 | 保留错误分类和出错上下文。参数越界或校验失败不得泄露明文或交付有效密钥 |
| 生命周期 | 调用方持有输入。跨调用保存的数据须显式复制或转移所有权 |
