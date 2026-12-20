# 有限域契约验证

- 实现提交 `26aaee14eda6e9c62e920b5540781a1682c62a75`，工具 `k v0.8.5 (runtime 05df1a2ae2ee)`
- [端到端程序](../tests/e2e.k) 通过。验证范围为混合后量子双签名（经典 Schnorr + ML-DSA 复合签名）：严格与逻辑要求经典与后量子两枚签名同时有效、上下文域分隔及算法标识匹配。
- [独立判据及枚举](model.k) 生成 32 个观察值，期望为真的有 2 个，为假的有 30 个。
- 输入边界为复合算法 ID (0=非法/1=MLDSA44-Ed25519/2=MLDSA65-P256/3=非法) x 经典签名状态 (0=篡改/1=有效) x 后量子签名状态 (0=篡改/1=有效) x 消息匹配 (0=篡改/1=一致) 共 32 组状态。
- 契约文件 SHA-256 为 `fcd2da0c8d14ae2beaf8372e1f84a22b1824917c1cc9237d62e6b539731708ea`。

## 结果

```text
states: 63 generated, 32 distinct, 0 left on queue, depth 2
actions (times enabled): Done=31 Evaluate=31
VERDICT: PASS
states: 65 generated, 33 distinct, 0 left on queue, depth 2
actions (times enabled): Done=32 Evaluate=32
VERDICT: PASS
```

TLC 穷举前 N−1 和全部 N 个观察值。每个编号由 K 测试程序的循环确定。每行包含编号、独立预期、实际判定与后置条件。模型校验判定相符且后置条件成立。检查对象是实际 K 代码在有限域内的结果表，不覆盖未枚举输入、真实并发交错、编译器正确性或外部服务行为。

## 反例

在临时副本把 `    let both_ok = cls_ok && pqc_ok;` 改为 `    let both_ok = cls_ok || pqc_ok;` 后，第 11 号观察值出现反例。预期 0，实际 1，后置条件 0。模型中反转 Observed 判断也触发 ContractHolds 违规。原始源码未被更改。

## 复核

运行 `k run tests/e2e.k` 和 `k run verification/model.k`。正式复核使用 kense 主仓库的 [验证脚本](https://github.com/kense-labs/kense/blob/main/ecosystem/verify.py) 和 dmoka/skills 的 model-check-design 工具。
