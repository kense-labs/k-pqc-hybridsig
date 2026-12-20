# k-pqc-hybridsig

K2009 · 混合后量子双签名 · **v0.1.1** · K `>=0.8.5` · [MIT](LICENSE) · [生态目录](https://github.com/kense-labs/kense/tree/main/ecosystem)

混合后量子双签名（经典 Schnorr + ML-DSA 复合签名）：严格与逻辑要求经典与后量子两枚签名同时有效、上下文域分隔及算法标识匹配。

## 架构与安装

根门面 [`pqc_hybridsig.k`](pqc_hybridsig.k) 暴露公开类型与 API，核心实现隔离在 [`internal/`](internal/) 目录。

在消费项目运行以下命令安装并锁定兼容版本，随后在源码中 `import pqc_hybridsig;`：

```sh
k add kense-labs/k-pqc-hybridsig --version "^0.1.1"
k lock
k audit
```

## 本地验证与版本演进

[实现](pqc_hybridsig.k) · [端到端测试](tests/e2e.k) · [形式化验证与反例](verification/README.md) · [变更日志](CHANGELOG.md)

```sh
k task ci
# 或分步执行：
k install --locked --offline
k test --locked --offline
k verify
k build --locked --offline
k publish --dry-run
```

验证域：复合算法 ID (0=非法/1=MLDSA44-Ed25519/2=MLDSA65-P256/3=非法) x 经典签名状态 (0=篡改/1=有效) x 后量子签名状态 (0=篡改/1=有效) x 消息匹配 (0=篡改/1=一致) 共 32 组状态。

[设计](DESIGN.md)、[接口草案](API.md)与[验收规划](ACCEPTANCE.md)保留立项约定；版本演进遵循 [SemVer 2.0.0](https://github.com/kense-labs/kense/blob/main/ecosystem/VERSIONING.md)。
