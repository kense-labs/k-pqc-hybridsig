import std;
import pqc_hybridsig from "..";

fn main() {
    // 01. Valid composite signature (both classical and PQC verify)
    let sig = pqc_hybridsig::hybrid_sign(1, 1337, 42, 9001);
    let ok = pqc_hybridsig::hybrid_verify(sig, 9001);
    assert(ok.ok && ok.rc == 0 && ok.classical_ok && ok.pqc_ok);

    // 02. Tampering EITHER classical OR PQC signature fails composite verification
    var bad_cls = sig;
    bad_cls.cls_s += 1;
    let r_cls = pqc_hybridsig::hybrid_verify(bad_cls, 9001);
    assert(!r_cls.ok && r_cls.rc == 2 && !r_cls.classical_ok && r_cls.pqc_ok);
    assert(pqc_hybridsig::hybridsig_diagnostic(r_cls.rc) == "composite signature rejected: both classical and PQC signatures must verify");

    var bad_pqc = sig;
    bad_pqc.pqc_z += 1;
    let r_pqc = pqc_hybridsig::hybrid_verify(bad_pqc, 9001);
    assert(!r_pqc.ok && r_pqc.rc == 2 && r_pqc.classical_ok && !r_pqc.pqc_ok);

    // 03. Tampered message and invalid algorithm ID rejected
    let r_msg = pqc_hybridsig::hybrid_verify(sig, 9002);
    assert(!r_msg.ok && r_msg.rc == 2);
    var bad_alg = sig;
    bad_alg.alg_id = 9;
    let r_alg = pqc_hybridsig::hybrid_verify(bad_alg, 9001);
    assert(!r_alg.ok && r_alg.rc == 1);

    var zero_pk = sig;
    zero_pk.cls_pk = 0;
    let r_zpk = pqc_hybridsig::hybrid_verify(zero_pk, 9001);
    assert(!r_zpk.ok && r_zpk.rc == 2 && !r_zpk.classical_ok);
    var zero_c = sig;
    zero_c.pqc_c = 0;
    let r_zc = pqc_hybridsig::hybrid_verify(zero_c, 9001);
    assert(!r_zc.ok && r_zc.rc == 2 && !r_zc.pqc_ok);
    assert(pqc_hybridsig::hybridsig_diagnostic(99) == "unknown hybridsig error");
    print("E2E OK");
}
