namespace pqc_hybridsig;

import std;
import .internal.pqc_hybridsig_core;

struct CompositeSig {
    alg_id: i64 = 0,
    cls_pk: i64 = 0,
    cls_r:  i64 = 0,
    cls_s:  i64 = 0,
    pqc_a:  i64 = 0,
    pqc_t:  i64 = 0,
    pqc_z:  i64 = 0,
    pqc_c:  i64 = 0,
}

struct HybridSigResult {
    ok:           bool = false,
    rc:           i64  = 0,
    classical_ok: bool = false,
    pqc_ok:       bool = false,
}

fn hybridsig_diagnostic(rc: i64) -> const u8[:] {
    if rc == 0 { return "ok"; }
    if rc == 1 { return "unsupported composite signature algorithm ID"; }
    if rc == 2 { return "composite signature rejected: both classical and PQC signatures must verify"; }
    return "unknown hybridsig error";
}

// Sign both classical Schnorr and lattice PQC components over domain-separated prehash
fn hybrid_sign(alg_id: i64, sk_cls: i64, sk_pqc: i64, msg_id: i64) -> CompositeSig {
    let prehash = (pqc_hybridsig_core::hash64(0x434f4d50, alg_id, msg_id, 0x2026) % 1000000) as i64;
    // Classical Schnorr
    let pk_cls = pqc_hybridsig_core::mod_pow(pqc_hybridsig_core::SCHNORR_G, sk_cls % (pqc_hybridsig_core::SCHNORR_P - 1), pqc_hybridsig_core::SCHNORR_P);
    let k_nonce = ((pqc_hybridsig_core::hash64(0x4b4e4f4e, sk_cls, prehash, alg_id) % 500000) + 17) as i64;
    let r_val = pqc_hybridsig_core::mod_pow(pqc_hybridsig_core::SCHNORR_G, k_nonce, pqc_hybridsig_core::SCHNORR_P);
    let e_val = (pqc_hybridsig_core::hash64(0x5343484e, r_val, pk_cls, prehash) % ((pqc_hybridsig_core::SCHNORR_P - 1) as u64)) as i64;
    let s_val = (k_nonce + e_val * sk_cls) % (pqc_hybridsig_core::SCHNORR_P - 1);

    // Lattice PQC component
    let a_pub = ((pqc_hybridsig_core::hash64(0x414d4154, sk_pqc, alg_id, 1) % 50000) + 101) as i64;
    let t_pub = (a_pub * sk_pqc) % pqc_hybridsig_core::MLDSA_Q;
    let y_nonce = ((pqc_hybridsig_core::hash64(0x594e4f4e, sk_pqc, prehash, 2) % 40000) + 500) as i64;
    let w_val = (a_pub * y_nonce) % pqc_hybridsig_core::MLDSA_Q;
    let c_val = ((pqc_hybridsig_core::hash64(0x4d4c4453, w_val, t_pub, prehash) % 61) + 1) as i64;
    let z_val = y_nonce + c_val * sk_pqc;

    return CompositeSig {
        alg_id: alg_id,
        cls_pk: pk_cls,
        cls_r:  r_val,
        cls_s:  s_val,
        pqc_a:  a_pub,
        pqc_t:  t_pub,
        pqc_z:  z_val,
        pqc_c:  c_val,
    };
}

// Strict AND composite verification: requires BOTH classical AND PQC signatures valid
fn hybrid_verify(sig: CompositeSig, msg_id: i64) -> HybridSigResult {
    if sig.alg_id != 1 && sig.alg_id != 2 {
        return HybridSigResult { ok: false, rc: 1, classical_ok: false, pqc_ok: false };
    }
    let prehash = (pqc_hybridsig_core::hash64(0x434f4d50, sig.alg_id, msg_id, 0x2026) % 1000000) as i64;
    let cls_ok = pqc_hybridsig_core::schnorr_verify(sig.cls_pk, sig.cls_r, sig.cls_s, prehash);
    let pqc_ok = pqc_hybridsig_core::lattice_verify(sig.pqc_a, sig.pqc_t, sig.pqc_z, sig.pqc_c, prehash);
    let both_ok = cls_ok && pqc_ok;
    if !both_ok {
        return HybridSigResult { ok: false, rc: 2, classical_ok: cls_ok, pqc_ok: pqc_ok };
    }
    return HybridSigResult { ok: true, rc: 0, classical_ok: true, pqc_ok: true };
}
