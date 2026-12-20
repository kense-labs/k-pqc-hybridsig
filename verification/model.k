import std;
import pqc_hybridsig from "..";

fn law(index: i64, expected: bool, actual: bool, post: bool) {
    print(index, " ", if expected { 1 } else { 0 }, " ", if actual { 1 } else { 0 }, " ", if post { 1 } else { 0 });
}

fn main() {
    var idx: i64 = 0;
    for alg in 0..4 {
        let valid_alg = alg == 1 || alg == 2;
        for cls_good in 0..2 {
            for pqc_good in 0..2 {
                for msg_good in 0..2 {
                    var sig = pqc_hybridsig::hybrid_sign(if valid_alg { alg } else { 1 }, 511 + idx, 19 + alg, 700 + idx);
                    if !valid_alg { sig.alg_id = alg; }
                    if cls_good == 0 { sig.cls_s += 3; }
                    if pqc_good == 0 { sig.pqc_z += 5; }
                    let vmsg = if msg_good == 1 { 700 + idx } else { 701 + idx };
                    let res = pqc_hybridsig::hybrid_verify(sig, vmsg);
                    let exp = valid_alg && cls_good == 1 && pqc_good == 1 && msg_good == 1;
                    let post = if exp {
                        res.rc == 0 && res.classical_ok && res.pqc_ok
                    } else if !valid_alg {
                        res.rc == 1 && !res.classical_ok && !res.pqc_ok
                    } else {
                        res.rc == 2 && !(res.classical_ok && res.pqc_ok)
                    };
                    law(idx, exp, res.ok, post);
                    idx += 1;
                }
            }
        }
    }
}
