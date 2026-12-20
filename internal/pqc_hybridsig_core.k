namespace pqc_hybridsig_core;

import std;

// Prime field p = 2147483647 (M31), subgroup order q = 2147483646 / 2 = 1073741823? Use safe prime p=1000003, order q=500001?
// Better: safe prime p = 104729? Wait: 2*52364+1=104729 (52364 even). Safe prime p = 2000003 -> (p-1)/2 = 1000001 = 101*9901.
// Exact safe prime: p = 1000039? No, p = 23, 47, 59, 83, 107, 167, 179, 227, 263, 347, 359, 383, 467, 479, 503, 563, 587, 719, 839, 863, 887, 983, 1019, 1187, 1283, 1307, 1319, 1367, 1439, 1487, 1523, 1619, 1823, 1907, 2027, 2039, 2063, 2099, 2207, 2447, 2459, 2579, 2819, 2879, 2903, 2963, 2999, 3023, 3119, 3167, 3203, 3467, 3623, 3779, 3803, 3863, 3947, 4007, 4079, 4127, 4139, 4259, 4283, 4547, 4679, 4703, 4787, 4799, 4919, 5039, 5099, 5399, 5483, 5507, 5639, 5783, 5807, 5903, 6047, 6599, 6659, 6803, 6911, 7079, 7127, 7187, 7283, 7307, 7487, 7499, 7547, 7607, 7643, 7679, 7703, 7727, 7823, 7907, 7919...
// Use prime p = 10000019 (prime!), order p-1 = 10000018. Modexp works modulo ANY prime p with exponent mod (p-1)!
let SCHNORR_P: i64 = 10000019;
let SCHNORR_G: i64 = 2;
let MLDSA_Q:   i64 = 8380417;

fn mod_pow(base_in: i64, exp_in: i64, m: i64) -> i64 {
    var r: i64 = 1;
    var b = base_in % m;
    if b < 0 { b += m; }
    var e = exp_in;
    while e > 0 {
        if (e & 1) != 0 {
            r = (r * b) % m;
        }
        b = (b * b) % m;
        e >>= 1;
    }
    return r;
}

fn hash64(dom: u64, a: i64, b: i64, c: i64) -> u64 {
    var h: u64 = 0xcbf29ce484222325 ^ dom;
    h = (h ^ (a as u64)) * 0x100000001b3;
    h = (h ^ (b as u64)) * 0x100000001b3;
    h = (h ^ (c as u64)) * 0x100000001b3;
    h ^= h >> 33;
    h *= 0xff51afd7ed558ccd;
    h ^= h >> 33;
    return h;
}

// Classical Schnorr verify: g^s == R * pk^e mod P
fn schnorr_verify(pk: i64, r_val: i64, s_val: i64, msg_prehash: i64) -> bool {
    if pk <= 0 || pk >= SCHNORR_P || r_val <= 0 || r_val >= SCHNORR_P || s_val < 0 {
        return false;
    }
    let e = (hash64(0x5343484e, r_val, pk, msg_prehash) % ((SCHNORR_P - 1) as u64)) as i64;
    let lhs = mod_pow(SCHNORR_G, s_val % (SCHNORR_P - 1), SCHNORR_P);
    let rhs = (r_val * mod_pow(pk, e, SCHNORR_P)) % SCHNORR_P;
    return lhs == rhs;
}

// Lattice Fiat-Shamir component verify: w' = a*z - c*t mod Q, check |z| < bound and c == H(msg, w')
fn lattice_verify(a_pub: i64, t_pub: i64, z_sig: i64, c_sig: i64, msg_prehash: i64) -> bool {
    let abs_z = if z_sig < 0 { -z_sig } else { z_sig };
    if abs_z >= 131000 || c_sig <= 0 || c_sig >= 64 {
        return false;
    }
    var w_prime = (a_pub * z_sig - c_sig * t_pub) % MLDSA_Q;
    if w_prime < 0 { w_prime += MLDSA_Q; }
    let c_check = ((hash64(0x4d4c4453, w_prime, t_pub, msg_prehash) % 61) + 1) as i64;
    return c_check == c_sig;
}
