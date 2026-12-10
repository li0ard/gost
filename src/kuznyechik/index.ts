/**
 * {@link https://en.wikipedia.org/wiki/Kuznyechik | Kuznyechik}
 * is a 128 bit block cipher, standardized in 2015.
 * 
 * Encrypted in 10 rounds, 256-bit key. In every round (except the last):
 * 1. **X**, xor with round key
 * 2. **S-Box**, table substitution
 * 3. **L**, linear transform: 16 times multiplication by fixed vector in GF(2^8)
 * 
 * Last round only xors the key.
 * 
 * Check out
 * {@link https://datatracker.ietf.org/doc/html/rfc7801.html | GOST R 34.12-2015 (RFC 7801)}.
 * @module
 */
import { abytes, clean, copyBytes, swap32IfBE, u32, u8 } from "@noble/hashes/utils.js";
import { PI, L as L_ } from "./const.js";
import type { Cipher } from "../types.js";
import { gf256Multiply } from "../gf/index.js";

const L = (input: Uint8Array) => {
    let p = 0;
    for (let n = 0; n < 16; n++) {
        let c = 0;
        for (let k = 0; k < 16; k++)
            c ^= gf256Multiply(input[(p + k) & 15], L_[(k + 1) & 15]);
        p = (p + 15) & 15;
        input[p] = c;
    }
}

const LR = (input: Uint8Array) => {
    let p = 0;
    for (let n = 0; n < 16; n++) {
        let c = 0;
        for (let k = 0; k < 16; k++)
            c ^= gf256Multiply(input[(p + k) & 15], L_[k]);
        input[p] = c;
        p = (p + 1) & 15;
    }
}

const genTable = (sbox: Uint8Array, fn: (x: Uint8Array) => void) => {
    const table = new Uint32Array(16 * 256 * 4),
        basis = new Uint32Array(8 * 4),
        b = new Uint8Array(16),
        w = u32(b);
    for (let i = 0; i < 16; i++) {
        for (let bit = 0; bit < 8; bit++) {
            b.fill(0);
            b[i] = 1 << bit;
            fn(b);
            basis.set(w, bit << 2);
        }
        for (let v = 0; v < 256; v++) {
            const s = sbox[v],
                o = ((i << 8) | v) << 2;
            for (let bit = 0; bit < 8; bit++) {
                if (!((s >> bit) & 1)) continue;
                for (let k = 0; k < 4; k++)
                    table[o + k] ^= basis[(bit << 2) + k];
            }
        }
    }

    clean(basis, b);
    return swap32IfBE(table);
}

const C = /* @__PURE__ */ (() => {
    const c = new Uint8Array(32 * 16);
    for (let i = 1; i <= 32; i++) {
        const b = c.subarray((i - 1) * 16, i * 16);
        b[15] = i;
        L(b);
    }

    return swap32IfBE(u32(c));
})();

const T_ENC = /* @__PURE__ */ genTable(PI, L),
    PI_REV = /* @__PURE__ */ PI.map((_, j) => PI.indexOf(j)),
    T_DEC = /* @__PURE__ */ genTable(PI_REV, LR),
    T_LINV = /* @__PURE__ */ genTable(Uint8Array.from({ length: 256 }, (_, i) => i), LR);

const lookup = (table: Uint32Array, s: Uint32Array) => {
    let a = 0, b = 0, c = 0, d = 0;
    for (let i = 0; i < 16; i++) {
        const j = ((i << 8) | ((s[i >> 2] >>> ((i & 3) << 3)) & 0xff)) << 2;
        a ^= table[j]; b ^= table[j + 1];
        c ^= table[j + 2]; d ^= table[j + 3];
    }
    s[0] = a; s[1] = b;
    s[2] = c; s[3] = d;
}

const xor4 = (s: Uint32Array, k: Uint32Array, o = 0) => {
    s[0] ^= k[o]; s[1] ^= k[o + 1];
    s[2] ^= k[o + 2]; s[3] ^= k[o + 3];
}

/** Kuznyechik cipher */
export class Kuznyechik implements Cipher {
    readonly keySize = 32;
    readonly blockSize = 16;

    private rk = new Uint32Array(40);
    private rkInv = new Uint32Array(40);
    private k0: Uint8Array;

    /**
     * Kuznyechik cipher
     * @param key - encryption key
     */
    constructor(key: Uint8Array) {
        abytes(key, this.keySize, "key");
        u8(this.rk).set(key);
        swap32IfBE(this.rk.subarray(0, 8));
        this.k0 = key.slice(0, 16);

        let a = this.rk.slice(0, 4),
            b = this.rk.slice(4, 8),
            t = new Uint32Array(4);
        for (let i = 0; i < 4; i++) {
            for (let j = 0; j < 8; j++) {
                const o = (i * 8 + j) * 4;
                t[0] = a[0] ^ C[o]; t[1] = a[1] ^ C[o + 1];
                t[2] = a[2] ^ C[o + 2]; t[3] = a[3] ^ C[o + 3];
                lookup(T_ENC, t);
                xor4(t, b);
                const old = b; b = a;
                a = t; t = old;
            }
            this.rk.set(a, 8 + 8 * i);
            this.rk.set(b, 12 + 8 * i);
        }

        for (let r = 1; r <= 8; r++) {
            t.set(this.rk.subarray(r * 4, r * 4 + 4));
            lookup(T_LINV, t);
            this.rkInv.set(t, r * 4);
        }

        clean(a, b, t);
    }

    encrypt(plaintext: Uint8Array): Uint8Array<ArrayBuffer> {
        abytes(plaintext, this.blockSize, "plaintext");
        const out = copyBytes(plaintext),
            s = swap32IfBE(u32(out));
        for (let r = 0; r < 9; r++) {
            xor4(s, this.rk, r * 4);
            lookup(T_ENC, s);
        }
        xor4(s, this.rk, 36);
        swap32IfBE(s);

        return out;
    }

    decrypt(ciphertext: Uint8Array): Uint8Array<ArrayBuffer> {
        abytes(ciphertext, this.blockSize, "ciphertext");
        const out = copyBytes(ciphertext),
            s = swap32IfBE(u32(out));
        xor4(s, this.rk, 36);
        lookup(T_LINV, s);
        for (let r = 8; r >= 1; r--) {
            lookup(T_DEC, s);
            xor4(s, this.rkInv, r * 4);
        }
        swap32IfBE(s);
        for (let i = 0; i < 16; i++) out[i] = PI_REV[out[i]] ^ this.k0[i];

        return out;
    }
}