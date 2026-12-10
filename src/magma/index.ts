/**
 * {@link https://en.wikipedia.org/wiki/GOST_(block_cipher) | Magma}
 * is a 64 bit block cipher, standardized in 1989 (as GOST 28147-89) and revised in 2015 (as GOST R 34.12-2015)
 * 
 * Differences between revised and older version:
 * - Revised uses fixed S-Box (`TC26_GOST_28147_PARAM_Z`) and BE byte order
 * - Older version doesn't specify S-Boxes and uses LE byte order
 * 
 * Check out
 * {@link https://datatracker.ietf.org/doc/html/rfc8891.html | GOST R 34.12-2015 (RFC 8891)} and 
 * {@link https://datatracker.ietf.org/doc/html/rfc5830.html | GOST 28147-89 (RFC 5830)}
 * @module
 */
import { abool, abytes, createView } from "@noble/hashes/utils.js";
import { GOST_28147_89_CRYPTO_PRO_A_PARAM_SET, TC26_GOST_28147_PARAM_Z, magmaKeySequences } from "./const.js";
import type { Cipher } from "../types.js";

const nibble = (sbox: Uint8Array, r: number, i: number): number => {
    const b = sbox[(r << 3) + (i >> 1)];
    return (i & 1) === 0 ? (b >>> 4) : (b & 0x0f);
}

const genTable = (sbox: Uint8Array): Uint32Array<ArrayBuffer> => {
    const table = new Uint32Array(4 * 256);
    for (let k = 0; k < 4; k++) {
        for (let v = 0; v < 256; v++) {
            const x = ((nibble(sbox, 2 * k + 1, v >> 4) << 4) | nibble(sbox, 2 * k, v & 15)) << (8 * k);
            table[(k << 8) | v] = (x << 11) | (x >>> 21);
        }
    }
    return table;
}

const TABLES = /* @__PURE__ */ new WeakMap<Uint8Array, Uint32Array<ArrayBuffer>>();
const getTable = (sbox: Uint8Array): Uint32Array<ArrayBuffer> => {
    let t = TABLES.get(sbox);
    if (!t) TABLES.set(sbox, t = genTable(sbox));
    return t;
}

const G = (v: number, t: Uint32Array): number =>
    t[v & 0xff] ^ t[256 + ((v >>> 8) & 0xff)] ^
    t[512 + ((v >>> 16) & 0xff)] ^ t[768 + (v >>> 24)];

/** Magma cipher */
export class Magma implements Cipher {
    readonly keySize = 32;
    readonly blockSize = 8;

    private rk = new Uint32Array(8);

    /**
     * Magma cipher
     * 
     * @param key - encryption key
     * @param sbox - S-Box
     * @param isLegacy - whether to use older version instead of revised
     */
    constructor(
        key: Uint8Array,
        private sbox: Uint8Array = TC26_GOST_28147_PARAM_Z,
        public isLegacy: boolean = false
    ) {
        abytes(key, this.keySize, "key");
        abytes(sbox, 64, "sbox");
        abool(isLegacy, "isLegacy");

        const view = createView(key);
        for (let i = 0; i < 8; i++) this.rk[i] = view.getUint32(i * 4, isLegacy);
    }

    proceedBlock(block: Uint8Array, sequence: ArrayLike<number>): Uint8Array<ArrayBuffer> {
        abytes(block, this.blockSize, "block");

        const inView = createView(block),
            t = getTable(this.sbox);
        let a0 = inView.getUint32(this.isLegacy ? 4 : 0, this.isLegacy),
            a1 = inView.getUint32(this.isLegacy ? 0 : 4, this.isLegacy);
        for (let i = 0; i < sequence.length; i++) {
            const temp = a1;
            a1 = (a0 ^ G((a1 + this.rk[sequence[i]]) >>> 0, t)) >>> 0;
            a0 = temp;
        }

        const out = new Uint8Array(this.blockSize),
            outView = createView(out);
        if (this.isLegacy) {
            outView.setUint32(0, a0, true);
            outView.setUint32(4, a1, true);
        } else {
            outView.setUint32(0, a1);
            outView.setUint32(4, a0);
        }

        return out;
    }

    encrypt(plaintext: Uint8Array): Uint8Array<ArrayBuffer> {
        return this.proceedBlock(plaintext, magmaKeySequences.ENCRYPT);
    }

    decrypt(ciphertext: Uint8Array): Uint8Array<ArrayBuffer> {
        return this.proceedBlock(ciphertext, magmaKeySequences.DECRYPT);
    }
}

/** Shortcut for older version of Magma cipher */
export class MagmaLegacy extends Magma {
    /** Shortcut for older version of Magma cipher */
    constructor(
        key: Uint8Array,
        sbox: Uint8Array = GOST_28147_89_CRYPTO_PRO_A_PARAM_SET
    ) {
        super(key, sbox, true);
    }
}

export { magmaSboxes, magmaKeySequences } from "./const.js";