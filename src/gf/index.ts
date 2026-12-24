import { bytesToNumberBE, numberToBytesBE } from "@noble/curves/utils.js";

const gf256Tables = /* @__PURE__ */ (() => {
    const exp = new Uint8Array(510),
        log = new Uint8Array(256);

    let x = 1;
    for (let i = 0; i < 255; i++) {
        exp[i] = x;
        log[x] = i;
        x <<= 1;
        if (x & 0x100) x ^= 0x1C3;
    }
    for (let i = 255; i < 510; i++) exp[i] = exp[i - 255];

    return { exp, log }
})();

const gf2m_multiply = (
    degree: bigint, poly: bigint,
    a: Uint8Array, b: Uint8Array
): Uint8Array<ArrayBuffer> => {
    let x = bytesToNumberBE(a), y = bytesToNumberBE(b), z = 0n;
    const max_bit = 1n << (degree - 1n);

    while (y > 0n) {
        if((y & 1n) === 1n) z ^= x;
        if((x & max_bit) > 0n) x = ((x ^ max_bit) << 1n) ^ poly;
        else x <<= 1n;
        y >>= 1n;
    }

    return numberToBytesBE(z, Number(degree / 8n));
}

export const gf64Multiply = (a: Uint8Array, b: Uint8Array): Uint8Array<ArrayBuffer> => gf2m_multiply(
    64n, 0x1Bn,
    a,b
);

export const gf128Multiply = (a: Uint8Array, b: Uint8Array): Uint8Array<ArrayBuffer> => gf2m_multiply(
    128n, 0x87n,
    a,b
);

export const gf256Multiply = (a: number, b: number) => (a === 0 || b === 0)
    ? 0
    : gf256Tables.exp[(gf256Tables.log[a] + gf256Tables.log[b]) % 255];