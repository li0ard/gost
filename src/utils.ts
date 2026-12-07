import { abytes, anumber } from "@noble/hashes/utils.js";

export const _2_32 = Math.pow(2, 32),
    _0 = /* @__PURE__ */ Uint8Array.of(0),
    _NULL = /* @__PURE__ */ Uint8Array.of();

export const xorBytes = (a: Uint8Array, b: Uint8Array): Uint8Array<ArrayBuffer> => {
    const mlen = Math.min(a.length, b.length),
        result = new Uint8Array(mlen);
    for(let i = 0; i < mlen; i++) result[i] = a[i] ^ b[i];

    return result;
}

export const xorBytesInPlace = (dst: Uint8Array, src: Uint8Array, off = 0) => {
    if (off + dst.length > src.length) throw new Error("src is too short");
    for(let i = 0; i < dst.length; i++) dst[i] ^= src[off + i];
}

const atitle = (title: string): string => title ? `"${title}" ` : '';

export const abytesAligned = (
    value: Uint8Array,
    blockSize: number,
    title: string = ""
): Uint8Array<ArrayBuffer> => {
    abytes(value);
    anumber(blockSize);
    if (value.length !== 0 && value.length % blockSize === 0) return value as Uint8Array<ArrayBuffer>;
    
    const ofLen = ` of length aligned to ${blockSize}`,
        got = `length=${value.length}`,
        message = atitle(title) + 'expected Uint8Array' + ofLen + ', got ' + got;
    throw new RangeError(message);
}

export const reverseBytes = (
    b: Uint8Array,
    from?: number,
    to?: number
): Uint8Array<ArrayBuffer> => b.slice(from, to).reverse();

export const splitBlocks = (data: Uint8Array, blockSize: number): Uint8Array<ArrayBuffer>[] => {
    const blocks = [];
    for (let i = 0; i < data.length; i += blockSize) blocks.push(data.subarray(i, i + blockSize));
    return blocks as Uint8Array<ArrayBuffer>[];
}

export const filled = (len: number, v: number) => new Uint8Array(len).fill(v);