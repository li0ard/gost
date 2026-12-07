import type { AffinePoint, ECDSASignatureCons, WeierstrassPoint, WeierstrassPointCons } from "@noble/curves/abstract/weierstrass.js";
import type { CHash, Hash } from "@noble/hashes/utils.js";
import type { GostCurveParameters } from "./gost3410/index.js";
import type { _HMAC } from "@noble/hashes/hmac.js";
import type { HmacFn, FHash } from "@noble/curves/utils.js";

/** Cipher core */
export type Cipher = {
    /** Block size */
    readonly blockSize: number;
    /** Key size */
    readonly keySize: number;
    /** Encrypt block */
    encrypt(plaintext: Uint8Array): Uint8Array<ArrayBuffer>;
    /** Decrypt block */
    decrypt(ciphertext: Uint8Array): Uint8Array<ArrayBuffer>;
}

/** Cipher constructor */
export type CipherCtor = new (key: Uint8Array) => Cipher;

/** Block mode for {@link Cipher} */
export type BlockMode = {
    /** Encrypt plaintext */
    encrypt: (plaintext: Uint8Array) => Uint8Array<ArrayBuffer>;
    /** Decrypt ciphertext */
    decrypt: (ciphertext: Uint8Array) => Uint8Array<ArrayBuffer>;
}

/** Stream-like mode for {@link Cipher} */
export type StreamMode = {
    /** Proceed message */
    crypt: FHash;
}

/** MAC mode for {@link Cipher} */
export type MACMode = {
    /** Compute MAC */
    compute: FHash;
}

/** AEAD mode for {@link Cipher} */
export type AEADMode = {
    /** Seal plaintext and AAD */
    seal: (plaintext: Uint8Array, aad?: Uint8Array) => Uint8Array<ArrayBuffer>;
    /** Open ciphertext and AAD */
    open: (ciphertext: Uint8Array, aad?: Uint8Array) => Uint8Array<ArrayBuffer>;
}

/** Key wrapping mode for {@link Cipher} */
export type WrapMode = {
    /** Wrap encryption key */
    wrap: (key: Uint8Array) => Uint8Array<ArrayBuffer>;
    /** Unwrap encryption key */
    unwrap: (wrapped: Uint8Array) => Uint8Array<ArrayBuffer>;
}

/** Key wrapping mode (KWP) for Magma */
export type WrapModeMagma = {
    /** Wrap encryption key */
    wrap: (ukm: Uint8Array, cek: Uint8Array) => Uint8Array<ArrayBuffer>;
    /** Unwrap encryption key */
    unwrap: (wrapped: Uint8Array) => Uint8Array<ArrayBuffer>;
}

/** Keypair generator */
export type Keygen = (seed?: Uint8Array) => {
    secretKey: Uint8Array<ArrayBuffer>;
    publicKey: Uint8Array<ArrayBuffer>;
}

/** Signature serialization format: `R ‖ S` or `recovery ‖ R ‖ S` */
export type SignatureFormat = "compact" | "recovered";

/** 
 * - `extraEntropy` - Creates signatures with increased security (Adding randomness to deterministic generator)
 * - `format` - Signature format (default: 'compact')
 * - `rand` - Specify custom ephemeral key **(DO NOT USE IN PRODUCTION)**
 */
export type SignOpts = {
    rand?: Uint8Array;
    extraEntropy?: boolean;
    format?: SignatureFormat;
}

export type VerifyOpts = {
    /** Signature encoding to accept */
    format?: SignatureFormat;
}

/** GOST R 34.10 signer */
export type ECDSA = {
    /**
     * Computes public key for a secret key. Checks for validity of the secret key.
     */
    getPublicKey: (secretKey: Uint8Array) => Uint8Array<ArrayBuffer>;
    /**
     * Signs a message hash with a secret key.
     * 
     * ```
     * sign(d, m) where
     *   e = m mod n (if e=0, let e=1)
     *   k = streebog_hmac_drbg(d, m)
     *   (x, y) = G × k
     *   r = x mod n
     *   s = (r ⋅ d + k ⋅ e) mod n
     * ```
     */
    sign: (secretKey: Uint8Array, digest: Uint8Array, opts?: SignOpts) => Uint8Array<ArrayBuffer>;
    /**
     * Verifies a signature against message hash and public key.
     * 
     * ```
     * verify(P, m, r, s) where
     *   e = m mod n (if e=0, let e=1)
     *   v = e^-1 mod n
     *   z1 = s ⋅ v mod n
     *   z2 = -r ⋅ v mod n
     *   R = (z1 × G + z2 × P).x mod n
     *   R == r
     * ```
     */
    verify: (publicKey: Uint8Array, digest: Uint8Array, signature: Uint8Array, opts?: VerifyOpts) => boolean;
    /** Keypair generator */
    keygen: Keygen;
    /**
     * Key agreement function (ECDH)
     * 
     * Computes hashed shared point from secret key A and public key B.
     * @param hash Hash function to use (GOST R 34.11-94, Streebog-256, Streebog-512)
     * @param ukm User keying material (aka salt, VKO-factor)
     */
    getSharedSecret: (hash: CHash, secretKeyA: Uint8Array, publicKeyB: Uint8Array, ukm: Uint8Array) => Uint8Array<ArrayBuffer>;
    /** Constructor and metadata helpers for Weierstrass points */
    Point: WeierstrassPointCons<bigint>;
    /** Recovers public key from a `recovered` signature (`recovery ‖ R ‖ S`) and message hash */
    recoverPublicKey: (signature: Uint8Array, digest: Uint8Array) => Uint8Array<ArrayBuffer>;
    /** Signature class */
    Signature: ECDSASignatureCons;
    /** Utils */
    utils: {
        /** Convert point from Twisted Edwards to Weierstrass (if supported) */
        uv2xy: (point: AffinePoint<bigint>) => AffinePoint<bigint>;
        /** Convert point from Weierstrass to Twisted Edwards (if supported) */
        xy2uv: (point: AffinePoint<bigint>) => AffinePoint<bigint>;
        /** Swap `x` and `y` in uncompressed point bytes (or `r` and `s` in signature) */
        swapHalves: (point: Uint8Array) => Uint8Array<ArrayBuffer>;
        /** Swap byte order in point coordinates */
        reverseCoords: (point: Uint8Array) => Uint8Array<ArrayBuffer>;
        /** Curve parameters passed to `gost3410` constructor */
        parameters: GostCurveParameters;
        /**
         * Deserialize point
         * 
         * If there's uncompressed point without prefix -> add prefix and deserialize
         * Otherwise deserialize as usual
         */
        deserializePoint: (point: Uint8Array) => WeierstrassPoint<bigint>;
    }
}

/** Callable HMAC function type */
export type CHmac<T extends Hash<T> = Hash<any>> = {
    readonly outputLen: number;
    readonly blockLen: number;
    readonly canXOF: boolean;
    create(key: Uint8Array): _HMAC<T>;
} & HmacFn;