/**
 * Implementation of GOST R 34.10-2001 ([RFC 5832](https://datatracker.ietf.org/doc/html/rfc5832.html)) and GOST R 34.10-2012 ([RFC 7091](https://datatracker.ietf.org/doc/html/rfc7091.html))
 * signature scheme and key exchange (VKO)
 * 
 * Difference between GOST R 34.10-2001 and GOST R 34.10-2012 is key/digest/signature lengths
 * and curves OID's
 * 
 * **Signature not verified? Try to:**
 * - Reverse signature
 * - Swap signature halves (and reverse it too)
 * - Reverse digest
 * - Reverse/swap public key
 * 
 * Unfortunately, GOST doesn't unify serialization, this realization serialize as in standard (Big-Endian, public key - `X ‖ Y`, signature - `R ‖ S`)
 * 
 * API is close to `@noble/curves`
 * 
 * @module
 */
import { bytesToNumberBE, concatBytes, type TArg, type TRet, randomBytes, abytes, createHmacDrbg, hexToBytes, bytesToHex } from "@noble/curves/utils.js";
import {
    type GostCurveParameters, GOSTR3410_2012_256_TEST_PARAM_SET,
    GOSTR3410_2012_256_PARAM_SET_A, GOSTR3410_2012_256_PARAM_SET_B,
    GOSTR3410_2012_256_PARAM_SET_C, GOSTR3410_2012_256_PARAM_SET_D,
    GOSTR3410_2012_512_PARAM_SET_A, GOSTR3410_2012_512_PARAM_SET_B,
    GOSTR3410_2012_512_PARAM_SET_C, GOSTR3410_2012_512_TEST_PARAM_SET
} from "./const.js";
import { getMinHashLength, mapHashToField } from "@noble/curves/abstract/modular.js";
import { weierstrass, type ECDSASignature, type WeierstrassPoint } from "@noble/curves/abstract/weierstrass.js";
import { createKeygen, type AffinePoint } from "@noble/curves/abstract/curve.js";
import type { ECDSA, SignatureFormat, SignOpts, VerifyOpts } from "../types.js";
import { ahash, type CHash, type Hash } from "@noble/hashes/utils.js";
import { reverseBytes } from "../utils.js";
import { streebog256hmac, streebog512hmac } from "../hmac.js";

const swapHalves = (point: TArg<Uint8Array>): TRet<Uint8Array> => concatBytes(
    point.subarray(point.length / 2),
    point.subarray(0, point.length / 2)
);

const reverseCoords = (point: TArg<Uint8Array>): TRet<Uint8Array> => {
    if (point.length % 2 !== 0)
        throw new Error("Invalid point length");
    const half = point.length / 2;

    return concatBytes(
        reverseBytes(point, 0, half),
        reverseBytes(point, half)
    );
}

const _4 = /* @__PURE__ */ Uint8Array.of(4);

/** Creates GOST R 34.10-2012 signing interface */
export const gost3410 = (parameters: GostCurveParameters): ECDSA => {
    const Point = weierstrass(parameters), { Fp, Fn, BASE } = Point;
    const lengths = Object.freeze({
        secretKey: Fn.BYTES,
        publicKey: 1 + Fp.BYTES,
        publicKeyUncompressed: 1 + 2 * Fp.BYTES,
        publicKeyHasPrefix: true,
        signature: 2 * Fn.BYTES,
        seed: Math.max(getMinHashLength(Fn.ORDER), 16)
    });

    const bits2int = (bytes: TArg<Uint8Array>): bigint => {
        if (bytes.length > 8192) throw new Error('input is too large');
        const num = bytesToNumberBE(bytes);
        const delta = bytes.length * 8 - Fn.BITS;
        return delta > 0 ? num >> BigInt(delta) : num;
    }

    const drbg = createHmacDrbg<Signature>(
        Fn.BYTES,
        Fn.BYTES,
        Fn.BYTES === 32 ? streebog256hmac : streebog512hmac
    );

    // Bytes to field
    const b2f = (bytes: TArg<Uint8Array>) => Fn.create(bytesToNumberBE(bytes));
    const prepareHash = (digest: TArg<Uint8Array>): bigint => b2f(digest) || Fn.ONE;

    const hasLargeRecoveryLifts = Fn.ORDER * 2n + Fn.ONE < Fp.ORDER;

    const assertRecoverableCurve = () => {
        if (hasLargeRecoveryLifts)
            throw new Error('"recovered" signatures are not supported for curves with cofactor > 2');
    }

    const validateFormat = (format: string) => {
        if (format !== "compact" && format !== "recovered")
            throw new Error("Invalid signature format");
    }

    const validateRS = (title: string, num: bigint): bigint => {
        if (!Fn.isValidNot0(num)) throw new Error(`Invalid signature ${title}: out of range 1..n-1`);
        return num;
    }

    const getRecoveryBit = (x: bigint, y: bigint, r: bigint): number => {
        if (!Fp.isOdd) throw new Error("Field doesn't support isOdd");
        return (x === r ? 0 : 2) | Number(Fp.isOdd(y));
    }

    class Signature implements ECDSASignature {
        readonly r: bigint;
        readonly s: bigint;
        readonly recovery?: number;

        constructor(r: bigint, s: bigint, recovery?: number) {
            this.r = validateRS("r", r);
            this.s = validateRS("s", s);
            if (recovery != null) {
                assertRecoverableCurve();
                if (![0, 1, 2, 3].includes(recovery)) throw new Error("Invalid recovery id");
                this.recovery = recovery;
            }
            Object.freeze(this);
        }

        static fromBytes(bytes: TArg<Uint8Array>, format: SignatureFormat = "compact"): Signature {
            validateFormat(format);
            abytes(bytes, format === "compact" ? lengths.signature : lengths.signature + 1, "signature");
            let recid: number | undefined;
            if (format === "recovered") {
                recid = bytes[0];
                bytes = bytes.subarray(1);
            }

            return new Signature(
                Fn.fromBytes(bytes.subarray(0, Fn.BYTES)),
                Fn.fromBytes(bytes.subarray(Fn.BYTES)),
                recid
            );
        }

        static fromHex(hex: string, format?: SignatureFormat): Signature {
            return this.fromBytes(hexToBytes(hex), format);
        }

        addRecoveryBit(recovery: number): RecoveredSignature {
            return new Signature(this.r, this.s, recovery) as RecoveredSignature;
        }

        hasHighS(): boolean {
            const HALF = Fn.ORDER >> Fn.ONE;
            return this.s > HALF;
        }

        recoverPublicKey(digest: TArg<Uint8Array>): WeierstrassPoint<bigint> {
            abytes(digest, undefined, "digest");
            if (this.recovery == null) throw new Error("Invalid recovery id: must be present");

            const radj = this.recovery >= 2 ? this.r + Fn.ORDER : this.r;
            if (!Fp.isValid(radj)) throw new Error("Invalid recovery id: sig.r + n != R.x");
            const R = Point.fromBytes(concatBytes(
                Uint8Array.of((this.recovery & 1) === 0 ? 2 : 3),
                Fp.toBytes(radj)
            ));

            const ir = Fn.inv(this.r);
            const P = BASE.mulAddUnsafe(Fn.mul(this.s, ir), R, Fn.neg(Fn.mul(prepareHash(digest), ir)));
            if (P.is0()) throw new Error("Invalid recovery: point at infinity");
            P.assertValidity();

            return P;
        }

        toBytes(format: SignatureFormat = "compact"): TRet<Uint8Array> {
            validateFormat(format);
            const rs = concatBytes(Fn.toBytes(this.r), Fn.toBytes(this.s));
            if (format === "compact") return rs;
            assertRecoverableCurve();
            if (this.recovery == null) throw new Error("Invalid recovery id: must be present");

            return concatBytes(Uint8Array.of(this.recovery), rs);
        }
        
        toHex(format?: SignatureFormat): string {
            return bytesToHex(this.toBytes(format));
        }
    }
    type RecoveredSignature = Signature & { recovery: number };
    Object.freeze(Signature.prototype);
    Object.freeze(Signature);

    /**
     * Deserialize point
     * 
     * If there's uncompressed point without prefix -> add prefix and deserialize
     * Otherwise deserialize as usual
     */
    const deserializePoint = (point: TArg<Uint8Array>): WeierstrassPoint<bigint> => {
        if(point.length === 2 * Fp.BYTES) return Point.fromBytes(concatBytes(
            _4, point
        ));
        else return Point.fromBytes(point);
    }

    /**
     * Computes public key for a secret key. Checks for validity of the secret key.
     */
    const getPublicKey = (secretKey: TArg<Uint8Array>): TRet<Uint8Array> =>
        BASE.multiply(Fn.fromBytes(secretKey)).toBytes(false).subarray(1) as TRet<Uint8Array>;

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
    const sign = (secretKey: TArg<Uint8Array>, digest: TArg<Uint8Array>, opts?: SignOpts) => {
        abytes(secretKey, undefined, "secretKey");
        abytes(digest, undefined, "digest");
        const { rand, extraEntropy, format = "compact" } = opts ?? {};
        const d = Fn.fromBytes(secretKey);
        if(!Fn.isValidNot0(d)) throw new Error("Invalid private key");
        const e = prepareHash(digest);

        const k2sig = (k: bigint): Signature | undefined => {
            if (!Fn.isValidNot0(k)) return;
            const q = BASE.multiply(k);
            const r = Fn.create(q.x);
            if (r === Fn.ZERO) return;
            const s = Fn.add(Fn.mul(r, d), Fn.mul(k, e));
            if (s === Fn.ZERO) return;
            return new Signature(r, s, hasLargeRecoveryLifts ? undefined : getRecoveryBit(q.x, q.y, r));
        }

        let sig: Signature | undefined;
        if (rand) {
            sig = k2sig(b2f(rand));
            if (!sig) throw new Error("Invalid rand specified");
        } else sig = drbg(
            concatBytes(
                secretKey,
                Fn.toBytes(Fn.create(bits2int(digest))),
                ...(extraEntropy ? [randomBytes(Fn.BYTES)] : [])
            ),
            T => k2sig(bits2int(T))
        );

        return sig.toBytes(format);
    }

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
    const verify = (
        publicKey: TArg<Uint8Array>,
        digest: TArg<Uint8Array>,
        signature: TArg<Uint8Array>,
        opts?: VerifyOpts
    ) => {
        abytes(publicKey, undefined, "publicKey");
        abytes(digest, undefined, "digest");
        const format = opts?.format ?? "compact";
        validateFormat(format);
        if (format === "recovered") assertRecoverableCurve();

        try {
            const sig = Signature.fromBytes(signature, format);
            const v = Fn.inv(prepareHash(digest)),
                z1 = Fn.mul(sig.s, v),
                z2 = Fn.mul(Fn.neg(sig.r), v);

            const R = BASE.mulAddUnsafe(z1, deserializePoint(publicKey), z2);
            if (format === "recovered" && sig.recovery !== getRecoveryBit(R.x, R.y, sig.r))
                return false;

            return Fn.create(R.x) === sig.r;
        } catch { return false; }
    }

    /**
     * Key agreement function (ECDH)
     * 
     * Computes hashed shared point from secret key A and public key B.
     * @param hash Hash function to use (GOST R 34.11-94, Streebog-256, Streebog-512)
     * @param ukm User keying material (aka salt, VKO-factor)
     */
    const getSharedSecret = (
        hash: CHash<Hash<any>>,
        secretKeyA: TArg<Uint8Array>,
        publicKeyB: TArg<Uint8Array>,
        ukm: TArg<Uint8Array>
    ): TRet<Uint8Array> => {
        ahash(hash);
        abytes(secretKeyA, undefined, "secretKeyA");
        abytes(publicKeyB, undefined, "publicKeyB");
        abytes(ukm, undefined, "ukm");
        const key = deserializePoint(publicKeyB)
        .multiply(Fn.fromBytes(secretKeyA))
        .multiply(Fn.mul(parameters.h, bytesToNumberBE(ukm)));

        const kx = Fp.toBytes(key.x).reverse(),
            ky = Fp.toBytes(key.y).reverse();

        return hash.create().update(kx).update(ky).digest();
    }

    const keygen = createKeygen(
        (seed?: TArg<Uint8Array>) => mapHashToField(
            abytes(seed ?? randomBytes(lengths.seed), lengths.seed, 'seed'), 
            Fn.ORDER
        ),
        getPublicKey
    );

    const computeST = (): bigint[] => {
        if(!parameters.e || !parameters.d) throw new Error("No Twisted Edwards parameters");
        if(parameters.st && parameters.st.length !== 0) return parameters.st;

        return [
            Fp.div(Fp.sub(parameters.e, parameters.d), 4n), 
            Fp.div(Fp.add(parameters.e, parameters.d), 6n)
        ];
    }

    const uv2xy = (point: AffinePoint<bigint>): AffinePoint<bigint> => {
        const [s, t] = computeST();
        const s1v = Fp.mul(s, Fp.add(Fp.ONE, point.y)),
            _1v = Fp.sub(Fp.ONE, point.y);

        return {
            x: Fp.add(t, Fp.div(s1v, _1v)),
            y: Fp.div(s1v, Fp.mul(point.x, _1v))
        }
    }

    const xy2uv = (point: AffinePoint<bigint>): AffinePoint<bigint> => {
        const [s, t] = computeST();
        const xt = Fp.sub(point.x, t);

        return {
            x: Fp.div(xt, point.y),
            y: Fp.div(Fp.sub(xt, s), Fp.add(xt, s))
        }
    }

    const recoverPublicKey = (
        signature: TArg<Uint8Array>,
        digest: TArg<Uint8Array>
    ): TRet<Uint8Array> => Signature.fromBytes(signature, "recovered").recoverPublicKey(digest)
        .toBytes(false).subarray(1) as TRet<Uint8Array>;

    const utils = Object.freeze({ uv2xy, xy2uv, swapHalves, reverseCoords, parameters, deserializePoint });

    return Object.freeze({
        Point, Signature, getPublicKey, getSharedSecret,
        sign, verify, recoverPublicKey,
        keygen, lengths, utils
    });
}

export type { GostCurveParameters } from "./const.js";
/** GOST R 34.10-2001 test curve */
export const gost256Test = /* @__PURE__ */ gost3410(GOSTR3410_2012_256_TEST_PARAM_SET);
/** GOST R 34.10-2012 256 bit `A` curve */
export const gost256A = /* @__PURE__ */ gost3410(GOSTR3410_2012_256_PARAM_SET_A);
/** GOST R 34.10-2012 256 bit `B` curve (aka CryptoPro `A` and `X-A`) */
export const gost256B = /* @__PURE__ */ gost3410(GOSTR3410_2012_256_PARAM_SET_B);
/** GOST R 34.10-2012 256 bit `C` curve (aka CryptoPro `B`) */
export const gost256C = /* @__PURE__ */ gost3410(GOSTR3410_2012_256_PARAM_SET_C);
/** GOST R 34.10-2012 256 bit `D` curve (aka CryptoPro `C` and `X-B`) */
export const gost256D = /* @__PURE__ */ gost3410(GOSTR3410_2012_256_PARAM_SET_D);
/** GOST R 34.10-2012 512 bit test curve */
export const gost512Test = /* @__PURE__ */ gost3410(GOSTR3410_2012_512_TEST_PARAM_SET);
/** GOST R 34.10-2012 512 bit `A` curve */
export const gost512A = /* @__PURE__ */ gost3410(GOSTR3410_2012_512_PARAM_SET_A);
/** GOST R 34.10-2012 512 bit `B` curve */
export const gost512B = /* @__PURE__ */ gost3410(GOSTR3410_2012_512_PARAM_SET_B);
/** GOST R 34.10-2012 512 bit `C` curve */
export const gost512C = /* @__PURE__ */ gost3410(GOSTR3410_2012_512_PARAM_SET_C);

/** Standard curves */
export const CURVES = {
    gost256Test,
    gost256A, gost256B, gost256C, gost256D,
    gost512Test, gost512A, gost512B, gost512C
}