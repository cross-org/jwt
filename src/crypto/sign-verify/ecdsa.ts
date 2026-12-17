//ecdsa.ts
import { decodeBase64Url, encodeBase64Url, textEncode } from "../../utils/encoding.ts";

/**
 * Hash function for each supported curve (RFC 7518 section 3.4).
 */
const curveHashes: Record<string, string> = {
    "P-256": "SHA-256",
    "P-384": "SHA-384",
    "P-521": "SHA-512",
};

/**
 * Returns the hash to use with an ECDSA key, based on its curve.
 *
 * @param {CryptoKey} key - The ECDSA key.
 * @returns {string} The hash name.
 * @throws {Error} If the curve is not supported.
 */
function hashForKey(key: CryptoKey): string {
    const curve = (key.algorithm as EcKeyAlgorithm).namedCurve;
    const hash = curveHashes[curve];
    if (!hash) {
        throw new Error(`Unsupported ECDSA curve: ${curve}`);
    }
    return hash;
}

/**
 * Signs data using the ECDSA algorithm with a specified key.
 * Supports the P-256, P-384 and P-521 curves.
 *
 * @param {CryptoKey} key - The ECDSA private key to use for signing.
 * @param {string} data - The data to sign.
 * @returns {Promise<string>} A promise resolving to the base64url-encoded ECDSA signature.
 */
export async function signWithECDSA(key: CryptoKey, data: string) {
    const signature = await crypto.subtle.sign(
        { name: "ECDSA", hash: hashForKey(key) },
        key,
        textEncode(data) as BufferSource,
    );
    return encodeBase64Url(new Uint8Array(signature));
}

/**
 * Verifies an ECDSA signature using a specified key.
 * Supports the P-256, P-384 and P-521 curves.
 *
 * @param {CryptoKey} key - The ECDSA public key to use for verification.
 * @param {string} data -  The original data.
 * @param {string} signature - The base64url-encoded ECDSA signature to verify.
 * @returns {Promise<boolean>} A promise resolving to `true` if the signature is valid, `false` otherwise.
 */
export async function verifyWithECDSA(key: CryptoKey, data: string, signature: string) {
    return await crypto.subtle.verify(
        { name: "ECDSA", hash: hashForKey(key) },
        key,
        decodeBase64Url(signature),
        textEncode(data) as BufferSource,
    );
}
