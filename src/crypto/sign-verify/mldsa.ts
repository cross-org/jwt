//mldsa.ts
import { decodeBase64Url, encodeBase64Url, textEncode } from "../../utils/encoding.ts";

/**
 * Signs data using ML-DSA (FIPS 204, RFC 9964) with an ML-DSA-44, ML-DSA-65 or ML-DSA-87 private key.
 * JOSE uses the pure ML-DSA variant with an empty context string, which is the WebCrypto default.
 *
 * @param {CryptoKey} key - The ML-DSA private key.
 * @param {string} data - The data to sign.
 * @returns {Promise<string>} A promise resolving to the base64url-encoded signature.
 */
export async function signWithMLDSA(key: CryptoKey, data: string) {
    const signature = await crypto.subtle.sign({ name: key.algorithm.name }, key, textEncode(data) as BufferSource);
    return encodeBase64Url(new Uint8Array(signature));
}

/**
 * Verifies an ML-DSA signature (FIPS 204, RFC 9964).
 *
 * @param {CryptoKey} key - The ML-DSA public key.
 * @param {string} data - The original data.
 * @param {string} signature - The base64url-encoded signature to verify.
 * @returns {Promise<boolean>} A promise resolving to `true` if the signature is valid, `false` otherwise.
 */
export async function verifyWithMLDSA(key: CryptoKey, data: string, signature: string) {
    return await crypto.subtle.verify(
        { name: key.algorithm.name },
        key,
        decodeBase64Url(signature),
        textEncode(data) as BufferSource,
    );
}
