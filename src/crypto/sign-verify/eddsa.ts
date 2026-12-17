//eddsa.ts
import { decodeBase64Url, encodeBase64Url, textEncode } from "../../utils/encoding.ts";

/**
 * Signs data using EdDSA with an Ed25519 private key (RFC 8037).
 *
 * @param {CryptoKey} key - The Ed25519 private key.
 * @param {string} data - The data to sign.
 * @returns {Promise<string>} A promise resolving to the base64url-encoded signature.
 */
export async function signWithEdDSA(key: CryptoKey, data: string) {
    const signature = await crypto.subtle.sign({ name: "Ed25519" }, key, textEncode(data) as BufferSource);
    return encodeBase64Url(new Uint8Array(signature));
}

/**
 * Verifies an EdDSA signature using an Ed25519 public key (RFC 8037).
 *
 * @param {CryptoKey} key - The Ed25519 public key.
 * @param {string} data - The original data.
 * @param {string} signature - The base64url-encoded signature to verify.
 * @returns {Promise<boolean>} A promise resolving to `true` if the signature is valid, `false` otherwise.
 */
export async function verifyWithEdDSA(key: CryptoKey, data: string, signature: string) {
    return await crypto.subtle.verify(
        { name: "Ed25519" },
        key,
        decodeBase64Url(signature),
        textEncode(data) as BufferSource,
    );
}
