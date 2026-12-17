//rsapss.ts
import { decodeBase64Url, encodeBase64Url, textEncode } from "../../utils/encoding.ts";
import type { JWTOptions } from "../../types/options.ts";

/**
 * Signs data using the RSA-PSS algorithm with a specified key.
 *
 * @param {CryptoKey} key - The RSA private key to use for signing.
 * @param {string} data - The data to sign.
 * @param {JWTOptions} [options] - Options for customizing the RSA-PSS signature (optional).
 * @param {number} [options.saltLength] - The salt length to use. Defaults to the hash output length (RFC 7518 3.5).
 * @returns {Promise<string>} A promise resolving to the base64url-encoded RSA-PSS signature.
 */
export async function signWithRSAPSS(key: CryptoKey, data: string, options?: JWTOptions) {
    const algorithm = {
        name: key.algorithm.name,
        saltLength: options?.saltLength ?? defaultSaltLength(key),
    };
    const signature = await crypto.subtle.sign(
        algorithm,
        key,
        textEncode(data) as BufferSource,
    );
    return encodeBase64Url(new Uint8Array(signature));
}

/**
 * Verifies an RSA-PSS signature using a specified key.
 *
 * @param {CryptoKey} key - The RSA public key to use for verification.
 * @param {string} data - The original data.
 * @param {string} signature - The base64url-encoded RSA-PSS signature to verify.
 * @param {JWTOptions} [options] - Options for customizing the RSA-PSS verification (optional).
 * @param {number} [options.saltLength] - The expected salt length. Defaults to the hash output length (RFC 7518 3.5).
 * @returns {Promise<boolean>} A promise resolving to `true` if the signature is valid, `false` otherwise.
 */
export async function verifyWithRSAPSS(key: CryptoKey, data: string, signature: string, options?: JWTOptions) {
    const algorithm = {
        name: key.algorithm.name,
        saltLength: options?.saltLength ?? defaultSaltLength(key),
    };
    const isValid = await crypto.subtle.verify(
        algorithm,
        key,
        decodeBase64Url(signature),
        textEncode(data) as BufferSource,
    );
    return isValid;
}

/**
 * Returns the RSA-PSS salt length required by RFC 7518 section 3.5: the size of the hash output in bytes
 * (32 for PS256, 48 for PS384 and 64 for PS512).
 *
 * @param {CryptoKey} key - The RSA-PSS key.
 * @returns {number} The salt length in bytes.
 */
export function defaultSaltLength(key: CryptoKey): number {
    const hash = (key.algorithm as RsaHashedKeyAlgorithm).hash.name;
    switch (hash) {
        case "SHA-384":
            return 48;
        case "SHA-512":
            return 64;
        default:
            return 32;
    }
}
