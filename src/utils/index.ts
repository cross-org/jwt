/**
 * JWS algorithm names for the supported ECDSA curves (RFC 7518 section 3.4).
 * Note that P-521 maps to ES512, as the algorithm is named after its hash.
 */
const ecdsaAlgorithms: Record<string, string> = {
    "P-256": "ES256",
    "P-384": "ES384",
    "P-521": "ES512",
};

/**
 * Detects the algorithm used by a provided CryptoKey object.
 *
 * @param {CryptoKey} key - The key to analyze.
 * @returns {string | null} The detected algorithm name (e.g., "HS256", "ES384", "RS256") or null if unsupported.
 */
export function detectAlgorithm(key: CryptoKey): string | null {
    if (typeof key === "object" && key !== null) {
        const algorithm = key.algorithm;
        if (algorithm.name === "HMAC") {
            return `HS${(algorithm as HmacKeyAlgorithm).hash.name.replace("SHA-", "")}`;
        } else if (algorithm.name === "RSASSA-PKCS1-v1_5") {
            return `RS${(algorithm as RsaHashedKeyAlgorithm).hash.name.replace("SHA-", "")}`;
        } else if (algorithm.name === "RSA-PSS") {
            return `PS${(algorithm as RsaHashedKeyAlgorithm).hash.name.replace("SHA-", "")}`;
        } else if (algorithm.name === "ECDSA") {
            return ecdsaAlgorithms[(algorithm as EcKeyAlgorithm).namedCurve] ?? null;
        } else if (algorithm.name === "Ed25519") {
            return "EdDSA";
        } else if (isMLDSA(algorithm.name)) {
            return algorithm.name;
        }
    }

    return null;
}

/**
 * ML-DSA parameter sets (FIPS 204). The JOSE algorithm names equal the WebCrypto algorithm names (RFC 9964).
 */
export const mldsaAlgorithms: readonly string[] = Object.freeze(["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]);

/**
 * Checks whether an algorithm name is one of the ML-DSA parameter sets.
 *
 * @param {string} name - The algorithm name.
 * @returns {boolean} True for "ML-DSA-44", "ML-DSA-65" and "ML-DSA-87".
 */
export function isMLDSA(name: unknown): boolean {
    return typeof name === "string" && mldsaAlgorithms.includes(name);
}
