// jwk.ts
import { JWTAlgorithmMismatchError, JWTFormatError, JWTUnsupportedAlgorithmError } from "../errors/index.ts";
import { algorithmMapping } from "../types/options.ts";
import { detectAlgorithm, isMLDSA } from "../utils/index.ts";
import { isNotSupportedError } from "./keys.ts";
import { decodeBase64Url } from "../utils/encoding.ts";
import type { SupportedKeyAlgorithms, SupportedKeyPairAlgorithms } from "./keys.ts";

/**
 * A JSON Web Key (RFC 7517) as accepted and returned by this library.
 */
export interface JWK extends JsonWebKey {
    /** Key ID, used to select a key from a JWK set. */
    kid?: string;
    /** Intended use of the public key ("sig" for signatures). */
    use?: string;
    /** Allows other JWK members. */
    // deno-lint-ignore no-explicit-any
    [key: string]: any;
}

/**
 * Algorithms that can be used with a JWK.
 */
export type SupportedJWKAlgorithms = SupportedKeyPairAlgorithms | SupportedKeyAlgorithms;

/**
 * Minimum secret sizes for HMAC keys (RFC 7518 section 3.2).
 */
const hmacMinimumBytes: Record<string, number> = { HS256: 32, HS384: 48, HS512: 64 };

/**
 * Checks that a JWK's key type (and curve) matches the requested algorithm.
 */
function assertKeyTypeMatches(jwk: JWK, algorithm: SupportedJWKAlgorithms): void {
    const expected = isMLDSA(algorithm)
        ? { kty: "AKP" } // Algorithm Key Pair (RFC 9964), the parameter set is given by 'alg'
        : algorithm.startsWith("HS")
        ? { kty: "oct" }
        : algorithm.startsWith("RS") || algorithm.startsWith("PS")
        ? { kty: "RSA" }
        : algorithm.startsWith("ES")
        ? { kty: "EC", crv: (algorithmMapping[algorithm] as { namedCurve: string }).namedCurve }
        : { kty: "OKP", crv: "Ed25519" };

    if (jwk.kty !== expected.kty || ("crv" in expected && jwk.crv !== expected.crv)) {
        throw new JWTAlgorithmMismatchError(
            `JWK of type '${jwk.kty}${jwk.crv ? `/${jwk.crv}` : ""}' cannot be used with algorithm '${algorithm}'.`,
        );
    }
}

/**
 * Imports a JSON Web Key (RFC 7517) as a CryptoKey.
 *
 * The algorithm must be given, either as the `algorithm` argument or as the JWK's `alg` member; it is never
 * guessed from the key type. Private keys (and HMAC secrets) are imported for signing, public keys for
 * verification. Imported keys are not extractable.
 *
 * @param {JWK} jwk - The JSON Web Key.
 * @param {SupportedJWKAlgorithms} [algorithm] - The algorithm to use the key with. Defaults to the JWK's `alg`.
 * @returns {Promise<CryptoKey>} A promise resolving to the imported key.
 * @throws {JWTUnsupportedAlgorithmError} If no algorithm is given or it is not supported.
 * @throws {JWTAlgorithmMismatchError} If the algorithm does not match the JWK's `alg`, key type or curve.
 * @throws {JWTFormatError} If the JWK is malformed, not meant for signatures, or an HMAC secret is too short.
 */
export async function importJWK(jwk: JWK, algorithm?: SupportedJWKAlgorithms): Promise<CryptoKey> {
    if (typeof jwk !== "object" || jwk === null || Array.isArray(jwk)) {
        throw new JWTFormatError("Invalid JWK: expected an object.");
    }

    const alg = algorithm ?? jwk.alg;
    if (typeof alg !== "string" || alg === "none" || !Object.hasOwn(algorithmMapping, alg)) {
        throw new JWTUnsupportedAlgorithmError(
            alg === undefined
                ? "JWK import requires an algorithm (argument or 'alg' member)."
                : "Unsupported JWK algorithm.",
        );
    }
    if (jwk.alg !== undefined && jwk.alg !== alg) {
        throw new JWTAlgorithmMismatchError(`JWK 'alg' '${jwk.alg}' does not match the requested algorithm '${alg}'.`);
    }
    if (jwk.use !== undefined && jwk.use !== "sig") {
        throw new JWTFormatError(`JWK with 'use' '${jwk.use}' cannot be used for signatures.`);
    }

    const supportedAlg = alg as SupportedJWKAlgorithms;
    assertKeyTypeMatches(jwk, supportedAlg);

    let usages: KeyUsage[];
    if (jwk.kty === "oct") {
        let secret: Uint8Array;
        try {
            secret = decodeBase64Url(jwk.k ?? "");
        } catch (error) {
            throw new JWTFormatError("Invalid JWK: malformed 'k'.", { cause: error });
        }
        if (secret.byteLength < hmacMinimumBytes[supportedAlg]) {
            throw new JWTFormatError(
                `JWK secret for ${supportedAlg} should be at least ${hmacMinimumBytes[supportedAlg]} bytes long.`,
            );
        }
        usages = ["sign", "verify"];
    } else {
        // Private keys carry 'd' (RSA, EC, OKP) or 'priv' (AKP, RFC 9964).
        usages = jwk.d !== undefined || jwk.priv !== undefined ? ["sign"] : ["verify"];
    }

    // Only pass the members WebCrypto needs, with 'alg' set consistently.
    const { kid: _kid, use: _use, key_ops: _keyOps, ext: _ext, ...keyData } = jwk;
    const webCryptoJwk: JsonWebKey = { ...keyData };
    if (supportedAlg === "EdDSA" || supportedAlg.startsWith("ES")) {
        delete webCryptoJwk.alg;
    } else {
        webCryptoJwk.alg = supportedAlg;
    }

    try {
        return await crypto.subtle.importKey(
            "jwk",
            webCryptoJwk,
            { ...algorithmMapping[supportedAlg] },
            false,
            usages,
        );
    } catch (error) {
        if (isNotSupportedError(error)) {
            throw new JWTUnsupportedAlgorithmError(`${supportedAlg} is not supported by this runtime's WebCrypto.`, {
                cause: error,
            });
        }
        throw new JWTFormatError(`Failed to import JWK for algorithm ${supportedAlg}.`, { cause: error });
    }
}

/**
 * Exports a CryptoKey as a JSON Web Key (RFC 7517), including its `alg`.
 *
 * @param {CryptoKey} key - The key to export. It must be extractable.
 * @param {string} [kid] - Optional key ID to include in the JWK.
 * @returns {Promise<JWK>} A promise resolving to the JWK.
 * @throws {JWTUnsupportedAlgorithmError} If the key's algorithm is not supported.
 * @throws {JWTFormatError} If the key cannot be exported (e.g. it is not extractable).
 */
export async function exportJWK(key: CryptoKey, kid?: string): Promise<JWK> {
    const alg = detectAlgorithm(key);
    if (!alg || alg === "none" || !Object.hasOwn(algorithmMapping, alg)) {
        throw new JWTUnsupportedAlgorithmError("Unsupported key algorithm.");
    }

    let jwk: JsonWebKey;
    try {
        jwk = await crypto.subtle.exportKey("jwk", key);
    } catch (error) {
        throw new JWTFormatError("Key export failed. Is the key extractable?", { cause: error });
    }

    const { key_ops: _keyOps, ext: _ext, ...rest } = jwk;
    const result: JWK = { ...rest, alg };
    if (kid !== undefined) {
        result.kid = kid;
    }
    if (key.type !== "secret") {
        result.use = "sig";
    }
    return result;
}
