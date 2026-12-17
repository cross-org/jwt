// sign.ts
import { simpleMerge } from "@cross/deepmerge";
import {
    JWTAmbiguousClaimError,
    JWTFormatError,
    JWTRequiredClaimMissingError,
    JWTUnsupportedAlgorithmError,
    JWTValidationError,
} from "../errors/index.ts";
import { assertNumericDateClaims, isJSONObject, now } from "../utils/claims.ts";
import { defaultOptions } from "../types/options.ts";
import type { JWTOptions } from "../types/options.ts";
import { encodeBase64Url, textEncode } from "../utils/encoding.ts";
import { processKey } from "./key.ts";

import { signWithRSA } from "../crypto/sign-verify/rsa.ts";
import { signWithHMAC } from "../crypto/sign-verify/hmac.ts";
import { signWithECDSA } from "../crypto/sign-verify/ecdsa.ts";
import { signWithRSAPSS } from "../crypto/sign-verify/rsapss.ts";

import type { JOSEHeader, JWTPayload } from "../types/claims.ts";

/**
 * Parses a duration string like "1d", "2h", "30m", or "15s" and returns the equivalent time in seconds.
 *
 * @param {string} durationStr - The duration string to parse.
 * @returns {number} The duration in seconds.
 * @throws {JWTFormatError} If the duration string is invalid.
 */
function parseDuration(durationStr: string): number {
    const match = typeof durationStr === "string" ? durationStr.match(/^(\d+)([dhms])$/) : null;
    if (!match) {
        throw new JWTFormatError(`Invalid duration format: ${durationStr}`);
    }

    const amount = parseInt(match[1], 10);
    const unit = match[2];

    switch (unit) {
        case "d":
            return amount * 24 * 60 * 60;
        case "h":
            return amount * 60 * 60;
        case "m":
            return amount * 60;
        case "s":
            return amount;
    }
    // This line should never be reached due to the regex and switch cases
    throw new JWTFormatError("Unexpected error in duration parsing");
}

/**
 * Creates a JWT with the given key and payload.
 *
 * @param {JWTPayload} payload - The payload to be included in the JWT payload.
 * @param {string} key -  The string to generate an HMAC key from.
 * @param {JWTOptions} options - Options to customize JWT creation behavior.
 * @returns {Promise<string>} A promise resolving to the encoded JWT string.
 */
export async function signJWT(payload: JWTPayload, key: string, options?: JWTOptions): Promise<string>;

/**
 * Creates a JWT with the given key and payload.
 *
 * @param {JWTPayload} payload - The payload to be included in the JWT payload.
 * @param {CryptoKey} key -  The HMAC key or RSA private key for signing.
 * @param {JWTOptions} options - Options to customize JWT creation behavior.
 * @returns {Promise<string>} A promise resolving to the encoded JWT string.
 */
export async function signJWT(payload: JWTPayload, key: CryptoKey, options?: JWTOptions): Promise<string>;

/**
 * Creates a JWT with given payload, without key security.
 * See: https://datatracker.ietf.org/doc/html/rfc7519#section-6
 *
 * @param {JWTPayload} payload - The payload to be included in the JWT payload.
 * @param {false} key -  False indicates an unsecured jwt.
 * @param {JWTOptions} options - Options to customize JWT creation behavior.
 * @returns {Promise<string>} A promise resolving to the encoded JWT string.
 */
export async function signJWT(payload: JWTPayload, key: false, options?: JWTOptions): Promise<string>;

/**
 * Creates a signed JWT.
 *
 * @param {JWTPayload} payload - The data to include in the JWT.
 * @param {CryptoKey | string} key - The HMAC key, RSA/ECDSA private key, or a string to generate a key from.
 * @param {JWTOptions} [options] - Options to customize JWT creation (optional).
 * @returns {Promise<string>} A promise resolving to the encoded JWT string.
 * @throws {JWTUnsupportedAlgorithmError} If the key algorithm is not supported.
 * @throws {JWTAmbiguousClaimError} if user supplies both expiresIn/notBefore options and exp/nbf as raw claim in payload,
 * or an `alg` in additionalHeaderClaims that differs from the key's algorithm.
 * @throws {JWTValidationError} If validation is enabled and there are issues with the 'exp' or 'nbf' claims.
 * @throws {JWTRequiredClaimMissingError} If validation is enabled and the 'exp' or 'nbf' claims are missing.
 * @throws {JWTFormatError} If the payload is not an object, or a duration option is malformed.
 */
export async function signJWT(
    payload: JWTPayload,
    key: CryptoKey | string | false,
    options?: JWTOptions,
): Promise<string> {
    if (!isJSONObject(payload)) {
        throw new JWTFormatError("Invalid JWT payload: must be an object");
    }
    // Work on a shallow copy so that the caller's payload object is never mutated.
    payload = { ...payload };

    options = simpleMerge(defaultOptions, options);
    const { algorithm, key: processedKey } = await processKey(key, options);

    if (options?.expiresIn) {
        if (payload.exp !== undefined) {
            throw new JWTAmbiguousClaimError("exp");
        }

        payload.exp = now() + parseDuration(options.expiresIn);
    }

    if (options?.notBefore) {
        if (payload.nbf !== undefined) {
            throw new JWTAmbiguousClaimError("nbf");
        }

        payload.nbf = now() + parseDuration(options.notBefore);
    }

    validateClaims(payload, options);

    const header: JOSEHeader = { alg: algorithm, typ: "JWT" };
    if (options?.additionalHeaderClaims !== undefined) {
        const extraAlg = options.additionalHeaderClaims.alg;
        if (extraAlg !== undefined && extraAlg !== algorithm) {
            // The alg header must describe the actual signature, otherwise verifiers may be misled.
            throw new JWTAmbiguousClaimError("alg");
        }
        Object.assign(header, options.additionalHeaderClaims, { alg: algorithm });
    }

    const encodedHeader = encodeBase64Url(textEncode(JSON.stringify(header)));
    const encodedPayload = encodeBase64Url(textEncode(JSON.stringify(payload)));

    let signature = "";
    if (algorithm !== "none") {
        try {
            signature = await sign(processedKey as CryptoKey, `${encodedHeader}.${encodedPayload}`, options);
        } catch (error) {
            if (error instanceof JWTUnsupportedAlgorithmError) {
                throw error;
            }
            throw new JWTValidationError("JWT signing failed.", { cause: error });
        }
    }

    return `${encodedHeader}.${encodedPayload}.${signature}`;
}

/**
 * Validates the 'exp' and 'nbf' claims of a JWT payload (if validation is enabled in options).
 *
 * @param {JWTPayload} payload - The JWT payload to validate.
 * @param {JWTOptions} [options] - Options for JWT creation.
 * @throws {JWTValidationError} If the 'exp' or 'nbf' claim is invalid, or a time-based claim is not a number.
 * @throws {JWTRequiredClaimMissingError} If a required claim ('exp' or 'nbf') is missing.
 */
function validateClaims(payload: JWTPayload, options?: JWTOptions): void {
    if (options?.setIat && payload.iat === undefined) {
        payload.iat = now();
    }

    assertNumericDateClaims(payload);

    if (options?.validateExp) {
        if (payload.exp !== undefined) {
            const currentTimestamp = now();
            if (currentTimestamp >= payload.exp) {
                throw new JWTValidationError("JWT 'exp' claim cannot be in the past.");
            }
        } else {
            throw new JWTRequiredClaimMissingError("exp");
        }
    }

    if (options?.validateNbf) {
        if (payload.nbf !== undefined) {
            const currentTimestamp = now();
            if (currentTimestamp > payload.nbf) {
                throw new JWTValidationError("JWT 'nbf' claim cannot be in the past.");
            }
        } else {
            throw new JWTRequiredClaimMissingError("nbf");
        }
    }
}

/**
 * Signs data using the specified algorithm and key.
 *
 * @param {CryptoKey} key - The HMAC key, RSA, or ECDSA private key for signing.
 * @param {string} data - The data to sign.
 * @param {JWTOptions} [options] - Options for customizing signing behavior (optional).
 * @returns {Promise<string>} A promise resolving to the base64url-encoded signature.
 * @throws {Error} If an unsupported algorithm is specified.
 */
export async function sign(key: CryptoKey, data: string, options?: JWTOptions) {
    const algorithm = key.algorithm.name;

    switch (algorithm) {
        case "HMAC":
            return await signWithHMAC(key, data);
        case "RSASSA-PKCS1-v1_5":
            return await signWithRSA(key, data);
        case "ECDSA":
            return await signWithECDSA(key, data);
        case "RSA-PSS":
            return await signWithRSAPSS(key, data, options);
        default:
            throw new JWTUnsupportedAlgorithmError("Unsupported algorithm");
    }
}
