// validate.ts
import { simpleMerge } from "@cross/deepmerge";
import {
    JWTAlgorithmMismatchError,
    JWTClaimValidationError,
    JWTExpiredError,
    JWTFormatError,
    JWTInvalidHeaderError,
    JWTNotYetValidError,
    JWTParseError,
    JWTRequiredClaimMissingError,
    JWTUnsupportedAlgorithmError,
    JWTValidationError,
} from "../errors/index.ts";
import { assertNumericDateClaims, isJSONObject, now, parseDuration } from "../utils/claims.ts";
import { defaultOptions } from "../types/options.ts";
import type { JWTOptions } from "../types/options.ts";
import { decodeBase64Url, textDecode } from "../utils/encoding.ts";
import { processKey } from "./key.ts";

import { verifyWithRSA } from "../crypto/sign-verify/rsa.ts";
import { verifyWithHMAC } from "../crypto/sign-verify/hmac.ts";
import { verifyWithECDSA } from "../crypto/sign-verify/ecdsa.ts";
import { verifyWithRSAPSS } from "../crypto/sign-verify/rsapss.ts";
import { verifyWithEdDSA } from "../crypto/sign-verify/eddsa.ts";
import { verifyWithMLDSA } from "../crypto/sign-verify/mldsa.ts";

import type { JOSEHeader, JWTPayload } from "../types/claims.ts";
import type { KeyResolver } from "../crypto/jwks.ts";
import { isJWTError } from "../errors/index.ts";

/**
 * Validates and parses a JWT, verifies it with the given key, and returns the contained payload.
 *
 * @param {string} jwt - The encoded JWT string.
 * @param {string} key - string to generate an HMAC key from.
 * @param {JWTOptions} options - Options to customize JWT parsing behavior.
 * @returns {Promise<JWTPayload>} A promise resolving to an object representing the decoded JWT payload.
 */
export async function validateJWT(jwt: string, key: string, options?: JWTOptions): Promise<JWTPayload>;

/**
 * Validates and parses a JWT, verifies it with the given key, and returns the contained payload.
 *
 * @param {string} jwt - The encoded JWT string.
 * @param {CryptoKey} key - The HMAC key or The RSA public key for verification.
 * @param {JWTOptions} options - Options to customize JWT parsing behavior.
 * @returns {Promise<JWTPayload>} A promise resolving to an object representing the decoded JWT payload.
 */
export async function validateJWT(jwt: string, key: CryptoKey, options?: JWTOptions): Promise<JWTPayload>;

/**
 * Validates and parses an unsecured JWT (`alg` "none", empty signature) and returns the contained payload,
 * without signature verification. Requires the `allowUnsecured: true` option.
 * See: https://datatracker.ietf.org/doc/html/rfc7519#section-6
 *
 * @param {string} jwt - The encoded JWT string.
 * @param {false} key - False indicates an unsecured jwt.
 * @param {JWTOptions} options - Options to customize JWT parsing behavior.
 * @returns {Promise<JWTPayload>} A promise resolving to an object representing the decoded JWT payload.
 */
export async function validateJWT(jwt: string, key: false, options?: JWTOptions): Promise<JWTPayload>;

/**
 * Validates and parses a JWT, verifying it with the key returned by a key resolver, and returns the payload.
 * The resolver receives the (not yet verified) JOSE header and selects the key, e.g. by `kid`.
 * See `createLocalJWKSet` and `createRemoteJWKSet`.
 *
 * @param {string} jwt - The encoded JWT string.
 * @param {KeyResolver} key - A function returning the verification key for the JWT's header.
 * @param {JWTOptions} options - Options to customize JWT parsing behavior.
 * @returns {Promise<JWTPayload>} A promise resolving to an object representing the decoded JWT payload.
 */
export async function validateJWT(jwt: string, key: KeyResolver, options?: JWTOptions): Promise<JWTPayload>;

/**
 * Validates and parses a JWT, verifying it with the given key.
 *
 * @param {string} jwt - The encoded JWT string.
 * @param {CryptoKey | string | false | KeyResolver} key - The HMAC key, public key, a string to generate an HMAC key
 * from, `false` for unsecured JWTs (requires `allowUnsecured: true`), or a key resolver.
 * @param {JWTOptions} [options] - Options to customize JWT validation (optional).
 * @returns {Promise<JWTPayload>} A promise resolving to the decoded JWT payload.
 * @throws {JWTUnsupportedAlgorithmError} If the key algorithm is not supported.
 * @throws {JWTFormatError} If the JWT has an invalid format.
 * @throws {JWTValidationError} If the JWT signature verification fails, or an unsecured JWT is validated without
 * `allowUnsecured: true` or has a non-empty signature.
 * @throws {JWTExpiredError} If the JWT has expired ('exp' is always checked when present).
 * @throws {JWTNotYetValidError} If the JWT is not yet valid ('nbf' is always checked when present).
 * @throws {JWTRequiredClaimMissingError} If 'exp' or 'nbf' is missing while `validateExp` / `validateNbf` is set,
 * or another required claim is missing.
 * @throws {JWTParseError} If the JWT header or payload is not a valid UTF-8 encoded JSON object.
 * @throws {JWTInvalidHeaderError} If the header's `alg` does not match the key, it contains `crit`, or `typ` is unexpected.
 * @throws {JWTAlgorithmMismatchError} If the key's algorithm is not in the `algorithms` allow-list.
 * @throws {JWTClaimValidationError} If `iss`, `aud`, `sub` or `iat` do not match the `issuer`, `audience`,
 * `subject` or `maxTokenAge` options.
 */
export async function validateJWT(
    jwt: string,
    key: CryptoKey | string | false | KeyResolver,
    options?: JWTOptions,
): Promise<JWTPayload> {
    options = simpleMerge(defaultOptions, options);

    const jwtParts = validateParts(jwt, true);
    const header = parseJSONPart(jwtParts[0], "header") as JOSEHeader;

    if (typeof key === "function") {
        key = await resolveKey(key, header);
    }

    const { algorithm, key: processedKey } = await processKey(key, options);

    if (algorithm === "none" && options?.allowUnsecured !== true) {
        throw new JWTValidationError(
            "Unsecured JWT validation (key 'false') requires the `allowUnsecured: true` option.",
        );
    }

    if (options?.algorithms !== undefined && !options.algorithms.includes(algorithm)) {
        throw new JWTAlgorithmMismatchError(`Algorithm '${algorithm}' is not in the list of allowed algorithms.`);
    }

    validateHeader(header, algorithm, options);

    const unsignedData = `${jwtParts[0]}.${jwtParts[1]}`;
    const signature = jwtParts[2];

    if (algorithm === "none") {
        // An unsecured JWT has no signature (RFC 7515 appendix A.5); anything else is not an unsecured JWT.
        if (signature !== "") {
            throw new JWTValidationError("Unsecured JWT must have an empty signature.");
        }
    } else {
        let isValid: boolean;
        try {
            isValid = await verify(processedKey as CryptoKey, unsignedData, signature, options);
        } catch (error) {
            if (error instanceof JWTUnsupportedAlgorithmError) {
                throw error;
            }
            throw new JWTValidationError("JWT verification failed.", { cause: error });
        }
        if (!isValid) {
            throw new JWTValidationError("JWT verification failed.");
        }
    }

    const payload = parseJSONPart(jwtParts[1], "payload") as JWTPayload;

    validateClaims(payload, options);

    return payload;
}

const JWT_PART_NAMES = ["Header", "Payload", "Signature"] as const;

/**
 * Splits a compact JWT into its three parts and checks that each one is valid base64url.
 *
 * @param {string} jwt - The encoded JWT string.
 * @param {boolean} includeSignature - Whether the signature part should be checked as well.
 * @returns {string[]} The three (still encoded) parts of the JWT.
 * @throws {JWTFormatError} If the JWT does not have three parts or a part is not valid base64url.
 */
function validateParts(jwt: string, includeSignature: boolean): string[] {
    if (typeof jwt !== "string") {
        throw new JWTFormatError("Invalid JWT format: expected a string");
    }
    const jwtParts = jwt.split(".");
    if (jwtParts.length !== 3) {
        throw new JWTFormatError("Invalid JWT format");
    }

    const partsToCheck = includeSignature ? 3 : 2;
    for (let i = 0; i < partsToCheck; i++) {
        try {
            decodeBase64Url(jwtParts[i]);
        } catch (err) {
            if (err instanceof TypeError || err instanceof RangeError) {
                throw new JWTFormatError(`Invalid Base64URL encoding in JWT ${JWT_PART_NAMES[i]}`, { cause: err });
            } else {
                throw err;
            }
        }
    }
    return jwtParts;
}

/**
 * Decodes a base64url encoded JWT part and parses it as a JSON object.
 *
 * @param {string} part - The base64url encoded part.
 * @param {string} partName - Name of the part, used in error messages.
 * @returns {Record<string, unknown>} The parsed JSON object.
 * @throws {JWTParseError} If the part is not valid UTF-8 JSON, or not a JSON object.
 */
function parseJSONPart(part: string, partName: "header" | "payload"): Record<string, unknown> {
    let parsed: unknown;
    try {
        parsed = JSON.parse(textDecode(decodeBase64Url(part)));
    } catch (error) {
        throw new JWTParseError(`Invalid JWT ${partName}: malformed JSON`, { cause: error });
    }
    if (!isJSONObject(parsed)) {
        throw new JWTParseError(`Invalid JWT ${partName}: must be a JSON object`);
    }
    return parsed;
}
/**
 * Calls a key resolver and checks that it returned a key.
 *
 * @param {KeyResolver} resolver - The key resolver.
 * @param {JOSEHeader} header - The (unverified) JOSE header of the JWT.
 * @returns {Promise<CryptoKey>} The resolved key.
 * @throws {JWTValidationError} If the resolver fails or does not return a CryptoKey.
 */
async function resolveKey(resolver: KeyResolver, header: JOSEHeader): Promise<CryptoKey> {
    let resolved: unknown;
    try {
        // Pass a copy so that the resolver cannot alter the header that is validated afterwards.
        resolved = await resolver(structuredClone(header));
    } catch (error) {
        if (isJWTError(error)) {
            throw error;
        }
        throw new JWTValidationError("Key resolver failed.", { cause: error });
    }
    // Resolvers must return a real key: unsecured validation can never be selected by a (possibly remote) resolver.
    if (typeof resolved !== "object" || resolved === null || !("algorithm" in resolved) || !("type" in resolved)) {
        throw new JWTValidationError("Key resolver must return a CryptoKey.");
    }
    return resolved as CryptoKey;
}

/**
 * Validates the JOSE header against the verification algorithm and options (RFC 7515 section 5.2, RFC 8725).
 *
 * @param {JOSEHeader} header - The decoded JOSE header.
 * @param {string} algorithm - The algorithm of the verification key ("none" for unsecured JWTs).
 * @param {JWTOptions} [options] - Validation options.
 * @throws {JWTInvalidHeaderError} If the header is not acceptable.
 */
function validateHeader(header: JOSEHeader, algorithm: string, options?: JWTOptions): void {
    if (typeof header.alg !== "string") {
        throw new JWTInvalidHeaderError("Missing or invalid 'alg' header.");
    }

    // The algorithm is always taken from the key (or is "none" for key `false`); the header must agree with it.
    if (header.alg !== algorithm) {
        throw new JWTInvalidHeaderError(
            `JWT 'alg' header '${header.alg}' does not match the key algorithm '${algorithm}'.`,
        );
    }

    // No JOSE extensions are supported, so any critical extension must be rejected (RFC 7515 section 4.1.11).
    if ("crit" in header) {
        throw new JWTInvalidHeaderError("Unsupported 'crit' header: no critical extensions are supported.");
    }

    if (options?.typ !== undefined) {
        if (typeof header.typ !== "string" || normalizeTyp(header.typ) !== normalizeTyp(options.typ)) {
            throw new JWTInvalidHeaderError(`Unexpected 'typ' header, expected '${options.typ}'.`);
        }
    }
}

/**
 * Normalizes a media type for comparison: lowercases it and removes an "application/" prefix when the
 * remainder contains no further "/" (RFC 7515 section 4.1.9).
 */
function normalizeTyp(typ: string): string {
    const lower = typ.toLowerCase();
    const withoutPrefix = lower.startsWith("application/") ? lower.slice("application/".length) : lower;
    return withoutPrefix.includes("/") ? lower : withoutPrefix;
}

/**
 * Validates the claims of a JWT payload: 'exp' and 'nbf' whenever present, plus the claim options.
 *
 * @param {JWTPayload} payload - The JWT payload to validate.
 * @param {JWTOptions} [options] - Validation options.
 * @throws {JWTValidationError} If a time-based claim is not a finite number.
 * @throws {JWTExpiredError} If the 'exp' claim expired, or the token is older than `maxTokenAge`.
 * @throws {JWTNotYetValidError} If the 'nbf' claim is not yet valid.
 * @throws {JWTRequiredClaimMissingError} If a required claim is missing.
 */
function validateClaims(payload: JWTPayload, options?: JWTOptions): void {
    assertNumericDateClaims(payload);

    const leeway = options?.clockSkewLeewaySeconds ?? 0;
    // Guard against untyped configuration such as a string from an environment variable: "60" would turn
    // `exp + leeway` into string concatenation and silently disable the expiry check.
    if (typeof leeway !== "number" || !Number.isFinite(leeway) || leeway < 0) {
        throw new JWTValidationError("Invalid 'clockSkewLeewaySeconds' option: must be a non-negative finite number.");
    }

    // 'exp' and 'nbf' are always checked when present (RFC 7519 sections 4.1.4 and 4.1.5).
    // The validateExp / validateNbf options additionally make the claims required.
    if (payload.exp !== undefined) {
        // The JWT must not be accepted on or after the expiration time.
        if (now() >= payload.exp + leeway) {
            throw new JWTExpiredError();
        }
    } else if (options?.validateExp) {
        throw new JWTRequiredClaimMissingError("exp");
    }

    if (payload.nbf !== undefined) {
        if (now() < payload.nbf - leeway) {
            throw new JWTNotYetValidError();
        }
    } else if (options?.validateNbf) {
        throw new JWTRequiredClaimMissingError("nbf");
    }

    for (const claim of options?.requiredClaims ?? []) {
        if (payload[claim] === undefined) {
            throw new JWTRequiredClaimMissingError(claim);
        }
    }

    if (options?.issuer !== undefined) {
        const issuers = Array.isArray(options.issuer) ? options.issuer : [options.issuer];
        if (payload.iss === undefined) {
            throw new JWTRequiredClaimMissingError("iss");
        }
        if (typeof payload.iss !== "string" || !issuers.includes(payload.iss)) {
            throw new JWTClaimValidationError("iss", "Unexpected 'iss' claim value.");
        }
    }

    if (options?.audience !== undefined) {
        const expected = Array.isArray(options.audience) ? options.audience : [options.audience];
        if (payload.aud === undefined) {
            throw new JWTRequiredClaimMissingError("aud");
        }
        const audiences: unknown[] = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
        if (!audiences.some((aud) => typeof aud === "string" && expected.includes(aud))) {
            throw new JWTClaimValidationError("aud", "Unexpected 'aud' claim value.");
        }
    }

    if (options?.subject !== undefined) {
        if (payload.sub === undefined) {
            throw new JWTRequiredClaimMissingError("sub");
        }
        if (payload.sub !== options.subject) {
            throw new JWTClaimValidationError("sub", "Unexpected 'sub' claim value.");
        }
    }

    if (options?.maxTokenAge !== undefined) {
        const maxAge = typeof options.maxTokenAge === "number"
            ? options.maxTokenAge
            : parseDuration(options.maxTokenAge);
        if (!Number.isFinite(maxAge) || maxAge < 0) {
            throw new JWTValidationError("Invalid 'maxTokenAge' option: must be a non-negative finite number.");
        }
        if (payload.iat === undefined) {
            throw new JWTRequiredClaimMissingError("iat");
        }
        const age = now() - payload.iat;
        if (age > maxAge + leeway) {
            throw new JWTExpiredError();
        }
        if (age < -leeway) {
            throw new JWTClaimValidationError("iat", "JWT 'iat' claim is in the future.");
        }
    }
}

/**
 * Verifies a signature using the specified algorithm and key.
 *
 * @param {CryptoKey} key - The HMAC key, RSA, or ECDSA public key for verification.
 * @param {string} data - The original data.
 * @param {string} signature - The base64url-encoded signature to verify.
 * @param {JWTOptions} [options] - Options for customizing verification behavior (optional).
 * @returns {Promise<boolean>} A promise resolving to `true` if the signature is valid, `false` otherwise.
 * @throws {Error} If an unsupported algorithm is specified.
 */
export async function verify(key: CryptoKey, data: string, signature: string, options?: JWTOptions) {
    const algorithm = key.algorithm.name;

    switch (algorithm) {
        case "HMAC":
            return await verifyWithHMAC(key, data, signature);
        case "RSASSA-PKCS1-v1_5":
            return await verifyWithRSA(key, data, signature);
        case "ECDSA":
            return await verifyWithECDSA(key, data, signature);
        case "RSA-PSS":
            return await verifyWithRSAPSS(key, data, signature, options);
        case "Ed25519":
            return await verifyWithEdDSA(key, data, signature);
        case "ML-DSA-44":
        case "ML-DSA-65":
        case "ML-DSA-87":
            return await verifyWithMLDSA(key, data, signature);
        default:
            throw new JWTUnsupportedAlgorithmError("Unsupported algorithm");
    }
}

/**
 * "unsafely" parse a JWT without cryptokey.
 *
 * @param {string} jwt - The encoded JWT string.
 * @returns {JWTPayload} The decoded JWT payload.
 * @throws {JWTParseError} If the jwt string is not parsable.
 */
export function unsafeParseJWT(jwt: string): JWTPayload {
    try {
        const jwtParts = validateParts(jwt, false);
        return parseJSONPart(jwtParts[1], "payload") as JWTPayload;
    } catch (error) {
        throw new JWTParseError("Invalid JWT format or malformed payload", { cause: error });
    }
}

/**
 * "unsafely" parse the JOSE header of a JWT without cryptokey.
 *
 * @param {string} jwt - The encoded JWT string.
 * @returns {JOSEHeader} The decoded header portion of the JWT.
 * @throws {JWTParseError} If the jwt string is not parsable.
 */
export function unsafeParseJOSEHeader(jwt: string): JOSEHeader {
    try {
        const jwtParts = validateParts(jwt, false);
        return parseJSONPart(jwtParts[0], "header") as JOSEHeader;
    } catch (error) {
        throw new JWTParseError("Invalid JWT format or malformed header", { cause: error });
    }
}
