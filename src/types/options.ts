import type { JOSEHeader } from "./claims.ts";

/**
 * Options for customizing JWT creation and parsing behavior.
 */
export interface JWTOptions {
    /**
     * algorithm to use, will default to trying to parse one from the supplied key.
     */
    algorithm?: string;
    /**
     * If true, the 'iat' (issued at) claim will be automatically added to the JWT payload during creation.
     */
    setIat?: boolean;

    /**
     * If true, the 'exp' (expiration time) claim is required: when signing it must be present and in the future,
     * when validating it must be present. A present 'exp' claim is always checked when validating.
     */
    validateExp?: boolean;

    /**
     * If true, the 'nbf' (not before) claim is required: when signing it must be present and in the future,
     * when validating it must be present. A present 'nbf' claim is always checked when validating.
     */
    validateNbf?: boolean;

    /**
     * The number of seconds of leeway to allow for clock skew during expiration validation. (Default: 60)
     */
    clockSkewLeewaySeconds?: number;
    /**
     * Salt length for RSA-PSS sign and verify. Defaults to the hash output length as required by RFC 7518
     * (32 for PS256, 48 for PS384, 64 for PS512). Versions before 1.1 always used 32; pass `saltLength: 32`
     * to verify PS384/PS512 tokens created by those versions.
     */
    saltLength?: number;
    /**
     * A duration string (e.g., "1h", "30m") specifying the expiration time relative to the current time.
     * Cannot be used if the `exp` claim is explicitly set in the payload.
     */
    expiresIn?: string;

    /**
     * A duration string (e.g., "5m") specifying the "not before" time relative to the current time.
     * Cannot be used if the `nbf` claim is explicitly set in the payload.
     */
    notBefore?: string;

    /**
     * Additional claims to include as part of the JWT's JOSE header.
     * The `alg` header is always set from the signing key and cannot be overridden.
     */
    additionalHeaderClaims?: JOSEHeader;

    /**
     * Expected `typ` header value when validating (e.g. "JWT" or "at+jwt"). Compared case-insensitively;
     * an "application/" prefix is ignored, as allowed by RFC 7515 section 4.1.9. Not checked when omitted.
     */
    typ?: string;

    /**
     * Must be true to validate an unsecured JWT (key `false`, RFC 7519 section 6). Such tokens carry no
     * signature, so only enable this when their integrity is protected by other means. The token's `alg`
     * header must be "none" and its signature part must be empty.
     */
    allowUnsecured?: boolean;

    /**
     * Allow-list of algorithms accepted when validating (e.g. ["RS256", "ES256"]). The key's algorithm must be
     * in the list, which also allows rejecting unsecured validation by leaving out "none".
     */
    algorithms?: string[];

    /**
     * Expected issuer(s) when validating. The `iss` claim must equal one of the given values.
     */
    issuer?: string | string[];

    /**
     * Expected audience(s) when validating. The `aud` claim (a string or an array of strings) must contain
     * at least one of the given values.
     */
    audience?: string | string[];

    /**
     * Expected subject when validating. The `sub` claim must equal this value.
     */
    subject?: string;

    /**
     * Claims that must be present in the payload when validating (e.g. ["exp", "jti"]).
     */
    requiredClaims?: string[];

    /**
     * Maximum age of the token when validating, as a duration string (e.g. "15m") or a number of seconds.
     * Requires an `iat` claim; tokens issued longer ago (or in the future), beyond the clock skew leeway,
     * are rejected.
     */
    maxTokenAge?: string | number;
}

/**
 * A set of default options.
 */
export const defaultOptions: JWTOptions = {
    setIat: true,
    clockSkewLeewaySeconds: 60,
    validateExp: false,
    validateNbf: false,
};

/**
 * Mapping of library supported algorithms.
 * Deeply frozen: callers must copy an entry before adding parameters to it.
 */
export const algorithmMapping = deepFreeze({
    // HMAC
    HS256: {
        name: "HMAC",
        hash: "SHA-256",
    },
    HS384: {
        name: "HMAC",
        hash: "SHA-384",
    },
    HS512: {
        name: "HMAC",
        hash: "SHA-512",
    },

    // RSA
    RS256: {
        name: "RSASSA-PKCS1-v1_5",
        hash: "SHA-256",
    },
    RS384: {
        name: "RSASSA-PKCS1-v1_5",
        hash: "SHA-384",
    },
    RS512: {
        name: "RSASSA-PKCS1-v1_5",
        hash: "SHA-512",
    },

    // ECDSA
    ES256: {
        name: "ECDSA",
        namedCurve: "P-256",
    },
    ES384: {
        name: "ECDSA",
        namedCurve: "P-384",
    },
    ES512: {
        name: "ECDSA",
        namedCurve: "P-521",
    },

    // EdDSA (RFC 8037), Ed25519 only
    EdDSA: {
        name: "Ed25519",
    },

    // ML-DSA (FIPS 204, RFC 9964), post-quantum. Requires runtime WebCrypto support.
    "ML-DSA-44": {
        name: "ML-DSA-44",
    },
    "ML-DSA-65": {
        name: "ML-DSA-65",
    },
    "ML-DSA-87": {
        name: "ML-DSA-87",
    },

    // RSA-PPS
    PS256: {
        name: "RSA-PSS",
        hash: "SHA-256",
    },
    PS384: {
        name: "RSA-PSS",
        hash: "SHA-384",
    },
    PS512: {
        name: "RSA-PSS",
        hash: "SHA-512",
    },
    none: {
        name: "none",
    },
});

/**
 * Freezes an object and its direct object-valued properties.
 */
function deepFreeze<T extends Record<string, object>>(obj: T): Readonly<T> {
    for (const value of Object.values(obj)) {
        Object.freeze(value);
    }
    return Object.freeze(obj);
}
