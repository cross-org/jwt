// jwks.ts
import { JWTFormatError, JWTInvalidHeaderError, JWTValidationError } from "../errors/index.ts";
import { isJSONObject } from "../utils/claims.ts";
import type { JOSEHeader } from "../types/claims.ts";
import { importJWK } from "./jwk.ts";
import type { JWK, SupportedJWKAlgorithms } from "./jwk.ts";
import { isMLDSA } from "../utils/index.ts";

/**
 * A function that selects the verification key for a JWT based on its (not yet verified) JOSE header,
 * typically using the `kid` and `alg` header claims. Can be passed to `validateJWT` in place of a key.
 */
export type KeyResolver = (header: JOSEHeader) => Promise<CryptoKey> | CryptoKey;

/**
 * A JSON Web Key Set (RFC 7517 section 5).
 */
export interface JWKSet {
    /** The keys in the set. */
    keys: JWK[];
}

/**
 * Options for `createRemoteJWKSet`.
 */
export interface RemoteJWKSetOptions {
    /** How long a fetched key set is used before it is fetched again, in milliseconds. (default: 600000, 10 minutes) */
    cacheMaxAge?: number;
    /**
     * Minimum time between fetches triggered by an unknown `kid` (key rotation), in milliseconds.
     * Protects the key set endpoint from being hammered with unknown key IDs. (default: 30000)
     */
    cooldownDuration?: number;
    /** Timeout for fetching the key set, in milliseconds. (default: 5000) */
    timeoutDuration?: number;
    /** Extra request headers, e.g. for authentication. */
    headers?: Record<string, string>;
    /** Custom fetch implementation (e.g. for testing or proxies). (default: global fetch) */
    fetch?: typeof fetch;
}

/** Signature algorithms that can be selected from a JWK set. Symmetric (HS*) keys are never selected. */
const asymmetricAlgorithms = new Set([
    "RS256",
    "RS384",
    "RS512",
    "PS256",
    "PS384",
    "PS512",
    "ES256",
    "ES384",
    "ES512",
    "EdDSA",
    "ML-DSA-44",
    "ML-DSA-65",
    "ML-DSA-87",
]);

/** Key type (and curve) each algorithm requires. */
function keyTypeFor(alg: string): { kty: string; crv?: string } {
    if (alg.startsWith("RS") || alg.startsWith("PS")) return { kty: "RSA" };
    if (alg === "ES256") return { kty: "EC", crv: "P-256" };
    if (alg === "ES384") return { kty: "EC", crv: "P-384" };
    if (alg === "ES512") return { kty: "EC", crv: "P-521" };
    if (isMLDSA(alg)) return { kty: "AKP" };
    return { kty: "OKP", crv: "Ed25519" };
}

/**
 * Validates the shape of a JWK set.
 */
function parseJWKSet(data: unknown): JWKSet {
    if (!isJSONObject(data) || !Array.isArray(data.keys) || !data.keys.every(isJSONObject)) {
        throw new JWTFormatError("Invalid JWK set: expected an object with a 'keys' array.");
    }
    return data as unknown as JWKSet;
}

/**
 * Finds the JWKs in a set that may verify a token with the given header.
 */
function findCandidates(jwks: JWKSet, header: JOSEHeader): JWK[] {
    const alg = header.alg as string;
    const { kty, crv } = keyTypeFor(alg);
    return jwks.keys.filter((jwk) =>
        (header.kid === undefined || jwk.kid === header.kid) &&
        jwk.kty === kty &&
        (crv === undefined || jwk.crv === crv) &&
        (jwk.alg === undefined || jwk.alg === alg) &&
        (jwk.use === undefined || jwk.use === "sig") &&
        (!Array.isArray(jwk.key_ops) || jwk.key_ops.includes("verify"))
    );
}

/**
 * Selects and imports the single key matching a header, using a cache of imported keys.
 * Returns undefined when no key matches.
 */
async function selectKey(
    jwks: JWKSet,
    header: JOSEHeader,
    cache: WeakMap<JWK, Map<string, CryptoKey>>,
): Promise<CryptoKey | undefined> {
    if (typeof header.alg !== "string" || !asymmetricAlgorithms.has(header.alg)) {
        throw new JWTInvalidHeaderError("JWT 'alg' header is not supported for JWK set verification.");
    }
    if (header.kid !== undefined && typeof header.kid !== "string") {
        throw new JWTInvalidHeaderError("Invalid 'kid' header.");
    }

    const candidates = findCandidates(jwks, header);
    if (candidates.length === 0) {
        return undefined;
    }
    if (candidates.length > 1) {
        throw new JWTValidationError(
            "Multiple keys in the JWK set match the JWT; the JWT needs a unique 'kid' header.",
        );
    }

    const jwk = candidates[0];
    const alg = header.alg as SupportedJWKAlgorithms;
    let imported = cache.get(jwk);
    if (!imported) {
        imported = new Map();
        cache.set(jwk, imported);
    }
    let key = imported.get(alg);
    if (!key) {
        // Only public keys are accepted from a key set; never import private key material for verification.
        const { d: _d, p: _p, q: _q, dp: _dp, dq: _dq, qi: _qi, oth: _oth, k: _k, priv: _priv, ...publicJwk } = jwk;
        key = await importJWK(publicJwk, alg);
        imported.set(alg, key);
    }
    return key;
}

/**
 * Creates a key resolver from a local JWK set, for use as the key argument of `validateJWT`.
 *
 * Keys are selected by the JWT's `kid` and `alg` headers. Only asymmetric keys are used; HMAC (`oct`)
 * keys and unsecured JWTs are never accepted through a key set.
 *
 * @param {JWKSet} jwks - The JWK set, e.g. `{ keys: [...] }`.
 * @returns {KeyResolver} A key resolver.
 * @throws {JWTFormatError} If the JWK set is malformed.
 */
export function createLocalJWKSet(jwks: JWKSet): KeyResolver {
    const keySet = parseJWKSet(structuredClone(jwks));
    const cache = new WeakMap<JWK, Map<string, CryptoKey>>();
    return async (header: JOSEHeader) => {
        const key = await selectKey(keySet, header, cache);
        if (!key) {
            throw new JWTValidationError("No key in the JWK set matches the JWT.");
        }
        return key;
    };
}

/**
 * Creates a key resolver that fetches a remote JWK set (e.g. an OpenID Connect provider's `jwks_uri`),
 * for use as the key argument of `validateJWT`.
 *
 * The key set is fetched on first use and cached for `cacheMaxAge`. When a JWT refers to an unknown key
 * (for example after key rotation), the set is fetched again, at most once per `cooldownDuration`.
 * Keys are selected by the JWT's `kid` and `alg` headers; only asymmetric keys are used.
 *
 * @param {string | URL} url - The URL of the JWK set. Must use https, except for localhost.
 * @param {RemoteJWKSetOptions} [options] - Caching, timeout and fetch options.
 * @returns {KeyResolver} A key resolver.
 * @throws {JWTFormatError} If the URL is invalid or not https.
 */
export function createRemoteJWKSet(url: string | URL, options?: RemoteJWKSetOptions): KeyResolver {
    let parsedUrl: URL;
    try {
        parsedUrl = new URL(url);
    } catch (error) {
        throw new JWTFormatError("Invalid JWK set URL.", { cause: error });
    }
    const isLocalhost = ["localhost", "127.0.0.1", "[::1]"].includes(parsedUrl.hostname);
    if (parsedUrl.protocol !== "https:" && !(parsedUrl.protocol === "http:" && isLocalhost)) {
        throw new JWTFormatError("JWK set URL must use https.");
    }

    const cacheMaxAge = options?.cacheMaxAge ?? 600_000;
    const cooldownDuration = options?.cooldownDuration ?? 30_000;
    const timeoutDuration = options?.timeoutDuration ?? 5_000;
    const fetchImpl = options?.fetch ?? fetch;

    let keySet: JWKSet | undefined;
    let fetchedAt = 0;
    let pending: Promise<JWKSet> | undefined;
    const cache = new WeakMap<JWK, Map<string, CryptoKey>>();

    const reload = (): Promise<JWKSet> => {
        // Share one in-flight request between concurrent validations.
        pending ??= (async () => {
            try {
                let response: Response;
                try {
                    response = await fetchImpl(parsedUrl.href, {
                        headers: { accept: "application/json", ...options?.headers },
                        redirect: "error",
                        signal: AbortSignal.timeout(timeoutDuration),
                    });
                } catch (error) {
                    throw new JWTValidationError("Failed to fetch the JWK set.", { cause: error });
                }
                if (!response.ok) {
                    await response.body?.cancel();
                    throw new JWTValidationError(`Failed to fetch the JWK set: HTTP ${response.status}.`);
                }
                let data: unknown;
                try {
                    data = await response.json();
                } catch (error) {
                    throw new JWTFormatError("Invalid JWK set: malformed JSON.", { cause: error });
                }
                keySet = parseJWKSet(data);
                fetchedAt = Date.now();
                return keySet;
            } finally {
                pending = undefined;
            }
        })();
        return pending;
    };

    return async (header: JOSEHeader) => {
        if (!keySet || Date.now() - fetchedAt > cacheMaxAge) {
            await reload();
        }
        let key = await selectKey(keySet!, header, cache);
        if (!key && Date.now() - fetchedAt >= cooldownDuration) {
            key = await selectKey(await reload(), header, cache);
        }
        if (!key) {
            throw new JWTValidationError("No key in the JWK set matches the JWT.");
        }
        return key;
    };
}
