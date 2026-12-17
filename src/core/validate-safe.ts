// validate-safe.ts
import { unsafeParseJOSEHeader, unsafeParseJWT, validateJWT } from "./validate.ts";
import { err, ok, type Result } from "../types/result.ts";
import type { JOSEHeader, JWTPayload } from "../types/claims.ts";
import type { JWTOptions } from "../types/options.ts";
import type { KeyResolver } from "../crypto/jwks.ts";
import { type JWTError, toJWTError } from "../errors/index.ts";

/**
 * Safely validates a JWT and returns a Result type instead of throwing.
 * @param jwt - The JWT string to validate.
 * @param key - The validation key (CryptoKey, string, false for unsecured, or a key resolver).
 * @param options - Optional JWT validation options.
 * @returns A Result containing the JWT payload or an error.
 */
export async function validateJWTSafe(
    jwt: string,
    key: CryptoKey | string | false | KeyResolver,
    options?: JWTOptions,
): Promise<Result<JWTPayload, JWTError>> {
    try {
        let payload: JWTPayload;
        if (key === false) {
            payload = await validateJWT(jwt, false, options);
        } else if (typeof key === "string") {
            payload = await validateJWT(jwt, key, options);
        } else if (typeof key === "function") {
            payload = await validateJWT(jwt, key, options);
        } else {
            payload = await validateJWT(jwt, key, options);
        }
        return ok(payload);
    } catch (error) {
        return err(toJWTError(error));
    }
}

/**
 * Safely parses a JWT payload without validation and returns a Result type instead of throwing.
 * @param jwt - The JWT string to parse.
 * @returns A Result containing the JWT payload or an error.
 */
export function unsafeParseJWTSafe(jwt: string): Result<JWTPayload, JWTError> {
    try {
        const payload = unsafeParseJWT(jwt);
        return ok(payload);
    } catch (error) {
        return err(toJWTError(error));
    }
}

/**
 * Safely parses a JWT JOSE header without validation and returns a Result type instead of throwing.
 * @param jwt - The JWT string to parse.
 * @returns A Result containing the JOSE header or an error.
 */
export function unsafeParseJOSEHeaderSafe(jwt: string): Result<JOSEHeader, JWTError> {
    try {
        const header = unsafeParseJOSEHeader(jwt);
        return ok(header);
    } catch (error) {
        return err(toJWTError(error));
    }
}
