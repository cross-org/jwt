// claims.ts
import { JWTValidationError } from "../errors/index.ts";
import type { JWTPayload } from "../types/claims.ts";

/**
 * The time-based registered claims that must hold a NumericDate (RFC 7519 section 2).
 */
const numericDateClaims = ["exp", "nbf", "iat"] as const;

/**
 * Asserts that the time-based registered claims (`exp`, `nbf`, `iat`), when present, are finite numbers.
 * Without this check, values such as `"exp": {}` or `"exp": "never"` would coerce to NaN or strings in
 * comparisons and silently bypass expiry checks.
 *
 * @param {JWTPayload} payload - The payload to check.
 * @throws {JWTValidationError} If a present time-based claim is not a finite number.
 */
export function assertNumericDateClaims(payload: JWTPayload): void {
    for (const claim of numericDateClaims) {
        if (claim in payload && payload[claim] !== undefined) {
            const value = payload[claim];
            if (typeof value !== "number" || !Number.isFinite(value)) {
                throw new JWTValidationError(`Invalid '${claim}' claim: must be a NumericDate (finite number).`);
            }
        }
    }
}

/**
 * Returns true if the value is a plain JSON object (not null and not an array).
 *
 * @param {unknown} value - The value to check.
 * @returns {boolean} True if the value is a JSON object.
 */
export function isJSONObject(value: unknown): value is Record<string, unknown> {
    return typeof value === "object" && value !== null && !Array.isArray(value);
}

/**
 * Returns the current time as a NumericDate (seconds since the epoch).
 */
export function now(): number {
    return Math.floor(Date.now() / 1000);
}
