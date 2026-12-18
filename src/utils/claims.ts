// claims.ts
import { JWTFormatError, JWTValidationError } from "../errors/index.ts";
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

/**
 * Parses a duration string like "1d", "2h", "30m", or "15s" and returns the equivalent time in seconds.
 *
 * @param {string} durationStr - The duration string to parse.
 * @returns {number} The duration in seconds.
 * @throws {JWTFormatError} If the duration string is invalid.
 */
export function parseDuration(durationStr: string): number {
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
