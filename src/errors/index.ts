// src/error.ts

/**
 * Represents an error caused by an incorrectly formatted JWT.
 */
export class JWTFormatError extends Error {
    /**
     * Creates a new JWTFormatError.
     * @param message - A descriptive message about the formatting issue.
     * @param options - Optional error options, such as the underlying `cause`.
     */
    constructor(message: string, options?: ErrorOptions) {
        super(message, options);
        this.name = "JWTFormatError";
    }
}

/**
 * Represents an error caused by an unsupported algorithm
 */
export class JWTUnsupportedAlgorithmError extends Error {
    /**
     * Creates a new JWTUnsupportedAlgorithmError.
     * @param message - A descriptive message about the issue.
     * @param options - Optional error options, such as the underlying `cause`.
     */
    constructor(message: string, options?: ErrorOptions) {
        super(message, options);
        this.name = "JWTUnsupportedAlgorithmError";
    }
}

/**
 * Represents an error caused by an missmatching algorithm in supplied algo and key algo.
 */
export class JWTAlgorithmMismatchError extends Error {
    /**
     * Creates a new JWTAlgorithmMismatchError.
     * @param message - A descriptive message about the issue.
     * @param options - Optional error options, such as the underlying `cause`.
     */
    constructor(message: string, options?: ErrorOptions) {
        super(message, options);
        this.name = "JWTAlgorithmMismatchError";
    }
}

/**
 * Represents a general error that occurred during JWT validation.
 */
export class JWTValidationError extends Error {
    /**
     * Creates a new JWTValidationError.
     * @param message - A descriptive message about the validation failure.
     * @param options - Optional error options, such as the underlying `cause`.
     */
    constructor(message: string, options?: ErrorOptions) {
        super(message, options);
        this.name = "JWTValidationError";
    }
}

/**
 * Represents an error caused by an expired JWT.
 */
export class JWTExpiredError extends JWTValidationError {
    constructor() {
        super("JWT has expired");
        this.name = "JWTExpiredError";
    }
}

/**
 * Represents an error caused by a JWT that is not yet valid.
 */
export class JWTNotYetValidError extends JWTValidationError {
    constructor() {
        super("JWT is not yet valid");
        this.name = "JWTNotYetValidError";
    }
}

/**
 * Represents an error caused by an invalid or unacceptable JOSE header, such as an `alg` that does not
 * match the verification key, an unsupported `crit` extension or an unexpected `typ`.
 */
export class JWTInvalidHeaderError extends JWTValidationError {
    /**
     * Creates a new JWTInvalidHeaderError.
     * @param message - A descriptive message about the header problem.
     */
    constructor(message: string) {
        super(message);
        this.name = "JWTInvalidHeaderError";
    }
}

/**
 * Represents an error caused by a claim that does not have the expected value, such as an
 * unexpected issuer (`iss`), audience (`aud`) or subject (`sub`).
 */
export class JWTClaimValidationError extends JWTValidationError {
    /**
     * The name of the claim that failed validation.
     */
    claim: string;

    /**
     * Creates a new JWTClaimValidationError.
     * @param claim - The name of the claim that failed validation (e.g. 'iss', 'aud').
     * @param message - A descriptive message about the failure.
     */
    constructor(claim: string, message: string) {
        super(message);
        this.name = "JWTClaimValidationError";
        this.claim = claim;
    }
}

/**
 * Represents an error caused by a JWT that is missing a required standard claim.
 */
export class JWTRequiredClaimMissingError extends JWTValidationError {
    /**
     * Creates a new JWTRequiredClaimMissingError.
     * @param claimName - The name of the missing claim (e.g., 'exp', 'nbf').
     */
    constructor(claimName: string) {
        super(`Missing required claim: ${claimName}`);
        this.name = "JWTRequiredClaimMissingError";
    }
}

/**
 * Represents an error caused by a JWT claim is defined twice. For example expiresIn as option and exp as raw payload.
 */
export class JWTAmbiguousClaimError extends JWTValidationError {
    /**
     * Creates a new JWTAmbiguousClaimError.
     * @param claimName - The name of the Ambiguous claim (e.g., 'exp', 'nbf').
     */
    constructor(claimName: string) {
        super(`Ambiguous claim supplied: ${claimName}`);
        this.name = "JWTAmbiguousClaimError";
    }
}

/**
 * Represents an error caused by a JWTOption that is missing a required property
 */
export class JWTRequiredOptionMissingError extends JWTFormatError {
    /**
     * Creates a new JWTRequiredOptionMissingError.
     * @param optionName - The name of the missing option.
     */
    constructor(optionName: string) {
        super(`Missing required option: ${optionName}`);
        this.name = "JWTRequiredOptionMissingError";
    }
}

/**
 * Represents a parsing error that occurred during JWT parsing.
 */
export class JWTParseError extends Error {
    /**
     * Creates a new JWTParseError.
     * @param message - A descriptive message about the parsing failure.
     * @param options - Optional error options, such as the underlying `cause`.
     */
    constructor(message: string, options?: ErrorOptions) {
        super(message, options);
        this.name = "JWTParseError";
    }
}

/**
 * Union type of all possible JWT errors.
 */
export type JWTError =
    | JWTFormatError
    | JWTUnsupportedAlgorithmError
    | JWTAlgorithmMismatchError
    | JWTValidationError
    | JWTExpiredError
    | JWTNotYetValidError
    | JWTInvalidHeaderError
    | JWTClaimValidationError
    | JWTRequiredClaimMissingError
    | JWTAmbiguousClaimError
    | JWTRequiredOptionMissingError
    | JWTParseError;

/**
 * Returns true if the value is one of the library's JWT error types.
 * @internal
 */
export function isJWTError(error: unknown): error is JWTError {
    return error instanceof JWTFormatError ||
        error instanceof JWTUnsupportedAlgorithmError ||
        error instanceof JWTAlgorithmMismatchError ||
        error instanceof JWTValidationError ||
        error instanceof JWTParseError;
}

/**
 * Normalizes any thrown value into a JWTError, wrapping unexpected errors so that callers
 * (notably the `*Safe` variants) only ever see the documented error types.
 * @internal
 */
export function toJWTError(error: unknown): JWTError {
    if (isJWTError(error)) {
        return error;
    }
    return new JWTValidationError("Unexpected error during JWT operation.", { cause: error });
}
