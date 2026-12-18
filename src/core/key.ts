// key.ts
import { JWTAlgorithmMismatchError, JWTUnsupportedAlgorithmError } from "../errors/index.ts";
import { detectAlgorithm } from "../utils/index.ts";
import { algorithmMapping } from "../types/options.ts";
import type { JWTOptions } from "../types/options.ts";
import { generateKey } from "../crypto/keys.ts";
import type { SupportedKeyAlgorithms } from "../crypto/keys.ts";

/**
 * Processes the provided key and options, handling algorithm selection, key generation, and compatibility checks.
 *
 * @param {CryptoKey | string | false} key - The key (or a string to generate one), or 'false' for unsecured JWTs.
 * @param {JWTOptions} [options] - Options for customizing JWT creation.
 * @returns {Promise<{ algorithm: string, key: CryptoKey | false }>} A promise resolving to an object containing the final algorithm and the processed key (which could be 'false' for unsecured JWTs).
 */
export async function processKey(
    key: CryptoKey | string | false,
    options?: JWTOptions,
): Promise<{ algorithm: string; key: CryptoKey | false }> {
    let algorithm: string | null;

    if (key === false) {
        // Same "not set" rule as for other keys below: any falsy algorithm option is ignored.
        if (options?.algorithm && options.algorithm !== "none") {
            throw new JWTAlgorithmMismatchError(
                `Incompatible algorithm '${options.algorithm}' for an unsecured JWT (key 'false').`,
            );
        }
        return { algorithm: "none", key: false };
    } else if (key === "none") {
        // Removed in 2.0: a "none" string used to select unsecured JWTs, which is easy to trigger by accident.
        throw new JWTUnsupportedAlgorithmError(
            'The "none" string key is no longer supported. Pass `false` as the key for unsecured JWTs.',
        );
    } else {
        if (typeof key === "string" && options?.algorithm) {
            key = await generateKey(key, options?.algorithm as SupportedKeyAlgorithms);
        } else if (typeof key === "string") {
            key = await generateKey(key);
        }

        const keyAlgorithm = detectAlgorithm(key);
        algorithm = options?.algorithm || keyAlgorithm;

        if (algorithm !== keyAlgorithm) {
            throw new JWTAlgorithmMismatchError(
                `Incompatible algorithm '${algorithm}' for key using '${keyAlgorithm}'. Provide a compatible key or omit the 'algorithm' option.`,
            );
        }

        if (!algorithm || !(algorithm in algorithmMapping)) {
            throw new JWTUnsupportedAlgorithmError("Unsupported key algorithm.");
        }

        return { algorithm, key };
    }
}
