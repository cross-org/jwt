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

    if (key === false || (typeof key === "string" && key === "none")) {
        key = false;
        options!.algorithm = "none";
        algorithm = "none";

        return { algorithm, key };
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
