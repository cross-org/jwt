// cryptokeys-safe.ts
import { exportPEMKey, generateKey, generateKeyPair, importPEMKey } from "./keys.ts";
import { exportJWK, importJWK } from "./jwk.ts";
import type { JWK, SupportedJWKAlgorithms } from "./jwk.ts";
import { err, ok, type Result } from "../types/result.ts";
import { type JWTError, toJWTError } from "../errors/index.ts";
import type {
    ExportPEMKeyOptions,
    GenerateKeyOptions,
    GenerateKeyPairOptions,
    SupportedKeyAlgorithms,
    SupportedKeyPairAlgorithms,
} from "./keys.ts";

/**
 * Safely generates a cryptographic key and returns a Result type instead of throwing.
 * @param keyStr - The key string to use for key generation.
 * @param optionsOrAlgorithm - The algorithm or options for key generation.
 * @returns A Result containing the generated CryptoKey or an error.
 */
export async function generateKeySafe(
    keyStr: string,
    optionsOrAlgorithm: SupportedKeyAlgorithms | GenerateKeyOptions = "HS256",
): Promise<Result<CryptoKey, JWTError>> {
    try {
        const key = await generateKey(keyStr, optionsOrAlgorithm);
        return ok(key);
    } catch (error) {
        return err(toJWTError(error));
    }
}

/**
 * Safely generates a cryptographic key pair and returns a Result type instead of throwing.
 * @param optionsOrAlgorithm - The algorithm or options for key pair generation.
 * @returns A Result containing the generated CryptoKeyPair or an error.
 */
export async function generateKeyPairSafe(
    optionsOrAlgorithm: SupportedKeyPairAlgorithms | GenerateKeyPairOptions = "RS256",
): Promise<Result<CryptoKeyPair, JWTError>> {
    try {
        const keyPair = await generateKeyPair(optionsOrAlgorithm);
        return ok(keyPair);
    } catch (error) {
        return err(toJWTError(error));
    }
}

/**
 * Safely exports a cryptographic key to PEM format and returns a Result type instead of throwing.
 * @param key - The CryptoKey to export.
 * @param filePathOrOptions - Optional file path or export options.
 * @returns A Result containing the PEM string or an error.
 */
export async function exportPEMKeySafe(
    key: CryptoKey,
    filePathOrOptions?: string | ExportPEMKeyOptions,
): Promise<Result<string, JWTError>> {
    try {
        const pem = filePathOrOptions
            ? typeof filePathOrOptions === "string"
                ? await exportPEMKey(key, filePathOrOptions)
                : await exportPEMKey(key, filePathOrOptions)
            : await exportPEMKey(key);
        return ok(pem);
    } catch (error) {
        return err(toJWTError(error));
    }
}

/**
 * Safely imports a cryptographic key from PEM format and returns a Result type instead of throwing.
 * @param pem - The PEM string to import.
 * @param algorithm - The algorithm for the key pair.
 * @returns A Result containing the imported CryptoKey or an error.
 */
export async function importPEMKeySafe(
    pem: string,
    algorithm: SupportedKeyPairAlgorithms,
): Promise<Result<CryptoKey, JWTError>> {
    try {
        const key = await importPEMKey(pem, algorithm);
        return ok(key);
    } catch (error) {
        return err(toJWTError(error));
    }
}

/**
 * Safely imports a JSON Web Key and returns a Result type instead of throwing.
 * @param jwk - The JSON Web Key.
 * @param algorithm - The algorithm to use the key with (defaults to the JWK's `alg`).
 * @returns A Result containing the imported CryptoKey or an error.
 */
export async function importJWKSafe(
    jwk: JWK,
    algorithm?: SupportedJWKAlgorithms,
): Promise<Result<CryptoKey, JWTError>> {
    try {
        return ok(await importJWK(jwk, algorithm));
    } catch (error) {
        return err(toJWTError(error));
    }
}

/**
 * Safely exports a CryptoKey as a JSON Web Key and returns a Result type instead of throwing.
 * @param key - The CryptoKey to export.
 * @param kid - Optional key ID to include.
 * @returns A Result containing the JWK or an error.
 */
export async function exportJWKSafe(key: CryptoKey, kid?: string): Promise<Result<JWK, JWTError>> {
    try {
        return ok(await exportJWK(key, kid));
    } catch (error) {
        return err(toJWTError(error));
    }
}
