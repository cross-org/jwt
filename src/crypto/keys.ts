// cryptokeys.ts
import { decodeBase64, encodeBase64, textDecode, textEncode } from "../utils/encoding.ts";
import { JWTFormatError, JWTUnsupportedAlgorithmError, JWTValidationError } from "../errors/index.ts";
import { algorithmMapping } from "../types/options.ts";
import { isMLDSA } from "../utils/index.ts";

/**
 * Represents valid algorithm names for key generation using HMAC.
 */
export type SupportedKeyAlgorithms = "HS256" | "HS384" | "HS512";

/**
 * Represents valid algorithm names for generating key pairs using RSA, RSA-PSS, ECDSA, EdDSA and ML-DSA.
 * ML-DSA (post-quantum) requires a runtime whose WebCrypto implements it.
 */
export type SupportedKeyPairAlgorithms =
    | "RS256"
    | "RS384"
    | "RS512"
    | "ES256"
    | "ES384"
    | "ES512"
    | "EdDSA"
    | "PS256"
    | "PS384"
    | "PS512"
    | "ML-DSA-44"
    | "ML-DSA-65"
    | "ML-DSA-87";

/**
 * Options for key generation
 */
export interface GenerateKeyOptions {
    /**
     * The HMAC algorithm to use for key generation. Defaults to 'HS256'.
     */
    algorithm?: SupportedKeyAlgorithms;

    /**
     * If true, allows generation of keys with lengths shorter than recommended security guidelines.
     * Use with caution, as shorter keys are less secure.
     */
    allowInsecureKeyLengths?: boolean;
}

/**
 * Generates an HMAC key from a provided secret string.
 *
 * @param {string} keyStr - The secret string to use as the key.
 * @param {SupportedKeyAlgorithms | GenerateKeyOptions} optionsOrAlgorithm - The HMAC algorithm to use or GenerateKeyOptions object (default: "HS256").
 * @returns {Promise<CryptoKey>} A promise resolving to the generated HMAC key.
 * @throws {JWTUnsupportedAlgorithmError} If the provided algorithm is not supported.
 */
export async function generateKey(
    keyStr: string,
    optionsOrAlgorithm: SupportedKeyAlgorithms | GenerateKeyOptions = "HS256",
): Promise<CryptoKey> {
    let algorithm: SupportedKeyAlgorithms = "HS256";
    let allowInsecureKeyLengths: boolean = false;

    if (typeof optionsOrAlgorithm === "object") {
        algorithm = optionsOrAlgorithm.algorithm || algorithm;
        allowInsecureKeyLengths = optionsOrAlgorithm.allowInsecureKeyLengths || allowInsecureKeyLengths;
    } else {
        algorithm = optionsOrAlgorithm;
    }

    const encodedKey = textEncode(keyStr);

    if (!algorithm.startsWith("HS") || !(algorithm in algorithmMapping)) {
        throw new JWTUnsupportedAlgorithmError("Unsupported key algorithm");
    }

    const minimumLength = {
        HS256: 32,
        HS384: 48,
        HS512: 64,
    }[algorithm as SupportedKeyAlgorithms];

    if (!allowInsecureKeyLengths && encodedKey.byteLength < minimumLength) {
        throw new JWTValidationError(
            `JWT Secret String for ${algorithm} should be at least ${minimumLength} bytes long`,
        );
    }

    const algo: HmacImportParams = { ...(algorithmMapping[algorithm] as HmacImportParams) };
    return await wrapCryptoError(
        () => crypto.subtle.importKey("raw", encodedKey as BufferSource, algo, false, ["sign", "verify"]),
        "HMAC key import failed.",
    );
}

/**
 * Options for key pair generation.
 */
export interface GenerateKeyPairOptions {
    /**
     * The algorithm to use for key pair generation. Defaults to 'RS256'.
     */
    algorithm?: SupportedKeyPairAlgorithms;

    /**
     * The desired length of the RSA modulus in bits. Larger values offer greater security,
     * but impact performance. A common default is 2048.
     */
    modulusLength?: number;

    /**
     * If true, allows generation of key pairs with modulus length shorter than recommended security guidelines.
     * Use with caution, as shorter lengths are less secure.
     */
    allowInsecureModulusLengths?: boolean;
}

/**
 * Generates an RSA, RSA-PSS, ECDSA, EdDSA (Ed25519) or ML-DSA key pair (public and private key).
 *
 * @param {SupportedKeyPairAlgorithms | GenerateKeyPairOptions} optionsOrAlgorithm - The algorithm to use or GenerateKeyPairOptions object (default: "RS256").
 * @returns {Promise<CryptoKeyPair>} A promise resolving to the generated key pair.
 * @throws {JWTUnsupportedAlgorithmError} If the provided algorithm is not supported, also by the runtime (ML-DSA).
 */
export async function generateKeyPair(
    optionsOrAlgorithm: SupportedKeyPairAlgorithms | GenerateKeyPairOptions = "RS256",
): Promise<CryptoKeyPair> {
    let algorithm: SupportedKeyPairAlgorithms = "RS256";
    const recommendedModulusLength: number = 2048;
    let modulusLength: number = recommendedModulusLength;
    let allowInsecureModulusLengths: boolean = false;

    if (typeof optionsOrAlgorithm === "object") {
        algorithm = optionsOrAlgorithm.algorithm || algorithm;
        modulusLength = optionsOrAlgorithm.modulusLength || modulusLength;
        allowInsecureModulusLengths = optionsOrAlgorithm.allowInsecureModulusLengths || allowInsecureModulusLengths;
    } else {
        algorithm = optionsOrAlgorithm;
    }

    if (
        !(algorithm.startsWith("RS") || algorithm.startsWith("ES") || algorithm.startsWith("PS") ||
            algorithm === "EdDSA" || isMLDSA(algorithm)) ||
        !Object.hasOwn(algorithmMapping, algorithm)
    ) {
        throw new JWTUnsupportedAlgorithmError("Unsupported key algorithm");
    }

    if (algorithm.startsWith("RS") || algorithm.startsWith("PS")) {
        if (!allowInsecureModulusLengths && modulusLength < recommendedModulusLength) {
            throw new JWTValidationError(
                `Modulus length should be at least ${recommendedModulusLength}.`,
            );
        }

        // Build a fresh parameter object; never mutate the shared algorithmMapping.
        const algo: RsaHashedKeyGenParams = {
            ...(algorithmMapping[algorithm] as RsaHashedImportParams),
            modulusLength,
            publicExponent: new Uint8Array([0x01, 0x00, 0x01]),
        };
        return await wrapCryptoError(
            () => crypto.subtle.generateKey(algo, true, ["sign", "verify"]) as Promise<CryptoKeyPair>,
            "Key pair generation failed.",
        );
    } else if (algorithm.startsWith("ES")) {
        const algo: EcKeyGenParams = { ...(algorithmMapping[algorithm] as EcKeyGenParams) };
        return await wrapCryptoError(
            () => crypto.subtle.generateKey(algo, true, ["sign", "verify"]) as Promise<CryptoKeyPair>,
            "Key pair generation failed.",
        );
    } else if (isMLDSA(algorithm)) {
        const algo: Algorithm = { ...algorithmMapping[algorithm] };
        return await wrapCryptoError(
            () => crypto.subtle.generateKey(algo, true, ["sign", "verify"]) as Promise<CryptoKeyPair>,
            "Key pair generation failed.",
        );
    } else if (algorithm === "EdDSA") {
        const algo: Algorithm = { ...algorithmMapping.EdDSA };
        return await wrapCryptoError(
            () => crypto.subtle.generateKey(algo, true, ["sign", "verify"]) as Promise<CryptoKeyPair>,
            "Key pair generation failed.",
        );
    } else {
        throw new JWTUnsupportedAlgorithmError("Unsupported key algorithm");
    }
}

/**
 * Options for PEM formatted file write.
 */
export interface ExportPEMKeyOptions {
    /**
     * Optional path to write the PEM-formatted key to
     */
    filePath?: string;
    /**
     * Optional for file write mode
     */
    mode?: number;
}

/**
 * Exports a CryptoKey to PEM format.
 *
 * @param key - The CryptoKey to export.
 * @returns {Promise<string>} A Promise resolving to the PEM-formatted key string.
 */
export function exportPEMKey(key: CryptoKey): Promise<string>;

/**
 * Exports a CryptoKey to PEM format with file path.
 *
 * @param key - The CryptoKey to export.
 * @param filePathOrOptions - Path to write the PEM-formatted key to.
 * @returns {Promise<string>} A Promise resolving to the PEM-formatted key string.
 */
export function exportPEMKey(key: CryptoKey, filePath: string): Promise<string>;

/**
 * Exports a CryptoKey to PEM format with options.
 *
 * @param key - The CryptoKey to export.
 * @param filePathOrOptions - an ExportPEMKeyOptions object.
 * @returns {Promise<string>} A Promise resolving to the PEM-formatted key string.
 */
export function exportPEMKey(key: CryptoKey, options: ExportPEMKeyOptions): Promise<string>;

/**
 * Exports a CryptoKey to PEM format and optionally writes it to a file.
 *
 * @param key - The CryptoKey to export.
 * @param filePathOrOptions - (Optional) Path to write the PEM-formatted key to, or an ExportPEMKeyOptions object.
 * @returns {Promise<string>} A Promise resolving to the PEM-formatted key string.
 * @throws {JWTUnsupportedAlgorithmError} If the key is a secret (HMAC) key, which has no PEM representation.
 * @throws {JWTFormatError} If the key cannot be exported (e.g. it is not extractable) or the file cannot be written.
 */
export async function exportPEMKey(key: CryptoKey, filePathOrOptions?: string | ExportPEMKeyOptions): Promise<string> {
    let filePath: string | undefined;
    let options: ExportPEMKeyOptions | undefined;

    if (typeof filePathOrOptions === "string") {
        filePath = filePathOrOptions;
    } else {
        options = filePathOrOptions;
        filePath = options?.filePath;
    }

    const keyType = key?.type;
    if (keyType !== "private" && keyType !== "public") {
        throw new JWTUnsupportedAlgorithmError("Only public and private keys can be exported in PEM format.");
    }

    let exportedKey: ArrayBuffer;
    try {
        exportedKey = await crypto.subtle.exportKey(keyType === "private" ? "pkcs8" : "spki", key);
    } catch (error) {
        throw new JWTFormatError("Key export failed. Is the key extractable?", { cause: error });
    }

    const pemKey = formatAsPem(keyType === "private" ? "PRIVATE KEY" : "PUBLIC KEY", exportedKey);

    if (filePath) {
        try {
            const fs = await loadFileSystem();
            await fs.writeFile(filePath, pemKey, { mode: options?.mode ?? 0o600 });
        } catch (error) {
            throw new JWTFormatError("Failed to write PEM file.", { cause: error });
        }
    }

    return pemKey;
}

/**
 * Formats a key as a PEM block.
 *
 * @param {string} header - The header type for the PEM block (e.g., "PUBLIC KEY", "RSA PRIVATE KEY").
 * @param {ArrayBuffer} keyData - An ArrayBuffer containing the binary key data.
 * @returns {string} The formatted PEM string.
 */
function formatAsPem(header: string, keyData: ArrayBuffer) {
    const base64Key = encodeBase64(keyData);
    const lines = base64Key.match(/.{1,64}/g) || [];
    return `-----BEGIN ${header}-----\n${lines.join("\n")}\n-----END ${header}-----`;
}

/**
 * Imports a CryptoKey from a PEM-formatted string or file.
 *
 * @param {string} keyDataOrPath - The PEM-formatted key data or the path to a file containing the PEM data.
 * @param {SupportedKeyPairAlgorithms} algorithm - The identifier of the key algorithm.
 * @returns {Promise<CryptoKey>} A Promise resolving to the imported CryptoKey.
 * @throws {JWTUnsupportedAlgorithmError} If the specified algorithm is not supported.
 * @throws {JWTFormatError} If the provided keyDataOrPath is not in a valid PEM format, uses an unsupported
 * PEM type (only "PRIVATE KEY" (PKCS#8) and "PUBLIC KEY" (SPKI) are supported), or cannot be read.
 */
export async function importPEMKey(keyDataOrPath: string, algorithm: SupportedKeyPairAlgorithms): Promise<CryptoKey> {
    if ((algorithm as string) === "none" || !Object.hasOwn(algorithmMapping, algorithm)) {
        throw new JWTUnsupportedAlgorithmError("Unsupported key algorithm");
    }
    if (typeof keyDataOrPath !== "string") {
        throw new JWTFormatError("Expected PEM key data or a file path.");
    }

    const algo = { ...algorithmMapping[algorithm] } as { name: string; hash?: string; namedCurve?: string };

    let pemString: string;

    if (keyDataOrPath.includes("-----BEGIN")) {
        pemString = keyDataOrPath;
    } else {
        try {
            const fs = await loadFileSystem();
            const fileBuffer = await fs.readFile(keyDataOrPath);
            pemString = textDecode(new Uint8Array(fileBuffer));
        } catch (error) {
            throw new JWTFormatError("Failed to read PEM file.", { cause: error });
        }
    }

    const { label, body } = parsePem(pemString);

    let keyType: "private" | "public";
    if (label === "PRIVATE KEY") {
        keyType = "private";
    } else if (label === "PUBLIC KEY") {
        keyType = "public";
    } else if (label === "RSA PRIVATE KEY" || label === "EC PRIVATE KEY") {
        throw new JWTFormatError(
            `Unsupported PEM type "${label}". Convert it to PKCS#8 first, e.g. "openssl pkcs8 -topk8 -nocrypt -in key.pem".`,
        );
    } else if (label === "RSA PUBLIC KEY") {
        throw new JWTFormatError(
            `Unsupported PEM type "${label}". Convert it to SPKI first, e.g. "openssl rsa -RSAPublicKey_in -pubout -in key.pem".`,
        );
    } else {
        throw new JWTFormatError(`Unsupported PEM type "${label}".`);
    }

    let binaryDer: Uint8Array;
    try {
        binaryDer = decodeBase64(body);
    } catch (error) {
        throw new JWTFormatError("Invalid PEM: malformed base64 content.", { cause: error });
    }

    // RFC 9964 requires ML-DSA private keys as the 32-byte seed. OpenSSL writes the seed plus the expanded key
    // by default, which not every runtime accepts.
    const hint = keyType === "private" && isMLDSA(algorithm)
        ? ' ML-DSA private keys must be seed-only PKCS#8; with OpenSSL use "openssl pkey -in key.pem -out seed.pem' +
            ' -provparam ml-dsa.output_formats=seed-only".'
        : "";

    return await wrapCryptoError(
        () =>
            crypto.subtle.importKey(
                keyType === "private" ? "pkcs8" : "spki",
                binaryDer as BufferSource,
                algo,
                false,
                keyType === "private" ? ["sign"] : ["verify"],
            ),
        `Failed to import PEM key for algorithm ${algorithm}.${hint}`,
        JWTFormatError,
    );
}

/**
 * Extracts the label and base64 body of the first PEM block in a string.
 * Surrounding whitespace and text outside the block are ignored.
 *
 * @param {string} pem - The PEM-formatted string.
 * @returns {{ label: string; body: string }} The PEM label (e.g. "PUBLIC KEY") and its whitespace-free base64 body.
 * @throws {JWTFormatError} If no well-formed PEM block is found.
 */
function parsePem(pem: string): { label: string; body: string } {
    const match = pem.match(/-----BEGIN ([A-Z0-9 ]+)-----([\s\S]*?)-----END \1-----/);
    if (!match) {
        throw new JWTFormatError("Wrong format. Not PEM?");
    }
    return { label: match[1], body: match[2].replace(/\s/g, "") };
}

/**
 * Runs a WebCrypto operation and wraps any thrown error into a JWT error type. A `NotSupportedError` (the
 * runtime's WebCrypto does not implement the algorithm, e.g. ML-DSA on older runtimes) becomes a
 * `JWTUnsupportedAlgorithmError`.
 *
 * @param {() => Promise<T>} operation - The operation to run.
 * @param {string} message - Message for the wrapping error.
 * @param errorClass - The JWT error class to wrap with (default: JWTValidationError).
 * @returns {Promise<T>} The operation's result.
 */
async function wrapCryptoError<T>(
    operation: () => Promise<T>,
    message: string,
    errorClass: typeof JWTValidationError | typeof JWTFormatError = JWTValidationError,
): Promise<T> {
    try {
        return await operation();
    } catch (error) {
        if (isNotSupportedError(error)) {
            throw new JWTUnsupportedAlgorithmError("Algorithm not supported by this runtime's WebCrypto.", {
                cause: error,
            });
        }
        throw new errorClass(message, { cause: error });
    }
}

/**
 * Checks whether an error is a WebCrypto `NotSupportedError` (a DOMException in most runtimes).
 *
 * @param {unknown} error - The error to check.
 * @returns {boolean} True if the error signals an unsupported algorithm.
 */
export function isNotSupportedError(error: unknown): boolean {
    return typeof error === "object" && error !== null && (error as { name?: unknown }).name === "NotSupportedError";
}

/**
 * The subset of `node:fs/promises` used for reading and writing PEM files.
 */
interface FileSystem {
    readFile(path: string): Promise<Uint8Array>;
    writeFile(path: string, data: string, options: { mode: number }): Promise<void>;
}

/**
 * Loads `node:fs/promises` (available in Node.js, Deno and Bun) only when a file is actually read or written.
 * It is a dynamic import, so that the library also loads in environments without a file system (e.g. browsers);
 * bundlers keep the Node.js built-in out of the main bundle.
 *
 * @returns {Promise<FileSystem>} The file system functions.
 */
async function loadFileSystem(): Promise<FileSystem> {
    return await import("node:fs/promises") as unknown as FileSystem;
}
