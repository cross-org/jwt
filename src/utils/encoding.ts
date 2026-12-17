//encoding.ts
import { decodeBase64Url as stdDecodeBase64Url, encodeBase64Url } from "@std/encoding/base64url";

/**
 * Re-exports base64 and base64url encoding functions from the JSR standard library.
 */
export { encodeBase64Url };
export { decodeBase64, encodeBase64 } from "@std/encoding/base64";

const BASE64URL_PATTERN = /^[A-Za-z0-9_-]*$/;

/**
 * Strictly decodes an unpadded base64url string, as required by RFC 7515 section 2.
 *
 * Rejects padding (`=`), characters outside the base64url alphabet, impossible lengths and
 * non-canonical encodings (non-zero trailing bits), so that every accepted segment has exactly
 * one valid textual representation.
 *
 * @param data - The base64url string to decode.
 * @returns The decoded bytes.
 * @throws {TypeError} If the input is not canonical, unpadded base64url.
 */
export function decodeBase64Url(data: string): Uint8Array<ArrayBuffer> {
    if (typeof data !== "string" || !BASE64URL_PATTERN.test(data) || data.length % 4 === 1) {
        throw new TypeError("Invalid base64url encoding");
    }
    const decoded = stdDecodeBase64Url(data);
    if (encodeBase64Url(decoded) !== data) {
        throw new TypeError("Non-canonical base64url encoding");
    }
    return decoded;
}

/**
 * Encodes a string into a Uint8Array representation using the TextEncoder API.
 *
 * @param data - The string to be encoded.
 * @returns A Uint8Array containing the encoded string data.
 */
export function textEncode(data: string): Uint8Array {
    return new TextEncoder().encode(data);
}

/**
 * Decodes a Uint8Array into a string using the TextDecoder API.
 * Invalid UTF-8 sequences cause a TypeError instead of being silently replaced.
 *
 * @param data - The Uint8Array containing encoded string data.
 * @returns The decoded string.
 * @throws {TypeError} If the data is not valid UTF-8.
 */
export function textDecode(data: Uint8Array): string {
    return new TextDecoder("utf-8", { fatal: true }).decode(data);
}
