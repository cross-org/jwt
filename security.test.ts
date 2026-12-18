// Security regression tests. Each test pins down a hardening fix so it cannot silently regress.
import { assert, assertEquals, assertInstanceOf, assertRejects, assertStringIncludes, assertThrows } from "@std/assert";
import { test } from "@cross/test";
import { encodeBase64Url } from "@std/encoding/base64url";
import {
    exportPEMKey,
    generateKey,
    generateKeyPair,
    importPEMKey,
    importPEMKeySafe,
    JWTAlgorithmMismatchError,
    JWTExpiredError,
    JWTFormatError,
    JWTInvalidHeaderError,
    JWTNotYetValidError,
    JWTParseError,
    JWTRequiredClaimMissingError,
    JWTUnsupportedAlgorithmError,
    JWTValidationError,
    signJWT,
    signJWTSafe,
    unsafeParseJOSEHeader,
    unsafeParseJWT,
    validateJWT,
    validateJWTSafe,
} from "./mod.ts";
import { algorithmMapping } from "./src/types/options.ts";

const secret = "mySuperSecretAtLeast32CharsLong!";
const encoder = new TextEncoder();
const b64url = (bytes: Uint8Array) => encodeBase64Url(bytes);
const b64json = (value: unknown) => b64url(encoder.encode(JSON.stringify(value)));
const nowSeconds = () => Math.floor(Date.now() / 1000);

/**
 * Builds a correctly HS256-signed token from raw, already encoded header and payload segments,
 * bypassing signJWT so that malformed content can be tested.
 */
async function forgeHS256(encodedHeader: string, encodedPayload: string): Promise<string> {
    const key = await crypto.subtle.importKey("raw", encoder.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, [
        "sign",
    ]);
    const data = `${encodedHeader}.${encodedPayload}`;
    const signature = new Uint8Array(await crypto.subtle.sign("HMAC", key, encoder.encode(data)));
    return `${data}.${b64url(signature)}`;
}

const forgePayload = (payload: unknown) => forgeHS256(b64json({ alg: "HS256", typ: "JWT" }), b64json(payload));

// --- Time-based claims ---

test("validateJWT() rejects non-numeric 'exp' values instead of treating them as never-expiring", async () => {
    for (const exp of ["never", {}, null, "99999999999", [1], true]) {
        const jwt = await forgePayload({ exp });
        await assertRejects(() => validateJWT(jwt, secret, { validateExp: true }), JWTValidationError);
        // Malformed time claims are rejected even when expiry validation is not requested.
        await assertRejects(() => validateJWT(jwt, secret), JWTValidationError);
    }
});

test("validateJWT() rejects non-numeric 'nbf' and 'iat' values", async () => {
    for (const claim of ["nbf", "iat"]) {
        const jwt = await forgePayload({ [claim]: "soon" });
        await assertRejects(() => validateJWT(jwt, secret, { validateNbf: true }), JWTValidationError);
    }
});

test("validateJWT() treats 'exp': 0 as expired, not as missing", async () => {
    const jwt = await forgePayload({ exp: 0 });
    await assertRejects(() => validateJWT(jwt, secret, { validateExp: true }), JWTExpiredError);
});

test("validateJWT() rejects a token on its expiration second (RFC 7519 4.1.4)", async () => {
    const jwt = await forgePayload({ exp: nowSeconds() });
    await assertRejects(
        () => validateJWT(jwt, secret, { validateExp: true, clockSkewLeewaySeconds: 0 }),
        JWTExpiredError,
    );
});

test("validateJWT() checks a present 'exp' and 'nbf' by default (2.0)", async () => {
    const expired = await forgePayload({ exp: nowSeconds() - 3600 });
    await assertRejects(() => validateJWT(expired, secret), JWTExpiredError);
    const notYetValid = await forgePayload({ nbf: nowSeconds() + 3600 });
    await assertRejects(() => validateJWT(notYetValid, secret), JWTNotYetValidError);

    // The leeway still applies.
    const exp = nowSeconds() - 10;
    const justExpired = await forgePayload({ exp });
    assertEquals((await validateJWT(justExpired, secret)).exp, exp);
    await assertRejects(() => validateJWT(justExpired, secret, { clockSkewLeewaySeconds: 0 }), JWTExpiredError);
});

test("validateExp / validateNbf make the claims required", async () => {
    const noTimes = await forgePayload({ sub: "x" });
    assertEquals((await validateJWT(noTimes, secret)).sub, "x");
    await assertRejects(() => validateJWT(noTimes, secret, { validateExp: true }), JWTRequiredClaimMissingError);
    await assertRejects(() => validateJWT(noTimes, secret, { validateNbf: true }), JWTRequiredClaimMissingError);
});

test("signJWT() rejects non-numeric time claims", async () => {
    await assertRejects(() => signJWT({ exp: "tomorrow" as unknown as number }, secret), JWTValidationError);
});

// --- Payload and header structure ---

test("validateJWT() and unsafeParseJWT() reject payloads that are not JSON objects", async () => {
    for (const payload of [null, [1, 2], 42, "text"]) {
        const jwt = await forgePayload(payload);
        await assertRejects(() => validateJWT(jwt, secret, { validateExp: true }), JWTParseError);
        assertThrows(() => unsafeParseJWT(jwt), JWTParseError);
    }
});

test("unsafeParseJOSEHeader() rejects headers that are not JSON objects", async () => {
    const jwt = await forgeHS256(b64json([1]), b64json({ a: 1 }));
    assertThrows(() => unsafeParseJOSEHeader(jwt), JWTParseError);
});

test("validateJWT() rejects payloads that are not valid UTF-8", async () => {
    const invalidUtf8 = new Uint8Array([0x7b, 0x22, 0x61, 0x22, 0x3a, 0x22, 0xff, 0x22, 0x7d]); // {"a":"\xff"}
    const jwt = await forgeHS256(b64json({ alg: "HS256" }), b64url(invalidUtf8));
    await assertRejects(() => validateJWT(jwt, secret), JWTParseError);
});

test("validateJWT() reports the failing part by name", async () => {
    const jwt = await signJWT({ a: 1 }, secret);
    const [header, payload, signature] = jwt.split(".");
    const error = await assertRejects(() => validateJWT(`${header}.${payload}!.${signature}`, secret), JWTFormatError);
    assertStringIncludes(error.message, "Payload");
});

test("validateJWT() rejects non-string input with a JWTFormatError", async () => {
    await assertRejects(() => validateJWT(undefined as unknown as string, secret), JWTFormatError);
});

// --- Base64url strictness ---

test("validateJWT() rejects a malformed signature with JWTFormatError instead of a raw TypeError", async () => {
    const [header, payload] = (await signJWT({ a: 1 }, secret)).split(".");
    await assertRejects(() => validateJWT(`${header}.${payload}.!!!`, secret), JWTFormatError);
    const result = await validateJWTSafe(`${header}.${payload}.!!!`, secret);
    assert(result.isErr());
    assertInstanceOf(result.errorValue, JWTFormatError);
});

test("validateJWT() rejects padded base64url segments", async () => {
    const jwt = await signJWT({ a: 1 }, secret);
    await assertRejects(() => validateJWT(`${jwt}=`, secret), JWTFormatError);
});

test("validateJWT() rejects non-canonical signature encodings (signature malleability)", async () => {
    const jwt = await signJWT({ a: 1 }, secret);
    const [header, payload, signature] = jwt.split(".");
    // A 32-byte HS256 signature is 43 characters; the low 2 bits of the last character are padding bits.
    const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    const last = alphabet.indexOf(signature.at(-1)!);
    const malleated = signature.slice(0, -1) + alphabet[last ^ 1];
    await assertRejects(() => validateJWT(`${header}.${payload}.${malleated}`, secret), JWTFormatError);
});

// --- Error normalization ---

test("validateJWT() wraps WebCrypto failures (wrong key type) in JWTValidationError", async () => {
    const { privateKey } = await generateKeyPair("ES256");
    const jwt = await signJWT({ a: 1 }, privateKey);
    // Verifying with the private key is rejected by WebCrypto; it must surface as a JWT error.
    await assertRejects(() => validateJWT(jwt, privateKey), JWTValidationError);
    const result = await validateJWTSafe(jwt, privateKey);
    assert(result.isErr());
    assertInstanceOf(result.errorValue, JWTValidationError);
});

test("signJWT() rejects invalid duration strings with JWTFormatError", async () => {
    await assertRejects(() => signJWT({}, secret, { expiresIn: "1y" }), JWTFormatError);
    const result = await signJWTSafe({}, secret, { expiresIn: "1y" });
    assert(result.isErr());
    assertInstanceOf(result.errorValue, JWTFormatError);
});

test("signJWT() rejects payloads that are not objects", async () => {
    await assertRejects(() => signJWT(null as unknown as Record<string, unknown>, secret), JWTFormatError);
});

// --- No shared or caller state mutation ---

test("signJWT() does not mutate the caller's payload", async () => {
    const payload = { a: 1 };
    const jwt = await signJWT(payload, secret, { expiresIn: "1h", notBefore: "0s" });
    assertEquals(payload, { a: 1 });
    const decoded = await validateJWT(jwt, secret);
    assert(typeof decoded.exp === "number" && typeof decoded.iat === "number");
});

test("signJWT() keeps the caller's iat, including 0", async () => {
    const jwt = await signJWT({ iat: 0 }, secret);
    assertEquals((await validateJWT(jwt, secret)).iat, 0);
});

test("generateKeyPair() does not mutate the shared algorithm mapping", async () => {
    await generateKeyPair({ algorithm: "RS256", modulusLength: 2048 });
    await generateKeyPair("PS256");
    assertEquals({ ...algorithmMapping.RS256 }, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" });
    assertEquals({ ...algorithmMapping.PS256 }, { name: "RSA-PSS", hash: "SHA-256" });
    assert(Object.isFrozen(algorithmMapping.RS256));
});

// --- PEM import/export ---

test("importPEMKey() tolerates surrounding whitespace, CRLF line endings and surrounding text", async () => {
    const { publicKey, privateKey } = await generateKeyPair("ES256");
    const publicPem = await exportPEMKey(publicKey);
    const privatePem = await exportPEMKey(privateKey);
    const variants = [
        `${publicPem}\n`,
        `\n  ${publicPem}\n\n`,
        publicPem.replace(/\n/g, "\r\n"),
        `Comment line\n${publicPem}\ntrailer`,
    ];
    for (const pem of variants) {
        assertEquals((await importPEMKey(pem, "ES256")).type, "public");
    }
    assertEquals((await importPEMKey(`${privatePem}\n`, "ES256")).type, "private");

    // Keys imported from PEM still work end to end.
    const jwt = await signJWT({ a: 1 }, await importPEMKey(`${privatePem}\n`, "ES256"));
    assertEquals((await validateJWT(jwt, await importPEMKey(`${publicPem}\n`, "ES256"))).a, 1);
});

test("importPEMKey() rejects PKCS#1/SEC1 PEM types with a clear JWTFormatError", async () => {
    for (const label of ["RSA PRIVATE KEY", "EC PRIVATE KEY", "RSA PUBLIC KEY", "CERTIFICATE"]) {
        const pem = `-----BEGIN ${label}-----\nAAAA\n-----END ${label}-----\n`;
        const error = await assertRejects(() => importPEMKey(pem, "RS256"), JWTFormatError);
        assertStringIncludes(error.message, label);
    }
});

test("importPEMKey() wraps malformed key data and missing files in JWTFormatError", async () => {
    const garbage = "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----";
    await assertRejects(() => importPEMKey(garbage, "ES256"), JWTFormatError);
    await assertRejects(() => importPEMKey("./does-not-exist-9f2c1.pem", "ES256"), JWTFormatError);
    const result = await importPEMKeySafe(garbage, "ES256");
    assert(result.isErr());
    assertInstanceOf(result.errorValue, JWTFormatError);
});

test("exportPEMKey() rejects secret keys and non-extractable keys with JWT errors", async () => {
    const hmacKey = await generateKey(secret);
    await assertRejects(() => exportPEMKey(hmacKey), JWTUnsupportedAlgorithmError);

    const { publicKey } = await generateKeyPair("ES256");
    const nonExtractable = await importPEMKey(await exportPEMKey(publicKey), "ES256");
    await assertRejects(() => exportPEMKey(nonExtractable), JWTFormatError);
});

// --- JOSE header validation ---

test("validateJWT() rejects a header 'alg' that does not match the key", async () => {
    for (const alg of ["none", "HS512", "RS256", "hs256"]) {
        const jwt = await forgeHS256(b64json({ alg, typ: "JWT" }), b64json({ a: 1 }));
        await assertRejects(() => validateJWT(jwt, secret), JWTInvalidHeaderError);
    }
});

test("validateJWT() rejects a missing or non-string 'alg' header", async () => {
    for (const header of [{ typ: "JWT" }, { alg: 256 }, { alg: null }]) {
        const jwt = await forgeHS256(b64json(header), b64json({ a: 1 }));
        await assertRejects(() => validateJWT(jwt, secret), JWTInvalidHeaderError);
    }
});

test("validateJWT() rejects headers that are not JSON objects", async () => {
    const jwt = await forgeHS256(b64url(encoder.encode("garbage")), b64json({ a: 1 }));
    await assertRejects(() => validateJWT(jwt, secret), JWTParseError);
});

test("validateJWT() rejects critical header extensions (RFC 7515 4.1.11)", async () => {
    for (const crit of [["exp"], ["b64"], [], "b64"]) {
        const jwt = await forgeHS256(b64json({ alg: "HS256", crit, b64: false, exp: 1 }), b64json({ a: 1 }));
        await assertRejects(() => validateJWT(jwt, secret), JWTInvalidHeaderError);
    }
});

test("validateJWT() checks 'typ' only when requested, case-insensitively and ignoring 'application/'", async () => {
    const jwt = await signJWT({ a: 1 }, secret, { additionalHeaderClaims: { typ: "at+jwt" } });
    assertEquals((await validateJWT(jwt, secret)).a, 1);
    assertEquals((await validateJWT(jwt, secret, { typ: "at+jwt" })).a, 1);
    assertEquals((await validateJWT(jwt, secret, { typ: "application/AT+JWT" })).a, 1);
    await assertRejects(() => validateJWT(jwt, secret, { typ: "JWT" }), JWTInvalidHeaderError);

    const untyped = await forgeHS256(b64json({ alg: "HS256" }), b64json({ a: 1 }));
    await assertRejects(() => validateJWT(untyped, secret, { typ: "JWT" }), JWTInvalidHeaderError);
});

test("validateJWT() rejects RSA public key confusion (HS256 signed with the public key bytes)", async () => {
    const { publicKey } = await generateKeyPair("RS256");
    const pem = await exportPEMKey(publicKey);
    const hmacKey = await crypto.subtle.importKey(
        "raw",
        encoder.encode(pem),
        { name: "HMAC", hash: "SHA-256" },
        false,
        [
            "sign",
        ],
    );
    const data = `${b64json({ alg: "HS256", typ: "JWT" })}.${b64json({ admin: true })}`;
    const signature = b64url(new Uint8Array(await crypto.subtle.sign("HMAC", hmacKey, encoder.encode(data))));
    await assertRejects(() => validateJWT(`${data}.${signature}`, publicKey), JWTValidationError);
});

// --- Unchanged security properties ---

test("validateJWT() still rejects a tampered signature", async () => {
    const jwt = await signJWT({ a: 1 }, secret);
    const [header, payload] = jwt.split(".");
    const otherSignature = (await signJWT({ a: 2 }, secret)).split(".")[2];
    await assertRejects(() => validateJWT(`${header}.${payload}.${otherSignature}`, secret), JWTValidationError);
});

// --- Unsecured JWTs (2.0) ---

test("validateJWT() requires allowUnsecured for unsecured JWTs", async () => {
    const unsecured = await signJWT({ admin: true }, false);
    await assertRejects(() => validateJWT(unsecured, false), JWTValidationError, "allowUnsecured");
    assertEquals((await validateJWT(unsecured, false, { allowUnsecured: true })).admin, true);
    const safe = await validateJWTSafe(unsecured, false);
    assert(safe.isErr());
});

test("validateJWT() with key false only accepts alg 'none' with an empty signature", async () => {
    const options = { allowUnsecured: true };
    // A signed token must not be accepted as "unsecured" by ignoring its signature.
    const signed = await signJWT({ admin: true }, secret);
    await assertRejects(() => validateJWT(signed, false, options), JWTInvalidHeaderError);

    // alg "none" with a signature appended is not an unsecured JWT either.
    const unsecured = await signJWT({ admin: true }, false);
    await assertRejects(() => validateJWT(`${unsecured}c2ln`, false, options), JWTValidationError);

    // Header values other than exactly "none" are rejected.
    for (const alg of ["None", "NONE", "HS256"]) {
        const jwt = `${b64json({ alg, typ: "JWT" })}.${b64json({ admin: true })}.`;
        await assertRejects(() => validateJWT(jwt, false, options), JWTInvalidHeaderError);
    }
});

test('the "none" string key is rejected instead of selecting unsecured JWTs', async () => {
    const unsecured = await signJWT({ admin: true }, false);
    await assertRejects(() => validateJWT(unsecured, "none", { allowUnsecured: true }), JWTUnsupportedAlgorithmError);
    await assertRejects(() => signJWT({ admin: true }, "none"), JWTUnsupportedAlgorithmError);
});

test("signJWT() with key false refuses a conflicting algorithm option", async () => {
    await assertRejects(() => signJWT({}, false, { algorithm: "HS256" }), JWTAlgorithmMismatchError);
    const jwt = await signJWT({}, false, { algorithm: "none" });
    assertEquals(unsafeParseJOSEHeader(jwt).alg, "none");
    assert(jwt.endsWith("."));
});

test("validateJWT() rejects a non-numeric clockSkewLeewaySeconds instead of skipping the exp check", async () => {
    const expired = await forgePayload({ exp: nowSeconds() - 3600 });
    for (const leeway of ["60", NaN, Infinity, -1]) {
        const options = { clockSkewLeewaySeconds: leeway as unknown as number };
        await assertRejects(() => validateJWT(expired, secret, options), JWTValidationError, "clockSkewLeewaySeconds");
    }
    // Explicitly unset leeway behaves as 0.
    const valid = await forgePayload({ exp: nowSeconds() + 3600 });
    const unset = { clockSkewLeewaySeconds: null as unknown as number };
    assertEquals(typeof (await validateJWT(valid, secret, unset)).exp, "number");
});

test("validateJWT() rejects a non-finite or negative numeric maxTokenAge", async () => {
    const jwt = await forgePayload({ iat: nowSeconds() });
    for (const maxTokenAge of [NaN, Infinity, -5]) {
        await assertRejects(() => validateJWT(jwt, secret, { maxTokenAge }), JWTValidationError, "maxTokenAge");
    }
});

test("key false ignores an empty algorithm option, like other keys do", async () => {
    for (const algorithm of ["", null, undefined]) {
        const options = { algorithm: algorithm as unknown as string };
        const jwt = await signJWT({ a: 1 }, false, options);
        assertEquals((await validateJWT(jwt, false, { ...options, allowUnsecured: true })).a, 1);
    }
});

test("exportPEMKey() and importPEMKey() write and read PEM files", async () => {
    const { tmpdir } = await import("node:os");
    const { join } = await import("node:path");
    const { readFile, rm, stat } = await import("node:fs/promises");
    const path = join(tmpdir(), `cross-jwt-test-${crypto.randomUUID()}.pem`);
    try {
        const { privateKey, publicKey } = await generateKeyPair("ES256");
        const pem = await exportPEMKey(privateKey, path);
        assertEquals(new TextDecoder().decode(await readFile(path)), pem);
        if (globalThis.process?.platform !== "win32") {
            // Private keys are written readable by the owner only by default.
            assertEquals((await stat(path)).mode & 0o777, 0o600);
        }
        const jwt = await signJWT({ sub: "file" }, await importPEMKey(path, "ES256"));
        assertEquals((await validateJWT(jwt, publicKey)).sub, "file");
    } finally {
        await rm(path, { force: true });
    }
});
