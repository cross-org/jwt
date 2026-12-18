import { assertEquals, assertRejects } from "@std/assert";
import { test } from "@cross/test";
import {
    exportPEMKey,
    generateKey,
    generateKeyPair,
    importPEMKey,
    signJWT,
    unsafeParseJOSEHeader,
    unsafeParseJWT,
    validateJWT,
} from "./mod.ts";
import { JWTAmbiguousClaimError, JWTFormatError, JWTNotYetValidError, JWTValidationError } from "./src/errors/index.ts";
import type { SupportedKeyAlgorithms, SupportedKeyPairAlgorithms } from "./src/crypto/keys.ts";
import type { JOSEHeader } from "./mod.ts";
import { encodeBase64Url } from "@std/encoding/base64url";

test("signJWT() and validateJWT() with HMAC algorithms", async () => {
    for (const algorithm of ["HS256", "HS384", "HS512"]) {
        const secret =
            `my_strong_secretmy_strong_secretmy_strong_secretmy_strong_secretmy_strong_secretmy_strong_${algorithm}`;
        const key = await generateKey(secret, algorithm as SupportedKeyAlgorithms);
        const payload = { foo: `bar_${algorithm}` };
        const jwtString = await signJWT(payload, key, { algorithm });
        const decodedPayload = await validateJWT(jwtString, key, { algorithm });
        assertEquals(decodedPayload.foo, payload.foo);
    }
});

test("signJWT() and validateJWT() with RSA algorithms", async () => {
    for (const algorithm of ["RS256", "RS384", "RS512"]) {
        const { privateKey, publicKey } = await generateKeyPair(algorithm as SupportedKeyPairAlgorithms);
        const payload = { foo: `bar_${algorithm}` };
        const jwtString = await signJWT(payload, privateKey, { algorithm });
        const decodedPayload = await validateJWT(jwtString, publicKey, { algorithm });
        assertEquals(decodedPayload.foo, payload.foo);
    }
});

test("signJWT() and validateJWT() with ECDSA algorithms", async () => {
    for (const algorithm of ["ES256", "ES384", "ES512"]) {
        const { privateKey, publicKey } = await generateKeyPair(algorithm as SupportedKeyPairAlgorithms);
        const payload = { foo: `bar_${algorithm}` };
        const jwtString = await signJWT(payload, privateKey, { algorithm });
        const decodedPayload = await validateJWT(jwtString, publicKey, { algorithm });
        assertEquals(decodedPayload.foo, payload.foo);
    }
});

test("signJWT() and validateJWT() with EdDSA (Ed25519)", async () => {
    const { privateKey, publicKey } = await generateKeyPair("EdDSA");
    const jwtString = await signJWT({ foo: "bar_EdDSA" }, privateKey);
    assertEquals(unsafeParseJOSEHeader(jwtString).alg, "EdDSA");
    const decodedPayload = await validateJWT(jwtString, publicKey, { algorithm: "EdDSA" });
    assertEquals(decodedPayload.foo, "bar_EdDSA");
});

test("ES512 and EdDSA keys round-trip through PEM and produce RFC-sized signatures", async () => {
    for (const [algorithm, signatureBytes] of [["ES512", 132], ["EdDSA", 64]] as const) {
        const { privateKey, publicKey } = await generateKeyPair(algorithm);
        const importedPrivate = await importPEMKey(await exportPEMKey(privateKey), algorithm);
        const importedPublic = await importPEMKey(await exportPEMKey(publicKey), algorithm);
        const jwtString = await signJWT({ foo: algorithm }, importedPrivate);
        assertEquals(unsafeParseJOSEHeader(jwtString).alg, algorithm);
        assertEquals((await validateJWT(jwtString, importedPublic)).foo, algorithm);
        const signature = jwtString.split(".")[2];
        assertEquals(Math.floor(signature.length * 3 / 4), signatureBytes);
    }
});

test("signJWT() and validateJWT() with RSA-PPS algorithms", async () => {
    for (const algorithm of ["PS256", "PS384", "PS512"]) {
        const { privateKey, publicKey } = await generateKeyPair(algorithm as SupportedKeyPairAlgorithms);
        const payload = { foo: `bar_${algorithm}` };
        const jwtString = await signJWT(payload, privateKey, { algorithm });
        const decodedPayload = await validateJWT(jwtString, publicKey, { algorithm });
        assertEquals(decodedPayload.foo, payload.foo);
    }
});

test("validateJWT() throws JWTFormatError on invalid jwt structure", async () => {
    const secret = "mySuperSecretAtLeast32CharsLong!";
    const payload = { foo: "bar" };
    let jwtString = await signJWT(payload, secret);

    // Add extra period
    jwtString += ".extraPart";
    await assertRejects(() => validateJWT(jwtString, secret), JWTFormatError);
});

test("validateJWT() throws JWTValidationError on incorrect key", async () => {
    const secret = "mySuperSecretAtLeast32CharsLong!";
    const jwtString = await signJWT({ foo: "bar" }, secret);

    await assertRejects(
        () => validateJWT(jwtString, "incorrect_keyincorrect_keyincorrect_keyincorrect_key"),
        JWTValidationError,
    );
});

test("validateJWT() throws JWTFormatError on invalid Base64URL", async () => {
    const secret = "mySuperSecretAtLeast32CharsLong!";
    const payload = { foo: "bar" };
    let jwtString = await signJWT(payload, secret);
    const parts = jwtString.split(".");

    // Tamper with the header
    const tamperedHeader = parts[0] + "A";
    jwtString = [tamperedHeader, parts[1], parts[2]].join(".");
    await assertRejects(() => validateJWT(jwtString, secret), JWTFormatError);
});

test("validateJWT() throws JWTValidationError on tampered payload ", async () => {
    const secret = "mySuperSecretAtLeast32CharsLong!";
    const payload = { foo: "bar" };
    let jwtString = await signJWT(payload, secret);
    const parts = jwtString.split(".");

    // Tamper with the payload, keeping it validly encoded so that signature verification is what fails
    const tamperedPayload = encodeBase64Url(new TextEncoder().encode(JSON.stringify({ foo: "baz" })));
    jwtString = [parts[0], tamperedPayload, parts[2]].join(".");
    await assertRejects(() => validateJWT(jwtString, secret), JWTValidationError);

    // Truncating the payload leaves non-canonical base64url, which is rejected before verification
    const truncatedPayload = parts[1].slice(0, -2);
    await assertRejects(() => validateJWT([parts[0], truncatedPayload, parts[2]].join("."), secret), JWTFormatError);
});

// Tests for JWTAmbiguousClaimError
test("signJWT() throws JWTAmbiguousClaimError with 'expiresIn' and 'exp'", async () => {
    const secret = "mySuperSecretAtLeast32CharsLong!";
    const payload = { foo: "bar", exp: 1234567890 }; // Explicit exp

    await assertRejects(
        () => signJWT(payload, secret, { expiresIn: "1h" }), // Also using expiresIn
        JWTAmbiguousClaimError,
    );
});

test("signJWT() throws JWTAmbiguousClaimError with 'notBefore' and 'nbf'", async () => {
    const secret = "mySuperSecretAtLeast32CharsLong!";
    const payload = { foo: "bar", nbf: 1234567890 }; // Explicit nbf

    await assertRejects(
        () => signJWT(payload, secret, { notBefore: "5m" }), // Also using notBefore
        JWTAmbiguousClaimError,
    );
});

test("signJWT() works with 'expiresIn' only", async () => {
    const secret = "mySuperSecretAtLeast32CharsLong!";
    const payload = { foo: "bar" };

    const jwt = await signJWT(payload, secret, { expiresIn: "1h" });
    const decoded = await validateJWT(jwt, secret);
    assertEquals(typeof decoded.exp, "number");
});

test("signJWT() works with 'notBefore' only", async () => {
    const secret = "mySuperSecretAtLeast32CharsLong!";
    const payload = { foo: "bar" };

    const jwt = await signJWT(payload, secret, { notBefore: "5m" });
    assertEquals(typeof unsafeParseJWT(jwt).nbf, "number");
    // A present 'nbf' is always checked: the token is not valid for another 5 minutes.
    await assertRejects(() => validateJWT(jwt, secret), JWTNotYetValidError);

    // Within the clock skew leeway (60s by default) it is accepted.
    const soon = await signJWT(payload, secret, { notBefore: "30s" });
    const decoded = await validateJWT(soon, secret);
    assertEquals(typeof decoded.nbf, "number");
});

test("signJWT() supports additional header claims", async () => {
    const algorithm: SupportedKeyPairAlgorithms = "RS256";
    const { privateKey, publicKey } = await generateKeyPair(algorithm);
    const payload = { foo: "bar", baz: 42 };
    const jwtString = await signJWT(payload, privateKey, {
        algorithm: algorithm,
        additionalHeaderClaims: { typ: "JOSE", kid: "abc123", someOther: [1, 2, 3] },
    });

    const unsafeHeader = unsafeParseJOSEHeader(jwtString);
    const unsafePayload = unsafeParseJWT(jwtString);
    const decodedPayload = await validateJWT(jwtString, publicKey, { algorithm });

    // signJWT adds 'iat' to the signed token (but not to the caller's payload object)
    const expectedPayload = { ...payload, iat: decodedPayload.iat };
    assertEquals(unsafePayload, expectedPayload);
    assertEquals(decodedPayload, expectedPayload);
    const expectedHeader: JOSEHeader = { alg: algorithm, typ: "JOSE", kid: "abc123", someOther: [1, 2, 3] };
    assertEquals(unsafeHeader, expectedHeader);
});

test("signJWT() refuses to override the `alg` header claim", async () => {
    const algorithm: SupportedKeyPairAlgorithms = "RS256";
    const { privateKey } = await generateKeyPair(algorithm);
    await assertRejects(
        () => signJWT({ foo: "bar" }, privateKey, { algorithm, additionalHeaderClaims: { alg: "none" } }),
        JWTAmbiguousClaimError,
    );
    // Repeating the actual algorithm is harmless and allowed.
    const jwt = await signJWT({ foo: "bar" }, privateKey, { additionalHeaderClaims: { alg: algorithm } });
    assertEquals(unsafeParseJOSEHeader(jwt).alg, algorithm);
});

test("validateJWT() throws JWTValidationError on stripped token", async () => {
    const algorithm: SupportedKeyPairAlgorithms = "RS256";
    const keyPair = await generateKeyPair(algorithm);

    const payload = { foo: "bar", baz: 42 };

    // Simulates the scenario where the attacker tampered with the body and tries to pass an
    // unsigned token as the real item.
    const jwtString = await signJWT(payload, false);

    await assertRejects(
        () => validateJWT(jwtString, keyPair.publicKey),
        JWTValidationError,
    );
});
