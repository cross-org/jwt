// Tests for claim validation options: issuer, audience, subject, requiredClaims, maxTokenAge and algorithms.
import { assertEquals, assertRejects } from "@std/assert";
import { test } from "@cross/test";
import {
    generateKeyPair,
    JWTAlgorithmMismatchError,
    JWTClaimValidationError,
    JWTExpiredError,
    JWTRequiredClaimMissingError,
    signJWT,
    validateJWT,
} from "./mod.ts";

const secret = "mySuperSecretAtLeast32CharsLong!";
const nowSeconds = () => Math.floor(Date.now() / 1000);

test("issuer: accepts a matching 'iss' (single or list) and rejects others", async () => {
    const jwt = await signJWT({ iss: "https://issuer.example" }, secret);
    assertEquals((await validateJWT(jwt, secret, { issuer: "https://issuer.example" })).iss, "https://issuer.example");
    assertEquals(
        (await validateJWT(jwt, secret, { issuer: ["https://other.example", "https://issuer.example"] })).iss,
        "https://issuer.example",
    );
    const error = await assertRejects(
        () => validateJWT(jwt, secret, { issuer: "https://evil.example" }),
        JWTClaimValidationError,
    );
    assertEquals(error.claim, "iss");
});

test("issuer: a missing or non-string 'iss' is rejected", async () => {
    await assertRejects(
        () => signJWT({}, secret).then((jwt) => validateJWT(jwt, secret, { issuer: "a" })),
        JWTRequiredClaimMissingError,
    );
    const jwt = await signJWT({ iss: ["a"] as unknown as string }, secret);
    await assertRejects(() => validateJWT(jwt, secret, { issuer: "a" }), JWTClaimValidationError);
});

test("audience: matches a string or any entry of an array 'aud'", async () => {
    const single = await signJWT({ aud: "api" }, secret);
    const multiple = await signJWT({ aud: ["web", "api"] }, secret);
    assertEquals((await validateJWT(single, secret, { audience: "api" })).aud, "api");
    assertEquals((await validateJWT(multiple, secret, { audience: "api" })).aud, ["web", "api"]);
    assertEquals((await validateJWT(multiple, secret, { audience: ["admin", "web"] })).aud, ["web", "api"]);
    await assertRejects(() => validateJWT(multiple, secret, { audience: "admin" }), JWTClaimValidationError);
    await assertRejects(
        () => signJWT({}, secret).then((jwt) => validateJWT(jwt, secret, { audience: "api" })),
        JWTRequiredClaimMissingError,
    );
});

test("audience: non-string audience entries never match", async () => {
    const jwt = await signJWT({ aud: [1, { api: true }] as unknown as string[] }, secret);
    await assertRejects(() => validateJWT(jwt, secret, { audience: "1" }), JWTClaimValidationError);
});

test("subject: 'sub' must equal the expected subject", async () => {
    const jwt = await signJWT({ sub: "user-1" }, secret);
    assertEquals((await validateJWT(jwt, secret, { subject: "user-1" })).sub, "user-1");
    await assertRejects(() => validateJWT(jwt, secret, { subject: "user-2" }), JWTClaimValidationError);
});

test("requiredClaims: every listed claim must be present", async () => {
    const jwt = await signJWT({ jti: "abc", custom: false }, secret);
    assertEquals((await validateJWT(jwt, secret, { requiredClaims: ["jti", "custom", "iat"] })).jti, "abc");
    const error = await assertRejects(
        () => validateJWT(jwt, secret, { requiredClaims: ["jti", "exp"] }),
        JWTRequiredClaimMissingError,
    );
    assertEquals(error.message, "Missing required claim: exp");
});

test("maxTokenAge: rejects tokens issued too long ago, or in the future", async () => {
    const fresh = await signJWT({}, secret);
    assertEquals(typeof (await validateJWT(fresh, secret, { maxTokenAge: "5m" })).iat, "number");

    const old = await signJWT({ iat: nowSeconds() - 3600 }, secret);
    await assertRejects(() => validateJWT(old, secret, { maxTokenAge: "30m" }), JWTExpiredError);
    await assertRejects(() => validateJWT(old, secret, { maxTokenAge: 1800 }), JWTExpiredError);
    assertEquals(typeof (await validateJWT(old, secret, { maxTokenAge: "2h" })).iat, "number");

    const future = await signJWT({ iat: nowSeconds() + 3600 }, secret);
    await assertRejects(() => validateJWT(future, secret, { maxTokenAge: "1h" }), JWTClaimValidationError);

    const noIat = await signJWT({}, secret, { setIat: false });
    await assertRejects(() => validateJWT(noIat, secret, { maxTokenAge: "1h" }), JWTRequiredClaimMissingError);
});

test("algorithms: the key's algorithm must be allowed", async () => {
    const { privateKey, publicKey } = await generateKeyPair("ES256");
    const jwt = await signJWT({ a: 1 }, privateKey);
    assertEquals((await validateJWT(jwt, publicKey, { algorithms: ["ES256", "RS256"] })).a, 1);
    await assertRejects(() => validateJWT(jwt, publicKey, { algorithms: ["RS256"] }), JWTAlgorithmMismatchError);
});

test("algorithms: leaving out 'none' blocks unsecured validation", async () => {
    const unsecured = await signJWT({ admin: true }, false);
    await assertRejects(
        () => validateJWT(unsecured, false, { allowUnsecured: true, algorithms: ["HS256"] }),
        JWTAlgorithmMismatchError,
    );
    const payload = await validateJWT(unsecured, false, { allowUnsecured: true, algorithms: ["HS256", "none"] });
    assertEquals(payload.admin, true);
});
