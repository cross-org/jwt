// Tests for JWK import/export, key resolvers and JWK sets.
import { assert, assertEquals, assertRejects } from "@std/assert";
import { test } from "@cross/test";
import {
    createLocalJWKSet,
    createRemoteJWKSet,
    exportJWK,
    generateKey,
    generateKeyPair,
    importJWK,
    importJWKSafe,
    JWTAlgorithmMismatchError,
    JWTFormatError,
    JWTInvalidHeaderError,
    JWTUnsupportedAlgorithmError,
    JWTValidationError,
    signJWT,
    validateJWT,
    validateJWTSafe,
} from "./mod.ts";
import type { JWK, KeyResolver, SupportedKeyPairAlgorithms } from "./mod.ts";

const secret = "mySuperSecretAtLeast32CharsLong!";

async function keyPairWithJWK(alg: SupportedKeyPairAlgorithms, kid?: string) {
    const { privateKey, publicKey } = await generateKeyPair(alg);
    return { privateKey, publicKey, jwk: await exportJWK(publicKey, kid) };
}

/** A fetch stub serving a mutable JWK set and counting requests. */
function jwksServer(initial: { keys: JWK[] }) {
    const state = { body: initial as unknown, status: 200, requests: 0 };
    const fetchStub = (_input: string | URL | Request, _init?: RequestInit) => {
        state.requests++;
        return Promise.resolve(new Response(JSON.stringify(state.body), { status: state.status }));
    };
    return { state, fetch: fetchStub as typeof fetch };
}

// --- importJWK / exportJWK ---

test("exportJWK() and importJWK() round-trip all asymmetric algorithms", async () => {
    for (const alg of ["RS256", "PS384", "ES256", "ES384", "ES512", "EdDSA"] as const) {
        const { privateKey, publicKey } = await generateKeyPair(alg);
        const publicJwk = await exportJWK(publicKey, "key-1");
        const privateJwk = await exportJWK(privateKey);
        assertEquals(publicJwk.alg, alg);
        assertEquals(publicJwk.kid, "key-1");
        assertEquals(publicJwk.use, "sig");
        assertEquals(publicJwk.d, undefined);

        const jwt = await signJWT({ alg }, await importJWK(privateJwk));
        assertEquals((await validateJWT(jwt, await importJWK(publicJwk))).alg, alg);
    }
});

test("importJWK() imports HMAC secrets and enforces their minimum length", async () => {
    const jwk = await exportJWK(
        await crypto.subtle.importKey(
            "raw",
            new TextEncoder().encode(secret),
            { name: "HMAC", hash: "SHA-256" },
            true,
            [
                "sign",
            ],
        ),
    );
    assertEquals(jwk.alg, "HS256");
    const key = await importJWK(jwk);
    const jwt = await signJWT({ a: 1 }, key);
    assertEquals((await validateJWT(jwt, await generateKey(secret))).a, 1);

    await assertRejects(() => importJWK({ kty: "oct", k: "c2hvcnQ", alg: "HS256" }), JWTFormatError);
});

test("importJWK() requires an algorithm and checks it against alg, kty and crv", async () => {
    const { jwk } = await keyPairWithJWK("ES256");
    const { alg: _alg, ...withoutAlg } = jwk;
    await assertRejects(() => importJWK(withoutAlg), JWTUnsupportedAlgorithmError);
    assertEquals((await importJWK(withoutAlg, "ES256")).type, "public");
    await assertRejects(() => importJWK(jwk, "ES384"), JWTAlgorithmMismatchError);
    await assertRejects(() => importJWK(withoutAlg, "ES384"), JWTAlgorithmMismatchError);
    await assertRejects(() => importJWK(withoutAlg, "RS256"), JWTAlgorithmMismatchError);
    await assertRejects(() => importJWK(withoutAlg, "HS256"), JWTAlgorithmMismatchError);
    await assertRejects(() => importJWK({ ...jwk, use: "enc" }), JWTFormatError);
    await assertRejects(() => importJWK({ ...jwk, x: "not base64url!" }), JWTFormatError);
    await assertRejects(() => importJWK({ ...jwk, alg: "none" }), JWTUnsupportedAlgorithmError);
    const result = await importJWKSafe(withoutAlg);
    assert(result.isErr());
});

test("exportJWK() rejects non-extractable keys with JWTFormatError", async () => {
    const { jwk } = await keyPairWithJWK("ES256");
    const nonExtractable = await importJWK(jwk);
    await assertRejects(() => exportJWK(nonExtractable), JWTFormatError);
});

// --- Key resolvers ---

test("validateJWT() accepts a key resolver and passes it the header", async () => {
    const { privateKey, publicKey } = await generateKeyPair("ES256");
    const jwt = await signJWT({ a: 1 }, privateKey, { additionalHeaderClaims: { kid: "k1" } });
    let seenKid: unknown;
    const resolver: KeyResolver = (header) => {
        seenKid = header.kid;
        return publicKey;
    };
    assertEquals((await validateJWT(jwt, resolver)).a, 1);
    assertEquals(seenKid, "k1");
    const result = await validateJWTSafe(jwt, resolver);
    assert(result.isOk());
});

test("validateJWT() rejects resolvers that fail or return something other than a key", async () => {
    const jwt = await signJWT({ a: 1 }, secret);
    for (const value of [false, "none", secret, null, undefined]) {
        const resolver = (() => value) as unknown as KeyResolver;
        await assertRejects(() => validateJWT(jwt, resolver), JWTValidationError);
    }
    const failing: KeyResolver = () => Promise.reject(new Error("boom"));
    await assertRejects(() => validateJWT(jwt, failing), JWTValidationError);
});

// --- Local JWK sets ---

test("createLocalJWKSet() selects keys by kid and alg", async () => {
    const a = await keyPairWithJWK("ES256", "a");
    const b = await keyPairWithJWK("ES256", "b");
    const r = await keyPairWithJWK("RS256", "r");
    const jwks = createLocalJWKSet({ keys: [a.jwk, b.jwk, r.jwk] });

    const tokenB = await signJWT({ who: "b" }, b.privateKey, { additionalHeaderClaims: { kid: "b" } });
    assertEquals((await validateJWT(tokenB, jwks)).who, "b");

    // Without a kid, a key is selected when exactly one matches the alg.
    const tokenR = await signJWT({ who: "r" }, r.privateKey);
    assertEquals((await validateJWT(tokenR, jwks)).who, "r");

    // Without a kid and with several matching keys, the token is rejected.
    const tokenA = await signJWT({ who: "a" }, a.privateKey);
    await assertRejects(() => validateJWT(tokenA, jwks), JWTValidationError);

    // A kid pointing at a key of the wrong type does not match.
    const wrongKid = await signJWT({}, r.privateKey, { additionalHeaderClaims: { kid: "a" } });
    await assertRejects(() => validateJWT(wrongKid, jwks), JWTValidationError);

    // A token signed by another key with a known kid fails verification.
    const other = await generateKeyPair("ES256");
    const forged = await signJWT({}, other.privateKey, { additionalHeaderClaims: { kid: "a" } });
    await assertRejects(() => validateJWT(forged, jwks), JWTValidationError);
});

test("createLocalJWKSet() never selects symmetric keys or unsecured tokens", async () => {
    const hmacJwk: JWK = { kty: "oct", k: btoa(secret).replace(/=/g, ""), alg: "HS256", kid: "h" };
    const jwks = createLocalJWKSet({ keys: [hmacJwk] });
    const hsToken = await signJWT({}, secret, { additionalHeaderClaims: { kid: "h" } });
    await assertRejects(() => validateJWT(hsToken, jwks), JWTInvalidHeaderError);
    const unsecured = await signJWT({}, false);
    await assertRejects(() => validateJWT(unsecured, jwks), JWTInvalidHeaderError);
});

test("createLocalJWKSet() ignores private key members in the set", async () => {
    const { privateKey } = await generateKeyPair("ES256");
    const privateJwk = { ...(await exportJWK(privateKey, "p")) };
    const jwks = createLocalJWKSet({ keys: [privateJwk] });
    const jwt = await signJWT({ a: 1 }, privateKey, { additionalHeaderClaims: { kid: "p" } });
    assertEquals((await validateJWT(jwt, jwks)).a, 1);
});

test("createLocalJWKSet() rejects malformed sets", () => {
    for (const value of [null, {}, { keys: "x" }, { keys: [1] }]) {
        let threw = false;
        try {
            createLocalJWKSet(value as never);
        } catch (error) {
            threw = error instanceof JWTFormatError;
        }
        assert(threw);
    }
});

// --- Remote JWK sets ---

test("createRemoteJWKSet() fetches once, caches, and refetches on an unknown kid after the cooldown", async () => {
    const k1 = await keyPairWithJWK("ES256", "k1");
    const k2 = await keyPairWithJWK("ES256", "k2");
    const server = jwksServer({ keys: [k1.jwk] });
    const jwks = createRemoteJWKSet("https://issuer.example/jwks", { fetch: server.fetch, cooldownDuration: 0 });

    const t1 = await signJWT({ n: 1 }, k1.privateKey, { additionalHeaderClaims: { kid: "k1" } });
    assertEquals((await validateJWT(t1, jwks)).n, 1);
    assertEquals((await validateJWT(t1, jwks)).n, 1);
    assertEquals(server.state.requests, 1);

    // Key rotation: the new key is picked up by refetching.
    server.state.body = { keys: [k1.jwk, k2.jwk] };
    const t2 = await signJWT({ n: 2 }, k2.privateKey, { additionalHeaderClaims: { kid: "k2" } });
    assertEquals((await validateJWT(t2, jwks)).n, 2);
    assertEquals(server.state.requests, 2);
});

test("createRemoteJWKSet() respects the cooldown for unknown kids", async () => {
    const k1 = await keyPairWithJWK("ES256", "k1");
    const server = jwksServer({ keys: [k1.jwk] });
    const jwks = createRemoteJWKSet("https://issuer.example/jwks", { fetch: server.fetch, cooldownDuration: 60_000 });
    const unknown = await signJWT({}, k1.privateKey, { additionalHeaderClaims: { kid: "nope" } });
    for (let i = 0; i < 5; i++) {
        await assertRejects(() => validateJWT(unknown, jwks), JWTValidationError);
    }
    assertEquals(server.state.requests, 1);
});

test("createRemoteJWKSet() shares one request between concurrent validations", async () => {
    const k1 = await keyPairWithJWK("ES256", "k1");
    const server = jwksServer({ keys: [k1.jwk] });
    const jwks = createRemoteJWKSet("https://issuer.example/jwks", { fetch: server.fetch });
    const jwt = await signJWT({ a: 1 }, k1.privateKey, { additionalHeaderClaims: { kid: "k1" } });
    await Promise.all([validateJWT(jwt, jwks), validateJWT(jwt, jwks), validateJWT(jwt, jwks)]);
    assertEquals(server.state.requests, 1);
});

test("createRemoteJWKSet() reports HTTP errors and malformed sets as JWT errors", async () => {
    const k1 = await keyPairWithJWK("ES256", "k1");
    const jwt = await signJWT({}, k1.privateKey, { additionalHeaderClaims: { kid: "k1" } });

    const failing = jwksServer({ keys: [] });
    failing.state.status = 500;
    await assertRejects(
        () => validateJWT(jwt, createRemoteJWKSet("https://issuer.example/jwks", { fetch: failing.fetch })),
        JWTValidationError,
    );

    const malformed = jwksServer({ keys: [] });
    malformed.state.body = { notKeys: true };
    await assertRejects(
        () => validateJWT(jwt, createRemoteJWKSet("https://issuer.example/jwks", { fetch: malformed.fetch })),
        JWTFormatError,
    );

    const offline = (() => Promise.reject(new TypeError("network down"))) as unknown as typeof fetch;
    await assertRejects(
        () => validateJWT(jwt, createRemoteJWKSet("https://issuer.example/jwks", { fetch: offline })),
        JWTValidationError,
    );
});

test("createRemoteJWKSet() requires https except for localhost", () => {
    for (const url of ["http://issuer.example/jwks", "ftp://issuer.example/jwks", "not a url"]) {
        let threw = false;
        try {
            createRemoteJWKSet(url);
        } catch (error) {
            threw = error instanceof JWTFormatError;
        }
        assert(threw, url);
    }
    createRemoteJWKSet("http://localhost:8080/jwks");
});
