// Tests for ML-DSA (FIPS 204, RFC 9964) post-quantum signatures.
//
// testdata/mldsa.json holds test-only keys and tokens from independent implementations, produced by panva/jose 6.3.0
// (tokens + public JWKs) and OpenSSL 4.1.1 (tokens + PEM keys, the private key both seed-only and OpenSSL's default
// seed + expanded key form).
import { assert, assertEquals, assertRejects, assertStringIncludes } from "@std/assert";
import { test } from "@cross/test";
import {
    createLocalJWKSet,
    exportJWK,
    exportPEMKey,
    generateKeyPair,
    importJWK,
    importPEMKey,
    JWTAlgorithmMismatchError,
    JWTFormatError,
    JWTInvalidHeaderError,
    JWTUnsupportedAlgorithmError,
    JWTValidationError,
    signJWT,
    unsafeParseJOSEHeader,
    validateJWT,
} from "./mod.ts";
import type { JWK, SupportedKeyPairAlgorithms } from "./mod.ts";
import fixtures from "./testdata/mldsa.json" with { type: "json" };

type MLDSA = "ML-DSA-44" | "ML-DSA-65" | "ML-DSA-87";
const levels: MLDSA[] = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"];
/** Signature sizes from FIPS 204, table 2. */
const signatureBytes: Record<MLDSA, number> = { "ML-DSA-44": 2420, "ML-DSA-65": 3309, "ML-DSA-87": 4627 };

const signatureLength = (jwt: string) => {
    const s = jwt.split(".")[2];
    return Math.floor(s.length * 3 / 4);
};

async function runtimeSupportsMLDSA(): Promise<boolean> {
    try {
        await crypto.subtle.generateKey({ name: "ML-DSA-44" }, false, ["sign", "verify"]);
        return true;
    } catch {
        return false;
    }
}

const supported = await runtimeSupportsMLDSA();

test("ML-DSA: unsupported runtimes get JWTUnsupportedAlgorithmError", async () => {
    // Simulate a runtime without ML-DSA, whatever the current runtime supports.
    const subtle = crypto.subtle;
    const original = subtle.generateKey;
    // deno-lint-ignore no-explicit-any
    (subtle as any).generateKey = () => Promise.reject(new DOMException("Unrecognized algorithm", "NotSupportedError"));
    try {
        await assertRejects(() => generateKeyPair("ML-DSA-44"), JWTUnsupportedAlgorithmError);
    } finally {
        // deno-lint-ignore no-explicit-any
        (subtle as any).generateKey = original;
    }
});

if (!supported) {
    console.warn("ML-DSA is not supported by this runtime's WebCrypto: skipping ML-DSA tests.");
} else {
    test("ML-DSA: sign and validate for every parameter set", async () => {
        for (const alg of levels) {
            const { privateKey, publicKey } = await generateKeyPair(alg);
            const jwt = await signJWT({ sub: "pq" }, privateKey, { expiresIn: "5m" });
            assertEquals(unsafeParseJOSEHeader(jwt).alg, alg);
            assertEquals(signatureLength(jwt), signatureBytes[alg]);
            assertEquals((await validateJWT(jwt, publicKey, { algorithms: [alg] })).sub, "pq");
        }
    });

    test("ML-DSA: rejects tampering and parameter set confusion", async () => {
        const k44 = await generateKeyPair("ML-DSA-44");
        const k65 = await generateKeyPair("ML-DSA-65");
        const jwt = await signJWT({ sub: "pq" }, k44.privateKey);

        const [h, p, s] = jwt.split(".");
        const flipped = s[10] === "A" ? "B" : "A";
        await assertRejects(() => validateJWT(`${h}.${p}.${s.slice(0, 10)}${flipped}${s.slice(11)}`, k44.publicKey));
        // A different key of another parameter set must not be tried at all.
        await assertRejects(() => validateJWT(jwt, k65.publicKey), JWTInvalidHeaderError);
        // An unrelated key of the same parameter set fails verification.
        const other = await generateKeyPair("ML-DSA-44");
        await assertRejects(() => validateJWT(jwt, other.publicKey), JWTValidationError);
    });

    test("ML-DSA: PEM round trip, private keys exported as seed-only PKCS#8", async () => {
        for (const alg of levels) {
            const { privateKey, publicKey } = await generateKeyPair(alg);
            const privatePem = await exportPEMKey(privateKey);
            // Seed-only PKCS#8 (RFC 9964 / RFC 9881) is 54 bytes for every parameter set.
            const der = atob(privatePem.replace(/-----[^-]+-----|\s/g, ""));
            assertEquals(der.length, 54);

            const jwt = await signJWT({ sub: alg }, await importPEMKey(privatePem, alg));
            const payload = await validateJWT(jwt, await importPEMKey(await exportPEMKey(publicKey), alg));
            assertEquals(payload.sub, alg);
        }
    });

    test("ML-DSA: JWK export and import use the AKP key type", async () => {
        const { privateKey, publicKey } = await generateKeyPair("ML-DSA-65");
        const publicJwk = await exportJWK(publicKey, "pq-1");
        assertEquals(publicJwk.kty, "AKP");
        assertEquals(publicJwk.alg, "ML-DSA-65");
        assertEquals(publicJwk.kid, "pq-1");
        assertEquals(publicJwk.use, "sig");
        assert(typeof publicJwk.pub === "string" && publicJwk.priv === undefined);

        const privateJwk = await exportJWK(privateKey);
        assert(typeof privateJwk.priv === "string");

        const jwt = await signJWT({ sub: "jwk" }, await importJWK(privateJwk));
        assertEquals((await validateJWT(jwt, await importJWK(publicJwk))).sub, "jwk");

        await assertRejects(() => importJWK(publicJwk, "ML-DSA-44"), JWTAlgorithmMismatchError);
        await assertRejects(() => importJWK({ ...publicJwk, kty: "OKP" }), JWTAlgorithmMismatchError);
        await assertRejects(() => importJWK({ ...publicJwk, pub: "AAAA" }), JWTFormatError);
    });

    test("ML-DSA: JWK sets select AKP keys and never use private members", async () => {
        const pq = await generateKeyPair("ML-DSA-44");
        const ec = await generateKeyPair("ES256");
        const privateJwk = await exportJWK(pq.privateKey, "pq");
        const jwks = createLocalJWKSet({ keys: [await exportJWK(ec.publicKey, "ec"), privateJwk] });

        const jwt = await signJWT({ sub: "set" }, pq.privateKey, { additionalHeaderClaims: { kid: "pq" } });
        assertEquals((await validateJWT(jwt, jwks)).sub, "set");

        // An ML-DSA token pointing at the EC key finds no matching key.
        const wrongKid = await signJWT({ sub: "set" }, pq.privateKey, { additionalHeaderClaims: { kid: "ec" } });
        await assertRejects(() => validateJWT(wrongKid, jwks), JWTValidationError);
    });

    test("ML-DSA interop: tokens signed by panva/jose verify", async () => {
        for (const alg of levels) {
            const { token, jwk } = fixtures.jose[alg];
            const payload = await validateJWT(token, await importJWK(jwk as JWK));
            assertEquals(payload.sub, "jose");
            const viaSet = await validateJWT(token, createLocalJWKSet({ keys: [jwk as JWK] }), { issuer: "interop" });
            assertEquals(viaSet.sub, "jose");
        }
    });

    test("ML-DSA interop: tokens and keys from OpenSSL", async () => {
        for (const alg of levels) {
            const fixture = fixtures.openssl[alg];
            const publicKey = await importPEMKey(fixture.publicPem, alg as SupportedKeyPairAlgorithms);
            assertEquals((await validateJWT(fixture.token, publicKey)).sub, "openssl");

            // OpenSSL's seed-only private key signs tokens that verify with OpenSSL's public key.
            const privateKey = await importPEMKey(fixture.privateSeedPem, alg as SupportedKeyPairAlgorithms);
            const jwt = await signJWT({ sub: "seed" }, privateKey);
            assertEquals((await validateJWT(jwt, publicKey)).sub, "seed");
        }
    });

    test("ML-DSA interop: OpenSSL's default (seed + expanded) private key imports or fails with a hint", async () => {
        const fixture = fixtures.openssl["ML-DSA-44"];
        let privateKey: CryptoKey;
        try {
            privateKey = await importPEMKey(fixture.privateFullPem!, "ML-DSA-44");
        } catch (error) {
            // Some runtimes (e.g. Bun) only accept the seed-only form required by RFC 9964.
            assert(error instanceof JWTFormatError);
            assertStringIncludes(error.message, "seed-only");
            return;
        }
        const jwt = await signJWT({ sub: "full" }, privateKey);
        const publicKey = await importPEMKey(fixture.publicPem, "ML-DSA-44");
        assertEquals((await validateJWT(jwt, publicKey)).sub, "full");
    });
}
