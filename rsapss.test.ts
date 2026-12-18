// RSA-PSS interoperability tests (RFC 7518 section 3.5: salt length equals the hash output length).
import { assertEquals, assertRejects } from "@std/assert";
import { test } from "@cross/test";
import { encodeBase64Url } from "@std/encoding/base64url";
import { generateKeyPair, JWTValidationError, signJWT, validateJWT } from "./mod.ts";
import type { SupportedKeyPairAlgorithms } from "./mod.ts";

const encoder = new TextEncoder();
const b64json = (value: unknown) => encodeBase64Url(encoder.encode(JSON.stringify(value)));
const saltLengths = { PS256: 32, PS384: 48, PS512: 64 } as const;

for (const [alg, saltLength] of Object.entries(saltLengths)) {
    test(`${alg}: verifies tokens signed by other implementations (salt length ${saltLength})`, async () => {
        const { privateKey, publicKey } = await generateKeyPair(alg as SupportedKeyPairAlgorithms);
        const data = `${b64json({ alg, typ: "JWT" })}.${b64json({ a: 1 })}`;
        const signature = await crypto.subtle.sign({ name: "RSA-PSS", saltLength }, privateKey, encoder.encode(data));
        const jwt = `${data}.${encodeBase64Url(new Uint8Array(signature))}`;
        assertEquals((await validateJWT(jwt, publicKey)).a, 1);
    });

    test(`${alg}: signs tokens other implementations can verify (salt length ${saltLength})`, async () => {
        const { privateKey, publicKey } = await generateKeyPair(alg as SupportedKeyPairAlgorithms);
        const jwt = await signJWT({ a: 1 }, privateKey);
        const [header, payload, signature] = jwt.split(".");
        const valid = await crypto.subtle.verify(
            { name: "RSA-PSS", saltLength },
            publicKey,
            Uint8Array.from(atob(signature.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0)),
            encoder.encode(`${header}.${payload}`),
        );
        assertEquals(valid, true);
    });
}

test("PS512: legacy tokens (salt length 32) verify only with saltLength: 32", async () => {
    const { privateKey, publicKey } = await generateKeyPair("PS512");
    const legacy = await signJWT({ a: 1 }, privateKey, { saltLength: 32 });
    await assertRejects(() => validateJWT(legacy, publicKey), JWTValidationError);
    assertEquals((await validateJWT(legacy, publicKey, { saltLength: 32 })).a, 1);
});
