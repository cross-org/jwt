// scripts/build_npm.ts
// Builds the npm package "cross-jwt" (ESM + CommonJS + type declarations) into ./npm using dnt.
// The JSR package @cross/jwt is published from the TypeScript sources directly.
import { build, emptyDir } from "@deno/dnt";

const config = JSON.parse(await Deno.readTextFile("deno.jsonc"));
const outputDir = "./npm";

// dnt does not resolve subpath imports of bare JSR specifiers (e.g. "@std/encoding/base64") the way Deno does,
// so build an import map that adds a "<name>/" entry for each dependency.
const imports: Record<string, string> = {};
for (const [name, target] of Object.entries(config.imports as Record<string, string>)) {
    imports[name] = target;
    imports[`${name}/`] = `${target.replace(/^jsr:(?!\/)/, "jsr:/")}/`;
}
const importMap = await Deno.makeTempFile({ suffix: ".json" });
await Deno.writeTextFile(importMap, JSON.stringify({ imports }));

await emptyDir(outputDir);

await build({
    importMap,
    entryPoints: ["./mod.ts"],
    outDir: outputDir,
    shims: {
        deno: false,
    },
    package: {
        name: "cross-jwt",
        version: config.version,
        description:
            "Cross-runtime JSON Web Token (JWT) library for Node.js, Deno and Bun: HMAC, RSA, RSA-PSS, ECDSA, EdDSA and post-quantum ML-DSA, with JWK/JWKS support.",
        license: "MIT",
        repository: {
            type: "git",
            url: "git+https://github.com/cross-org/jwt.git",
        },
        bugs: {
            url: "https://github.com/cross-org/jwt/issues",
        },
        homepage: "https://github.com/cross-org/jwt",
        keywords: [
            "jwt",
            "jws",
            "jwk",
            "jwks",
            "json-web-token",
            "jose",
            "oidc",
            "hmac",
            "rsa",
            "ecdsa",
            "eddsa",
            "ml-dsa",
            "post-quantum",
            "webcrypto",
            "cross-runtime",
            "deno",
            "node",
            "bun",
        ],
        engines: {
            node: ">=22.0.0",
        },
        sideEffects: false,
        devDependencies: {
            // Types for the lazily loaded node:fs/promises (PEM files), only needed for dnt's type check.
            "@types/node": "^22.0.0",
        },
    },
    async postBuild() {
        Deno.copyFileSync("LICENSE", `${outputDir}/LICENSE`);
        Deno.copyFileSync("README.md", `${outputDir}/README.md`);
        const npmIgnore = `${outputDir}/.npmignore`;
        const extra = ["*.map", "testdata/", ".github/"].join("\n");
        try {
            await Deno.writeTextFile(npmIgnore, (await Deno.readTextFile(npmIgnore)) + "\n" + extra);
        } catch {
            await Deno.writeTextFile(npmIgnore, extra);
        }
    },
    typeCheck: "both",
    test: false,
    compilerOptions: {
        lib: ["ESNext", "DOM"],
        sourceMap: false,
        inlineSources: false,
    },
});

await Deno.remove(importMap);
