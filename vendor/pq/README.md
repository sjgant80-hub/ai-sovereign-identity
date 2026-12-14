# vendor/pq

ML-DSA-44 (FIPS 204) for the post-quantum half of every hybrid signature. **This is not code written here.** It is
@noble/post-quantum 0.8.0 (MIT, Paul Miller; licence kept in LICENSE-noble) with its @noble/hashes dependency, bundled into one
self-contained ES module so the page can inline it.

Rebuild it (in a scratch directory, never in the repository):

```
npm i --ignore-scripts @noble/post-quantum@0.8.0 @noble/hashes esbuild@0.25
echo "export { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';" > entry.mjs
npx esbuild entry.mjs --bundle --format=esm --legal-comments=none --target=es2022 --outfile=mldsa44.bundle.mjs
```

then replace the final `export { ml_dsa44 };` list with `export const ML_DSA_44 = ml_dsa44;` and prepend the two comment lines at the top
of mldsa44.mjs. Bundler output can differ between esbuild versions; the pin that matters is the SHA-256 of mldsa44.mjs in
vendor/PROVENANCE.json, which test/vendor.test.mjs holds.

What it is held to (test/pq.test.mjs): NIST's published ACVP vectors for ML-DSA-44 (acvp-mldsa44.json: 12 key generations and the 15
signature-verification vectors, passing and failing) and Node's own OpenSSL ML-DSA, a second and unrelated implementation.

What it is not: independently audited. Its authors describe a self-audit and ACVP testing and say so in their README.
