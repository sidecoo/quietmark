/**
 * Empty browser shim for Node's `crypto` module, matching `@phala/dcap-qvl`'s
 * `package.json` `"browser": { "crypto": false }` directive so `@phala/dcap-qvl`
 * selects its pure-JavaScript P-256 / X.509 verifier in browser bundles.
 */
export default {};
