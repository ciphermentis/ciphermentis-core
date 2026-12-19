// Cargo starts each test in its crate directory. Only the test fixtures
// need a filesystem mapping. Run trusted workspace test binaries only.
const { readFileSync } = require("node:fs");
const { resolve } = require("node:path");
const { WASI } = require("node:wasi");

const [binary, ...args] = process.argv.slice(2);
const fixtures = resolve("tests/data");
const wasi = new WASI({
    version: "preview1",
    args: [binary, "--test-threads=1", ...args],
    preopens: { [fixtures]: fixtures },
    returnOnExit: true,
});
const test = new WebAssembly.Module(readFileSync(binary));
process.exitCode = wasi.start(new WebAssembly.Instance(test, wasi.getImportObject()));
