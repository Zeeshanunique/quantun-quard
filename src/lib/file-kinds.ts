/** Which files the repository scanner looks at. Pure, so the browser can filter before uploading. */

export const SKIP_DIRS = new Set([
  "node_modules", ".git", ".next", "dist", "build", "out", "vendor", "target", ".venv", "venv",
  "__pycache__", "coverage", ".terraform", ".idea", ".gradle",
]);

export const MAX_FILE_BYTES = 1_000_000;

const CERT_EXTENSIONS = [".pem", ".crt", ".cer", ".der", ".key"];
const CONFIG_EXTENSIONS = [".conf", ".cfg", ".tf"];
const CONFIG_NAMES = ["sshd_config", "haproxy", "nginx", "httpd", "apache"];
const CODE_EXTENSIONS = new Set([
  ".py", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".go", ".java", ".kt", ".scala", ".rs",
  ".c", ".h", ".cc", ".cpp", ".hpp", ".cs", ".rb", ".php", ".swift", ".sh", ".bash", ".ps1", ".yml", ".yaml",
]);
export const CODE_NAMES = new Set(["dockerfile", "makefile"]);

/** SSH private keys are usually saved without an extension. */
const SSH_KEY_NAMES = new Set(["id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "id_ecdsa_sk", "id_ed25519_sk"]);
/** Binary key stores: they normally hold a private key, and need a password to open. */
const KEYSTORE_EXTENSIONS = [".p12", ".pfx", ".jks", ".keystore", ".bcfks"];
/** Text files that are not code but often carry keys, such as cloud service-account JSON and .env files. */
const SECRET_EXTENSIONS = [".json", ".env", ".properties", ".toml", ".tfvars", ".ini"];
const SECRET_SKIP = new Set(["package-lock.json", "composer.lock", "pnpm-lock.json", "tsconfig.json", "package.json"]);

export function isCertFile(filename: string): boolean {
  const name = filename.toLowerCase();
  return CERT_EXTENSIONS.some((ext) => name.endsWith(ext)) || SSH_KEY_NAMES.has(name);
}

export function isKeystoreFile(filename: string): boolean {
  const name = filename.toLowerCase();
  return KEYSTORE_EXTENSIONS.some((ext) => name.endsWith(ext));
}

/** Files scanned only for embedded private keys. */
export function isSecretFile(filename: string): boolean {
  const name = filename.toLowerCase();
  if (SECRET_SKIP.has(name)) return false;
  return name.startsWith(".env") || SECRET_EXTENSIONS.some((ext) => name.endsWith(ext));
}

export function isConfigFile(filename: string): boolean {
  const name = filename.toLowerCase();
  return CONFIG_EXTENSIONS.some((ext) => name.endsWith(ext)) || CONFIG_NAMES.some((n) => name.startsWith(n));
}

export function isCodeFile(filename: string): boolean {
  const name = filename.toLowerCase();
  const dot = name.lastIndexOf(".");
  return CODE_NAMES.has(name) || (dot !== -1 && CODE_EXTENSIONS.has(name.slice(dot)));
}

const TEST_DIRS = new Set([
  "test", "tests", "__tests__", "spec", "specs", "testdata", "test-data", "test_data", "fixtures",
  "__fixtures__", "testing", "testutil", "testutils", "mocks", "__mocks__",
  // Test vectors: known-answer keys, certificates and key stores (pyca/cryptography keeps thousands).
  "vectors", "test-vectors", "test_vectors", "testvectors", "kat",
  // Integration and end-to-end tests. Not integration/ or integrations/, which are often real code.
  "e2e", "integtest", "itest", "integration-tests", "integration_tests", "integrationtest", "integrationtests",
]);

/**
 * Folders whose names start with "test" (testcerts/, testhelpers/, testserver/). Not real words that
 * happen to start with it, and not blockchain testnets, which are shipped network configuration.
 */
const TEST_PREFIX_DIR = /^test[a-z0-9_-]+$/;
const NOT_TEST_PREFIX = /^(testament|testimon|testnet|testify)/;
const isTestPrefixDir = (dir: string) => TEST_PREFIX_DIR.test(dir) && !NOT_TEST_PREFIX.test(dir);

/**
 * Folders whose names end in a test suffix after a separator: certbot_integration_tests/,
 * certbot-compatibility-test/, nginx-roundtrip-testdata/, unit_tests/. The separator keeps contest/,
 * latest/ and attest/ as code.
 */
const TEST_SUFFIX_DIR = /[-_](tests?|testdata)$/;

/** Folders of generated test vectors, such as custom-vectors/ or wycheproof_vectors/. */
const TEST_VECTOR_DIR = /[-_]vectors$/i;

/**
 * Go test-helper packages are named <pkg>test (httptest, iotest, acmetest). Only applied to Go files,
 * and ordinary words ending in "test" are excluded so a latest/ or contest/ folder still counts as code.
 */
const GO_TEST_PACKAGE = /^[a-z0-9]+test$/;
const NOT_TEST_WORDS = new Set([
  "latest", "contest", "attest", "protest", "detest", "greatest", "fastest", "shortest", "hottest", "softest",
]);
const isGoTestPackage = (dir: string) => GO_TEST_PACKAGE.test(dir) && !NOT_TEST_WORDS.has(dir);

/** Test files that live next to the code they test (Go, Python, JS/TS, Java, Kotlin, C#, Ruby, Rust). */
const TEST_FILE = [
  // Rust test modules kept in their own file (src/hpke/tests.rs).
  /^tests?\.rs$/,
  // Go test helpers exported for other packages' tests (vault/testing.go), so not named *_test.go.
  /^(testing|testutils?|testhelpers?|test_?helpers?)\.go$/i,
  /_test\.(go|py|rb|exs?|rs)$/i,
  /^test_[^/]*\.py$/i,
  /\.(test|spec)\.[cm]?[jt]sx?$/i,
  /_spec\.rb$/i,
  /[a-z0-9](Test|Tests|IT)\.(java|kt|scala|cs)$/, // not "Spec": KeySpec.java is crypto code
];

/**
 * True for test files and fixtures: anything under a test folder (tests/_support/rsa.key,
 * src/__tests__/keys.ts) or a test file by naming convention (crypto_test.go, Foo.spec.ts, KeyTest.java).
 */
export function isTestPath(path: string): boolean {
  const parts = path.split("/");
  const name = parts[parts.length - 1];
  return (
    parts
      .slice(0, -1)
      .some(
        (dir) =>
          TEST_DIRS.has(dir.toLowerCase()) ||
          TEST_VECTOR_DIR.test(dir) ||
          isTestPrefixDir(dir.toLowerCase()) ||
          TEST_SUFFIX_DIR.test(dir.toLowerCase()),
      ) ||
    (name.endsWith(".go") && parts.slice(0, -1).some(isGoTestPackage)) ||
    TEST_FILE.some((re) => re.test(name))
  );
}

const CI_DIRS = new Set([".github", ".gitlab", ".circleci", ".buildkite", ".azure-pipelines", ".drone", ".woodpecker"]);
const CI_FILES = new Set([
  ".gitlab-ci.yml", ".travis.yml", "azure-pipelines.yml", "bitbucket-pipelines.yml", ".drone.yml", "appveyor.yml",
  ".appveyor.yml", "cloudbuild.yaml", "cloudbuild.yml", "buildspec.yml",
]);

/** True for CI configuration and scripts, which build and test the code rather than ship cryptography. */
export function isCiPath(path: string): boolean {
  const parts = path.split("/");
  return CI_DIRS.has(parts[0].toLowerCase()) || CI_FILES.has(parts[parts.length - 1].toLowerCase());
}

/**
 * Bundled third-party code (vendor/ and node_modules/ are skipped entirely). Not "external/", which is
 * often a project's own code for talking to external services.
 */
const THIRD_PARTY_DIRS = new Set(["deps", "third_party", "third-party", "thirdparty", "3rdparty", "3rd_party", "3rd-party", "extern"]);

/** True for bundled third-party code: a third-party folder, or a minified bundle such as jquery.min.js. */
export function isThirdPartyPath(path: string): boolean {
  const parts = path.split("/");
  const name = parts[parts.length - 1].toLowerCase();
  return parts.slice(0, -1).some((dir) => THIRD_PARTY_DIRS.has(dir.toLowerCase())) || /\.min\.[cm]?js$/.test(name);
}

/** Demo and example code. Not samples/, which is often real code, and in this project is meant to be flagged. */
const EXAMPLE_DIRS = new Set(["demo", "demos", "example", "examples"]);

/** True for demo and example code, such as demos/certs/mkcerts.sh or examples/tls/server.go. */
export function isExamplePath(path: string): boolean {
  return path
    .split("/")
    .slice(0, -1)
    .some((dir) => EXAMPLE_DIRS.has(dir.toLowerCase()));
}

/** Benchmarks exercise algorithms to measure speed (nodejs/node benchmark/crypto/keygen.js), not to protect data. */
const BENCHMARK_DIRS = new Set(["benchmark", "benchmarks", "bench", "benches"]);

export function isBenchmarkPath(path: string): boolean {
  return path
    .split("/")
    .slice(0, -1)
    .some((dir) => BENCHMARK_DIRS.has(dir.toLowerCase()));
}

/** Where a file sits, for findings that matter less outside shipped code. Checked in this order. */
/**
 * Sample folders are often files meant to be shown or tested as they are (this project's own samples/ are
 * insecure on purpose). Scans still report them, but QuantaBot does not edit them.
 */
export function inSampleDir(path: string): boolean {
  return path.toLowerCase().split("/").slice(0, -1).some((dir) => dir === "sample" || dir === "samples");
}

export type PathRole = "test" | "example" | "benchmark" | "third-party" | "ci";

export function pathRole(path: string): PathRole | null {
  if (isTestPath(path)) return "test";
  if (isExamplePath(path)) return "example";
  if (isBenchmarkPath(path)) return "benchmark";
  if (isThirdPartyPath(path)) return "third-party";
  if (isCiPath(path)) return "ci";
  return null;
}

/** True when a path (with "/" separators) is a file the scanner can use. */
export function isScannable(path: string): boolean {
  const parts = path.split("/");
  const name = parts[parts.length - 1];
  if (parts.slice(0, -1).some((dir) => SKIP_DIRS.has(dir))) return false;
  return isKnownFile(name);
}

/** True when the scanner has at least one analyzer for this file name. */
export function isKnownFile(name: string): boolean {
  return isCertFile(name) || isKeystoreFile(name) || isSecretFile(name) || isConfigFile(name) || isCodeFile(name);
}
