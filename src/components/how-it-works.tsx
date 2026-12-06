import type { ReactNode } from "react";
import { CHROME_P256_CUTOFF, POLICY_SOURCES, POLICY_VERSION } from "@/lib/policy";
import { StatusBadge } from "./ui";

const PIPELINE = [
  { step: "01", title: "Collect", body: "A live TLS handshake, a config file, or every source file, key and certificate in a repository." },
  { step: "02", title: "Identify", body: "Find each algorithm in use: key exchange, signatures, curves, key sizes, hashes, ciphers, TLS versions." },
  { step: "03", title: "Evaluate", body: "Check each one against policy rules drawn from the NSA advisory, NIST IR 8547 and the Chrome root program." },
  { step: "04", title: "Prioritize", body: "Group findings into one fix list, worst first, and set test, example and third-party code aside." },
  { step: "05", title: "Act", body: "Copy the fix, ask the assistant, or export a CycloneDX CBOM and a Markdown report." },
];

const SURFACES: { tab: string; title: string; checks: string; how: string }[] = [
  {
    tab: "01",
    title: "Endpoints",
    checks:
      "TLS version, whether hybrid post-quantum key exchange (X25519MLKEM768, SecP384r1MLKEM1024) is negotiated, the certificate chain, key types and sizes, and P-256 CA keys.",
    how: "The server opens a real TLS 1.3 connection with OpenSSL 3.5, then retries offering only the hybrid groups, so a server that supports them but prefers X25519 is still credited.",
  },
  {
    tab: "02",
    title: "Config files",
    checks: "nginx, Apache, HAProxy, OpenSSH sshd_config and Terraform: protocol versions, key exchange groups, cipher lists.",
    how: "Analyzed entirely in your browser. The file is never uploaded.",
  },
  {
    tab: "03",
    title: "Repository",
    checks:
      "Source code (Python, JavaScript/TypeScript, Go, Java, Kotlin, C/C++, C#, Rust, Ruby, PHP, Swift, shell and more), private keys (including ones pasted into code, YAML, JSON and .env files), key stores, and certificates.",
    how: "A public GitHub repository is downloaded as an archive and scanned in memory, or you upload a folder. Nothing is stored.",
  },
  {
    tab: "04",
    title: "Monitoring",
    checks: "The same endpoint checks, on a watchlist, every day.",
    how: "Each run is compared with the last one. Changes such as a lost hybrid group or a new certificate go to your webhook.",
  },
  {
    tab: "05",
    title: "QuantaBot",
    checks:
      "Fixes TLS versions and hybrid key exchange groups in nginx, Apache and HAProxy configs. Everything else, such as sshd, Terraform, certificates and code, is listed for a person.",
    how: "Sign in with GitHub, pick a repository, and a GitHub App you install opens a pull request from its own branch. It also runs by itself when installed and when a config change is pushed. It re-checks each edit, never writes to your default branch, and a person reviews and merges.",
  },
];

const SEVERITIES: { level: "critical" | "high" | "medium" | "info"; meaning: string }[] = [
  { level: "critical", meaning: "Weak even against today's computers, or about to break: RSA under 2048 bits, P-256 CA keys before Chrome's cutoff." },
  { level: "high", meaning: "Below current guidance: legacy TLS, no hybrid key exchange, RC4, DES, SHA-1 signatures, committed private keys." },
  { level: "medium", meaning: "Fine today, but quantum-vulnerable and outside CNSA 2.0: RSA-2048, P-256, secp256k1, pairing curves, Diffie-Hellman." },
  { level: "info", meaning: "Inventory: acceptable algorithms to track, and anything in tests, examples, benchmarks, bundled dependencies or CI." },
];

const SET_ASIDE = [
  { label: "Test code and fixtures", where: "tests/, testdata/, testcerts/, *_tests/, e2e/, *_test.go, testing.go, *.spec.ts, FooTest.java, test vectors" },
  { label: "Example code", where: "demo/, demos/, example/, examples/" },
  { label: "Benchmarks", where: "benchmark/, benchmarks/, bench/" },
  { label: "Third-party", where: "deps/, third_party/, *.min.js (vendor/ and node_modules/ are skipped entirely)" },
  { label: "CI config", where: ".github/, .gitlab-ci.yml, .circleci/ and similar" },
];

function Panel({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="rounded-2xl border border-zinc-800 bg-zinc-900/50 p-5">
      <h2 className="text-sm font-semibold text-zinc-100">{title}</h2>
      <div className="mt-3">{children}</div>
    </section>
  );
}

export function HowItWorks() {
  return (
    <div className="flex flex-col gap-6">
      <Panel title="How it works">
        <p className="text-sm text-zinc-300">
          A large quantum computer would break RSA, elliptic curves and Diffie-Hellman, and data recorded
          today can be decrypted later. QuantumGuard finds where those algorithms are used, ranks what to fix
          first, and shows the fix.
        </p>
        <ol className="mt-5 grid gap-px overflow-hidden rounded-xl border border-zinc-800 bg-zinc-800 sm:grid-cols-5">
          {PIPELINE.map((p) => (
            <li key={p.step} className="bg-zinc-950 p-4">
              <span className="font-mono text-xs text-violet-500">{p.step}</span>
              <h3 className="mt-1 text-xs font-semibold text-zinc-100">{p.title}</h3>
              <p className="mt-2 text-xs leading-relaxed text-zinc-400">{p.body}</p>
            </li>
          ))}
        </ol>
      </Panel>

      <Panel title="What each tab checks">
        <div className="flex flex-col divide-y divide-zinc-800">
          {SURFACES.map((s) => (
            <article key={s.tab} className="grid gap-2 py-4 first:pt-0 last:pb-0 sm:grid-cols-[9rem_1fr]">
              <div className="font-mono text-xs uppercase tracking-wider text-zinc-100">
                <span className="text-violet-500">{s.tab}</span> {s.title}
              </div>
              <div className="flex flex-col gap-1 text-xs">
                <p className="text-zinc-300">{s.checks}</p>
                <p className="text-zinc-500">{s.how}</p>
              </div>
            </article>
          ))}
        </div>
      </Panel>

      <Panel title="Severity">
        <dl className="flex flex-col gap-3">
          {SEVERITIES.map((s) => (
            <div key={s.level} className="grid items-baseline gap-2 sm:grid-cols-[7rem_1fr]">
              <dt>
                <StatusBadge status={s.level} />
              </dt>
              <dd className="text-xs text-zinc-400">{s.meaning}</dd>
            </div>
          ))}
        </dl>
        <p className="mt-4 text-xs text-zinc-500">
          The fix list shows critical, high and medium findings. Info findings stay in the full list and the
          exports.
        </p>
      </Panel>

      <Panel title="What counts less">
        <p className="text-xs text-zinc-400">
          Crypto libraries and large projects are full of deliberate weak cryptography in tests and examples. To
          keep the fix list about code that ships, findings in these places become info, labeled so you can
          still review them:
        </p>
        <ul className="mt-3 flex flex-col gap-2">
          {SET_ASIDE.map((s) => (
            <li key={s.label} className="grid gap-1 text-xs sm:grid-cols-[11rem_1fr]">
              <span className="text-zinc-200">{s.label}</span>
              <span className="font-mono text-zinc-500">{s.where}</span>
            </li>
          ))}
        </ul>
        <p className="mt-3 text-xs text-zinc-500">
          A private key in CI folders keeps its severity: it belongs to the project, and a committed key is a
          leak. GitHub scans read the project&apos;s own files first, so large bundled dependencies cannot crowd
          them out.
        </p>
      </Panel>

      <Panel title="Sources">
        <ul className="flex flex-col gap-2 text-xs">
          {Object.values(POLICY_SOURCES).map((s) => (
            <li key={s.url}>
              <a
                href={s.url}
                target="_blank"
                rel="noreferrer"
                className="text-zinc-300 underline decoration-zinc-700 underline-offset-2 hover:text-violet-300 hover:decoration-violet-500"
              >
                {s.label}
              </a>
            </li>
          ))}
        </ul>
        <p className="mt-3 text-xs text-zinc-500">
          Policy version {POLICY_VERSION}. Chrome and Edge stop trusting TLS chains with an ECDSA P-256 CA key on{" "}
          {CHROME_P256_CUTOFF}. Every finding names the rule that produced it.
        </p>
      </Panel>

      <Panel title="Privacy and limits">
        <ul className="flex list-disc flex-col gap-1.5 pl-4 text-xs text-zinc-400 marker:text-zinc-600">
          <li>Config files never leave your browser. Repository files and archives are scanned in memory and not stored.</li>
          <li>A GitHub token for a private repository is used for that one download and never stored or logged.</li>
          <li>
            QuantaBot runs only on repositories where its GitHub App is installed, and only people with write access
            can start it from the site. Signing in stores one encrypted cookie in your browser, nothing on the
            server. The App&apos;s access token covers one repository, expires within an hour, and is never stored.
          </li>
          <li>
            The assistant sends your questions, and the results of scans it runs, to Google&apos;s Gemini API.
          </li>
          <li>Endpoints: up to 25 hosts per scan, public addresses only. Uploads: 400 files and 4 MB.</li>
          <li>
            GitHub scans read up to 20,000 files. For larger repositories and pull requests, use the CLI or the
            GitHub Action:
          </li>
        </ul>
        <pre className="mt-3 overflow-x-auto rounded-lg bg-zinc-950 p-3 font-mono text-xs text-zinc-300">
          npx tsx cli/scan.ts . --hosts example.com --fail-on high
        </pre>
      </Panel>
    </div>
  );
}
