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

export function isCertFile(filename: string): boolean {
  const name = filename.toLowerCase();
  return CERT_EXTENSIONS.some((ext) => name.endsWith(ext));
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

/** True when a path (with "/" separators) is a file the scanner can use. */
export function isScannable(path: string): boolean {
  const parts = path.split("/");
  const name = parts[parts.length - 1];
  if (parts.slice(0, -1).some((dir) => SKIP_DIRS.has(dir))) return false;
  return isCertFile(name) || isConfigFile(name) || isCodeFile(name);
}
