import { BlockList, isIP } from "node:net";
import { lookup } from "node:dns/promises";

export class GuardError extends Error {}

const ALLOWED_PORTS = new Set([443, 8443]);

const blocked = new BlockList();
for (const [net, prefix] of [
  ["0.0.0.0", 8],
  ["10.0.0.0", 8],
  ["100.64.0.0", 10],
  ["127.0.0.0", 8],
  ["169.254.0.0", 16],
  ["172.16.0.0", 12],
  ["192.0.0.0", 24],
  ["192.0.2.0", 24],
  ["192.168.0.0", 16],
  ["198.18.0.0", 15],
  ["198.51.100.0", 24],
  ["203.0.113.0", 24],
  ["224.0.0.0", 4],
  ["240.0.0.0", 4],
] as const) {
  blocked.addSubnet(net, prefix, "ipv4");
}
for (const [net, prefix] of [
  ["::", 128],
  ["::1", 128],
  ["64:ff9b::", 96],
  ["fc00::", 7],
  ["fe80::", 10],
  ["ff00::", 8],
  ["2001:db8::", 32],
] as const) {
  blocked.addSubnet(net, prefix, "ipv6");
}

function isPublicAddress(address: string): boolean {
  const family = isIP(address);
  if (family === 0) return false;
  return !blocked.check(address, family === 4 ? "ipv4" : "ipv6");
}

export type Target = {
  host: string;
  port: number;
  address: string;
  /** SNI value; null for IP literals. */
  servername: string | null;
};

const HOSTNAME =
  /^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z]{2,63}$/i;

/** Parse user input ("https://example.com:8443/path") into host + port. */
export function parseHostInput(input: string): { host: string; port: number } {
  let value = input.trim();
  if (!value) throw new GuardError("Empty host");

  value = value.replace(/^[a-z][a-z0-9+.-]*:\/\//i, "").split(/[/?#]/)[0];

  let port = 443;
  const bracketed = value.match(/^\[([^\]]+)\](?::(\d+))?$/);
  if (bracketed) {
    value = bracketed[1];
    if (bracketed[2]) port = Number(bracketed[2]);
  } else if (isIP(value) === 0) {
    const m = value.match(/^(.+):(\d+)$/);
    if (m) {
      value = m[1];
      port = Number(m[2]);
    }
  }

  value = value.toLowerCase().replace(/\.$/, "");
  if (!ALLOWED_PORTS.has(port)) {
    throw new GuardError("Only ports 443 and 8443 can be checked");
  }
  if (isIP(value) === 0 && !HOSTNAME.test(value)) {
    throw new GuardError("Not a valid public hostname");
  }
  return { host: value, port };
}

/**
 * Resolve the host and make sure we only connect to public addresses.
 * The caller connects to the returned address (not the name) so a second DNS
 * answer can't redirect the connection to an internal IP.
 */
export async function resolveTarget(input: string): Promise<Target> {
  const { host, port } = parseHostInput(input);

  if (isIP(host) !== 0) {
    if (!isPublicAddress(host)) {
      throw new GuardError("Private and reserved addresses are not allowed");
    }
    return { host, port, address: host, servername: null };
  }

  let addresses: { address: string }[];
  try {
    addresses = await lookup(host, { all: true });
  } catch {
    throw new GuardError("Hostname does not resolve");
  }
  const publicAddress = addresses.find((a) => isPublicAddress(a.address));
  if (!publicAddress) {
    throw new GuardError("Hostname resolves only to private or reserved addresses");
  }
  return { host, port, address: publicAddress.address, servername: host };
}
