// What CertSmith's records mean: the rules the pages share for certificates, providers and targets.
import { byId, zero } from "@/lib/format"
import type { AppData } from "@/lib/store"
import type { Certificate, Descriptor, Provider, Schema, Target } from "@/lib/types"

export const descOf = (schema: Schema, kind: string): Descriptor | undefined => schema.targets.find((d) => d.kind === kind)

export const kindLabel = (schema: Schema, kind: string) => descOf(schema, kind)?.label || kind

// A device whose certificate is installed by hand (no API to do it): CertSmith only checks what it serves.
export const isManual = (schema: Schema, kind: string) => !!descOf(schema, kind)?.manual

// Does this kind of target talk to a device over an API at all? (Files and monitor-only targets do not.)
export const usesAPI = (schema: Schema, kind: string) => (descOf(schema, kind)?.calls || []).some((d) => d.method !== "-")

// A certificate provider is a CA plus the DNS credentials that prove the names.
export const isEAB = (p?: Provider | null) => !!p && p.authority === "eab"
export const isPersist = (p?: Provider | null) => !!p && p.validation === "dns-persist-01"

export const providerLabel = (schema: Schema, kind: string) => schema.dns.find((d) => d.kind === kind)?.label || kind

export const caLabel = (schema: Schema, p: Provider) => {
  const pre = (schema.eab_cas || []).find((c) => c.id === p.ca && c.id !== "custom")
  if (pre) return pre.label
  try {
    return new URL(p.directory || "").hostname
  } catch {
    return "Other CA"
  }
}

export const authorityLabel = (schema: Schema, p: Provider) => (isEAB(p) ? caLabel(schema, p) : "Let's Encrypt")

export const dnsLabel = (schema: Schema, p: Provider) =>
  isPersist(p)
    ? "dns-persist-01" + (p.kind ? ", " + providerLabel(schema, p.kind) + " as the fallback" : ", no DNS credentials")
    : p.kind
      ? providerLabel(schema, p.kind)
      : "None (validated at the CA)"

// the ACME directory a certificate comes from: its provider's own CA, or the Let's Encrypt one chosen in Settings
export const effectiveDir = (app: AppData, c: Certificate) => {
  const p = byId(app.db.dns_providers, c.dns_id)
  return isEAB(p) ? p!.directory || "" : app.db.settings.acme_directory
}

export const dirLabel = (d: string) =>
  d === "production" ? "Let's Encrypt" : d === "staging" ? "Let's Encrypt (staging)" : d === "selfsigned" ? "the built-in test CA" : d

// a certificate issued from a different ACME directory than the selected one is replaced by the scheduler
export function reissueDirection(app: AppData, c: Certificate) {
  if (!c.serial) return false
  const from = c.issued_directory || ((c.issuer || "").includes("STAGING") ? "staging" : "")
  return !!from && from !== effectiveDir(app, c)
}

// Cloudflare first, "other" last, the rest alphabetical.
export function sortedDNS(schema: Schema) {
  const rank = (d: Descriptor) => (d.kind === "cloudflare" ? 0 : d.kind === "lego" ? 2 : 1)
  return [...schema.dns].sort((a, b) => rank(a) - rank(b) || a.label.localeCompare(b.label))
}

export type TargetState = "error" | "action" | "ok"

// What a target needs from the person:
//   'error'   something failed: the deployment, or the device cannot be reached or serves an unexpected certificate
//   'action'  nothing is wrong, but the current certificate has to be put on the device: an import by hand
//             (a device with no API), a first deployment nobody has pressed, or a paused target with a new certificate
//   'ok'      nothing to do (a deployment CertSmith will make by itself counts as ok)
export function targetState(schema: Schema, t: Target, c?: Certificate): TargetState {
  if (!t.enabled) return "ok"
  const probes = t.probes || []
  if (t.last_error || probes.some((p) => p.error)) return "error"
  if (!c || !c.serial || t.kind === "watch") return "ok"
  if (isManual(schema, t.kind)) return probes.some((p) => !p.match) ? "action" : "ok"
  if (t.deployed_serial === c.serial) return probes.some((p) => !p.match) ? "error" : "ok" // deployed, yet something else is served
  if (t.paused || !t.auto_deploy) return "action"
  return "ok" // pending: it goes out by itself
}

// The device's IP or domain, as shown to people: host (and the port when it is not the usual one).
export function targetAddress(schema: Schema, t: Target) {
  const c = t.config || {}
  const usual = (
    {
      fortigate: "443",
      fortimanager: "443",
      fortianalyzer: "443",
      forticlientems: "443",
      pve: "8006",
    } as Record<string, string>
  )[t.kind]
  if (c.host) {
    let host = c.host.trim()
    let port = (c.port || "").trim()
    const m = /^([^:[\]]+):(\d+)$/.exec(host) // "host:port" typed into the host box by an older version
    if (m) {
      host = m[1]
      port = port || m[2]
    }
    return host + (port && port !== usual ? ":" + port : "")
  }
  if (c.url) {
    try {
      return new URL(c.url).host
    } catch {
      return c.url
    }
  }
  if (t.kind === "files") return "this server: " + (c.dir || "")
  if (t.kind === "selfui") return schema.hostname || "this server"
  const watch = (c.verify || "")
    .split(/[\n,]+/)
    .map((x) => x.trim())
    .filter(Boolean)
  return watch.length ? watch[0] + (watch.length > 1 ? " +" + (watch.length - 1) : "") : ""
}

// What a failed live check means, in words. The raw error stays visible underneath, because the
// address and the exact cause are what somebody troubleshooting needs.
export function describeProbeError(err: string) {
  const e = String(err || "")
  if (/i\/o timeout|timed out|deadline exceeded/i.test(e))
    return "No answer: the connection timed out. The device may be switched off, or something is blocking the port."
  if (/connection refused/i.test(e)) return "The device refused the connection: nothing is listening on that port."
  if (/no route to host|network is unreachable/i.test(e)) return "No route to the device. Check its address and the network path."
  if (/no such host|server misbehaving|lookup /i.test(e)) return "The name could not be resolved in DNS."
  if (/connection reset|EOF|broken pipe/i.test(e)) return "The device closed the connection. It may be restarting."
  if (/tls|handshake|certificate|x509/i.test(e)) return "The device answered, but the secure connection could not be set up."
  return "The endpoint could not be checked."
}

// Did the device refuse this call? Its own account of the answer wins over the HTTP status, because
// FortiManager and FortiAnalyzer answer HTTP 200 and put the real result inside.
export const callFailed = (c: { proto?: string; error?: string; exit?: number; status: number; answer?: string; failed?: boolean }) =>
  c.proto === "ssh" ? !!c.error || !!c.exit : !!c.error || !c.status || (c.answer ? !!c.failed : c.status >= 400)

// The order things must be set up in: a certificate provider, then a certificate, then the targets
// that receive it. Each step is locked until the one before it exists, here and on the server.
export function setupState(app: AppData) {
  const providers = app.db.dns_providers.length
  const certs = app.db.certificates.length
  const targets = app.db.targets.filter((t) => t.cert_id).length
  const selfSigned = app.db.settings.acme_directory === "selfsigned" // the built-in test CA proves no names
  return {
    providers,
    certs,
    targets,
    canCert: providers > 0 || selfSigned,
    canTarget: certs > 0,
    complete: (providers > 0 || certs > 0) && certs > 0 && targets > 0,
  }
}

export const isCancelled = (c: Certificate) => !zero(c.cancelled_at)
