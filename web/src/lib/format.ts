// Dates, versions and other small conversions shared by the pages.

export const zero = (d?: string | null) => !d || String(d).startsWith("0001-")

export const daysLeft = (d: string) => Math.floor((new Date(d).getTime() - Date.now()) / 864e5)

export const fmt = (d?: string | null) =>
  zero(d)
    ? "never"
    : new Date(d as string).toLocaleString(undefined, {
        dateStyle: "medium",
        timeStyle: "short",
      })

// the date alone, for "valid until"
export const fmtDate = (d?: string | null) => (zero(d) ? "never" : fmt(d).replace(/, \d\d:\d\d$/, ""))

export const ago = (d?: string | null) => {
  if (zero(d)) return "never"
  const s = Math.max(0, (Date.now() - new Date(d as string).getTime()) / 1000)
  if (s < 90) return "just now"
  if (s < 5400) return Math.round(s / 60) + " min ago"
  if (s < 129600) return Math.round(s / 3600) + " h ago"
  return Math.round(s / 86400) + " d ago"
}

// Local date and time to the second, sortable and unambiguous: 2026-10-09 10:30:59
export const stamp = (d: string) => {
  const t = new Date(d)
  const p = (n: number) => String(n).padStart(2, "0")
  return `${t.getFullYear()}-${p(t.getMonth() + 1)}-${p(t.getDate())} ${p(t.getHours())}:${p(t.getMinutes())}:${p(t.getSeconds())}`
}

// "v0.12.2" and "0.12.2" are the same version; the builds of this program carry "+commit" after it.
export const plainVersion = (v?: string | null) =>
  String(v || "")
    .replace(/^v/, "")
    .split("+")[0]

export const safeLink = (u: unknown) => (typeof u === "string" && /^https:\/\/[^\s"'<>]+$/.test(u) ? u : "")

export const byId = <T extends { id: string }>(list: T[] | null | undefined, id: string) => (list || []).find((x) => x.id === id)

// A SHA-256 fingerprint as AB:CD:… pairs.
export const colonHex = (fp: string) => (fp.match(/.{1,2}/g) || []).join(":").toUpperCase()

export const plural = (n: number, one: string, many: string) => n + " " + (n === 1 ? one : many)

// Does a certificate name list cover this host name? A wildcard covers exactly one label.
export function nameCovered(host: string, names: string[]) {
  host = String(host || "").toLowerCase()
  return (names || []).some((n) => {
    n = String(n).toLowerCase()
    if (n === host) return true
    if (!n.startsWith("*.")) return false
    const rest = n.slice(2)
    return host.endsWith("." + rest) && !host.slice(0, -rest.length - 1).includes(".")
  })
}

// Filter terms: every word typed must appear somewhere in the row.
export function matchesAll(filter: string, ...fields: (string | undefined | null)[]) {
  const terms = filter.toLowerCase().split(/\s+/).filter(Boolean)
  const hay = fields.join(" ").toLowerCase()
  return terms.every((t) => hay.includes(t))
}
