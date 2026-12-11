import * as React from "react"
import { CheckIcon, ChevronRightIcon, LockIcon, SquareIcon } from "lucide-react"
import { cn } from "cn"

import { useNav } from "@/App"
import { Chip, CommandBlock, ErrText, Fold, LogBox, Meta, PageHead, Tip } from "@/components/common"
import { act, TargetRow } from "@/components/target-bits"
import { Alert, AlertDescription } from "@/components/ui/alert"
import { Button } from "@/components/ui/button"
import { Card } from "@/components/ui/card"
import { Spinner } from "@/components/ui/spinner"
import { certForm, exportForm, importedEditForm, importForm } from "@/dialogs/cert"
import { providerForm } from "@/dialogs/provider"
import { targetForm } from "@/dialogs/target"
import { api, errorText } from "@/lib/api"
import { authorityLabel, dirLabel, effectiveDir, isCancelled, isEAB, isPersist, reissueDirection, setupState, targetState } from "@/lib/domain"
import { byId, daysLeft, fmt, plainVersion, stamp } from "@/lib/format"
import { toastBad, toastBusy, toastInfo } from "@/lib/notify"
import { refresh, useApp, type AppData } from "@/lib/store"
import type { Certificate, PersistRecord } from "@/lib/types"

// Which certificates are folded up on the main page. Remembered in this browser only; the page works
// the same when storage is unavailable (a private window, say), the folds just are not remembered.
function loadSet(key: string) {
  try {
    return new Set<string>(JSON.parse(localStorage.getItem(key) || "[]"))
  } catch {
    return new Set<string>()
  }
}
function useStoredSet(key: string) {
  const [set, setSet] = React.useState(() => loadSet(key))
  const update = (ids: string[], on: boolean) => {
    const next = new Set(set)
    ids.forEach((id) => (on ? next.add(id) : next.delete(id)))
    try {
      localStorage.setItem(key, JSON.stringify([...next]))
    } catch {
      /* not remembered */
    }
    setSet(next)
  }
  return [set, update] as const
}

function expiryTone(app: AppData, days: number) {
  if (days <= 7) return "bad"
  if (days <= app.db.settings.warn_days) return "warn"
  return ""
}

const openLogs = new Set<string>()

// A folded "Verbose" panel with the raw ACME log. Meant for troubleshooting.
function LogPanel({ c }: { c: Certificate }) {
  const [open, setOpen] = React.useState(openLogs.has(c.id))
  const [text, setText] = React.useState<string | null>(null)
  React.useEffect(() => {
    if (!open) return
    let gone = false
    const load = () =>
      fetch("/api/certs/" + c.id + "/log", { credentials: "same-origin" })
        .then(async (r) => !gone && setText((await r.text()).trim() || "No issuance has run yet."))
        .catch((e) => !gone && setText(errorText(e)))
    load()
    const iv = c.issuing ? window.setInterval(load, 2000) : undefined
    return () => {
      gone = true
      if (iv) window.clearInterval(iv)
    }
  }, [open, c.id, c.issuing, c.last_attempt])
  return (
    <Fold
      summary="Verbose · ACME log"
      open={open}
      onOpenChange={(o) => {
        setOpen(o)
        if (o) openLogs.add(c.id)
        else openLogs.delete(c.id)
      }}
      className="my-0"
    >
      <LogBox>{text ?? "Loading…"}</LogBox>
    </Fold>
  )
}

// The standing record a dns-persist-01 certificate relies on: what to publish (once), and whether it
// is there. "Check record" asks the CA what it needs and looks in DNS now.
function PersistPanel({ app, c }: { app: AppData; c: Certificate }) {
  const p = byId(app.db.dns_providers, c.dns_id)
  const [busy, setBusy] = React.useState(false)
  if (!isPersist(p)) return null
  const st = c.persist
  const recs = st?.records || []
  const bad = recs.filter((r) => r.status !== "found").length
  const tone = (r: PersistRecord) => (r.status === "found" ? "ok" : r.status === "mismatch" ? "warn" : "bad")
  const word = (r: PersistRecord) =>
    r.status === "found" ? "in place" : r.status === "mismatch" ? "does not match" : r.status === "missing" ? "not published" : "problem"
  const blocks = (r: PersistRecord) => (
    <>
      <Meta>TXT record name</Meta>
      <CommandBlock text={r.name} what="Name" />
      <Meta>TXT record value</Meta>
      <CommandBlock text={r.value} what="Value" />
    </>
  )
  return (
    <div className="border-t px-4 py-3">
      <div className="flex flex-wrap items-center gap-2">
        <strong>Standing DNS record (dns-persist-01)</strong>
        {!st ? (
          <Chip>not checked yet</Chip>
        ) : st.error && !recs.length ? (
          <Chip tone="bad">could not be checked</Chip>
        ) : bad ? (
          <Chip tone="warn">{bad} to publish</Chip>
        ) : (
          <Chip tone="ok">in place</Chip>
        )}
        <div className="flex-1" />
        <Tip text="Asks the CA which record each name needs, then looks for it in DNS. Nothing is issued or changed.">
          <Button
            size="sm"
            variant="outline"
            disabled={busy}
            onClick={async () => {
              setBusy(true)
              try {
                await api("POST", "/api/certs/" + c.id + "/persist", {})
              } catch (e) {
                toastBad(errorText(e))
              }
              await refresh()
              setBusy(false)
            }}
          >
            {busy ? <Spinner /> : null}
            {busy ? "Checking…" : "Check record"}
          </Button>
        </Tip>
      </div>
      <Meta className="mt-1">
        {!st
          ? "Publish one TXT record per name, once. After that CertSmith issues and renews without writing to DNS. Use Check record to see exactly what to publish."
          : "Last checked " + stamp(st.checked_at) + ". The record names this CA and the ACME account; remove it to end the authorisation."}
      </Meta>
      {st?.error ? <ErrText className="mt-1">{st.error}</ErrText> : null}
      {recs.map((r, i) => (
        <div key={i} className="mt-3 rounded-lg border bg-muted/30 p-3">
          <div className="flex flex-wrap items-center gap-2">
            <Chip tone={tone(r)}>{word(r)}</Chip>
            <strong>{r.domain + (r.wildcard ? " (and *." + r.domain + ")" : "")}</strong>
            {r.until ? <Meta>valid until {fmt(new Date(r.until * 1000).toISOString())}</Meta> : null}
          </div>
          {r.status === "error" && !r.value ? (
            <>
              <ErrText className="mt-1">{r.detail || ""}</ErrText>
              {r.offered?.length ? (
                <Meta>
                  The CA offered: {r.offered.join(", ")}
                  {p!.kind ? ". DNS-01 will be used." : "."}
                </Meta>
              ) : null}
            </>
          ) : r.status === "found" ? (
            <Fold summary="Show the record">{blocks(r)}</Fold>
          ) : (
            <div className="mt-1">
              <Meta className="mb-1">Add this as a TXT record at your DNS provider, then press Check record.</Meta>
              {blocks(r)}
              {r.detail ? <ErrText>{r.detail}</ErrText> : null}
              {r.seen?.length ? (
                <Meta>
                  Published there now: <span className="font-mono">{r.seen.join(" ")}</span>
                </Meta>
              ) : null}
            </div>
          )}
        </div>
      ))}
    </div>
  )
}

function issuingTooltip(c: Certificate) {
  const secs = Math.max(0, Math.round((Date.now() - new Date(c.last_attempt).getTime()) / 1000))
  const took = secs >= 60 ? Math.floor(secs / 60) + " min " + (secs % 60) + " s" : secs + " s"
  return "Issuing for " + took + (c.stage ? ": " + c.stage : "") + ". Click to stop."
}

function certMeta(app: AppData, c: Certificate) {
  if (c.source === "import")
    return `${c.issuer || "unknown issuer"} · serial ${(c.serial || "").slice(0, 12)}… · ${c.key_type} · imported ${fmt(c.imported_at)}`
  if (!c.serial) return "not issued yet"
  const p = byId(app.db.dns_providers, c.dns_id)
  let how = "no certificate provider"
  if (c.dns_id && p) {
    if (p.kind === "")
      how = authorityLabel(app.schema, p) + " (" + p.name + (isPersist(p) ? ", names validated with a standing record)" : ", names validated at the CA)")
    else how = authorityLabel(app.schema, p) + (isPersist(p) ? " via dns-persist-01 (" : " via DNS-01 (") + p.name + ")"
  } else if (c.dns_id) how = "Let's Encrypt via DNS-01 (?)"
  return `${c.issuer || "unknown issuer"} · serial ${c.serial.slice(0, 12)}… · ${c.key_type} · ${how}`
}

function CertCard({ app, c, folded, setFolded }: { app: AppData; c: Certificate; folded: boolean; setFolded: (f: boolean) => void }) {
  const ts = app.db.targets.filter((t) => t.cert_id === c.id)
  const states = ts.map((t) => targetState(app.schema, t, c))
  const bad = states.filter((s) => s === "error").length
  const needs = states.filter((s) => s === "action").length
  const [hoverStop, setHoverStop] = React.useState(false)

  let expiry: React.ReactNode
  if (!c.serial) {
    expiry = c.issuing ? null : (
      <div className={cn("text-lg font-bold", !isCancelled(c) && c.last_error && "text-bad")}>
        {isCancelled(c) ? "cancelled" : c.last_error ? "failed" : "not issued"}
      </div>
    )
  } else {
    const d = daysLeft(c.not_after)
    const tone = expiryTone(app, d)
    expiry = (
      <>
        <div className={cn("text-lg leading-tight font-bold", tone === "bad" ? "text-bad" : tone === "warn" ? "text-warn" : "text-ok")}>
          {d < 0 ? "expired" : d + " days"}
        </div>
        <Meta>expires {fmt(c.not_after)}</Meta>
        <div className="mt-1.5 h-1.5 w-full overflow-hidden rounded-full bg-muted">
          <i
            className={cn("block h-full rounded-full", tone === "bad" ? "bg-bad" : tone === "warn" ? "bg-warn" : "bg-ok")}
            style={{ width: Math.max(2, Math.min(100, (d / 90) * 100)) + "%" }}
          />
        </div>
      </>
    )
  }

  return (
    <Card className="mb-4 gap-0 py-0">
      <div className="flex flex-wrap items-start gap-3 px-4 py-3.5">
        <button
          type="button"
          className="mt-0.5 rounded p-0.5 text-muted-foreground hover:bg-muted hover:text-foreground"
          aria-label={(folded ? "Expand " : "Collapse ") + c.name}
          aria-expanded={!folded}
          title={folded ? "Show the targets and log" : "Fold this certificate up"}
          onClick={() => setFolded(!folded)}
        >
          <ChevronRightIcon className={cn("size-4 transition-transform", !folded && "rotate-90")} />
        </button>
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <h2 className="text-[15px] font-semibold">{c.name}</h2>
            {!c.enabled ? <Chip>disabled</Chip> : null}
            {c.source === "import" ? <Chip>imported</Chip> : c.auto_renew ? null : <Chip tone="warn">manual renewal</Chip>}
            {(c.issuer || "").includes("STAGING") ? (
              <Chip
                tone="warn"
                title="Issued by the Let's Encrypt staging CA, which is for testing. Set the directory to production in Settings to reissue and redeploy it."
              >
                test certificate: not trusted by browsers
              </Chip>
            ) : null}
            {reissueDirection(app, c) ? <Chip tone="info">will be reissued from {dirLabel(effectiveDir(app, c))}</Chip> : null}
          </div>
          <div className="mt-0.5 font-mono text-[13px] break-all">{c.domains.join(", ")}</div>
          <Meta className="mt-0.5">{certMeta(app, c)}</Meta>
          {c.last_error ? <ErrText className="mt-1">Last error: {c.last_error}</ErrText> : null}
          {folded ? (
            // folded: say what is hidden, so a problem under a closed certificate is still seen
            <div className="mt-2 flex flex-wrap gap-1.5">
              <Chip>{ts.length === 1 ? "1 target" : ts.length + " targets"}</Chip>
              {bad ? (
                <Chip tone="bad" title={(bad === 1 ? "1 target reports" : bad + " targets report") + " a problem. Expand the certificate to see which."}>
                  Error
                </Chip>
              ) : needs ? (
                <Chip
                  tone="warn"
                  title={
                    (needs === 1 ? "1 target does" : needs + " targets do") +
                    " not have the current certificate yet and needs a deployment or a manual import. Expand the certificate to see which."
                  }
                >
                  Action needed
                </Chip>
              ) : ts.length ? (
                <Chip tone="ok">OK</Chip>
              ) : null}
            </div>
          ) : null}
        </div>
        <div className="w-40 shrink-0">{expiry}</div>
        <div className="flex flex-wrap items-center gap-1.5">
          {c.source === "import" ? (
            <Tip text="Upload the new certificate; targets that were deployed to receive it">
              <Button size="sm" variant="outline" onClick={() => importForm(c)}>
                Replace
              </Button>
            </Tip>
          ) : c.issuing ? (
            // spinner while it runs; on hover the same button becomes a red Stop
            <Tip text={issuingTooltip(c)}>
              <Button
                size="sm"
                variant={hoverStop ? "destructive" : "outline"}
                aria-label="Stop issuing"
                className="min-w-24"
                onMouseEnter={() => setHoverStop(true)}
                onMouseLeave={() => setHoverStop(false)}
                onFocus={() => setHoverStop(true)}
                onBlur={() => setHoverStop(false)}
                onClick={() => act("POST", `/api/certs/${c.id}/cancel`, "Stopping…")}
              >
                {hoverStop ? (
                  <>
                    <SquareIcon className="fill-current" /> Stop
                  </>
                ) : (
                  <>
                    <Spinner /> Issuing…
                  </>
                )}
              </Button>
            </Tip>
          ) : (
            <Button size="sm" variant="outline" onClick={() => act("POST", `/api/certs/${c.id}/renew`, "Issuance started - the ACME log shows progress")}>
              {c.serial ? "Renew now" : "Issue now"}
            </Button>
          )}
          {c.serial && !c.issuing ? (
            <Tip text="Download the certificate and its private key as a file, for a device CertSmith cannot deploy to">
              <Button size="sm" variant="ghost" onClick={() => exportForm(c)}>
                Download
              </Button>
            </Tip>
          ) : null}
          <Button size="sm" variant="ghost" onClick={() => (c.source === "import" ? importedEditForm(c) : certForm(c))}>
            Edit
          </Button>
        </div>
      </div>
      {folded || c.source === "import" ? null : <PersistPanel app={app} c={c} />}
      {folded || c.source === "import" ? null : (
        <div className="border-t px-4 py-2">
          <LogPanel c={c} />
        </div>
      )}
      {folded ? null : (
        <div className="border-t bg-muted/20">
          {ts.length ? (
            ts.map((t) => <TargetRow key={t.id} app={app} t={t} c={c} />)
          ) : (
            <div className="flex items-center justify-between gap-3 px-4 py-3">
              <Meta>No targets yet - this certificate is not deployed anywhere.</Meta>
              <Button size="sm" variant="outline" onClick={() => targetForm(null, c.id)}>
                Add target
              </Button>
            </div>
          )}
        </div>
      )}
    </Card>
  )
}

// A numbered checklist (provider, certificate, target) shown while setup is incomplete. The step to do
// now is highlighted, the later ones say what they wait for, and a locked step has no working button.
export function SetupGuide({ app }: { app: AppData }) {
  const st = setupState(app)
  if (st.complete) return null
  const doneProvider = st.providers > 0 || st.certs > 0
  const doneCert = st.certs > 0
  const doneTarget = st.targets > 0
  const step = (n: number, title: string, text: string, done: boolean, locked: boolean, lockedText: string, btn: React.ReactNode) => (
    <div
      className={cn(
        "rounded-lg border p-3.5",
        done ? "border-ok/30 bg-ok-soft/40" : locked ? "opacity-70" : "border-primary/40 bg-primary/5 ring-1 ring-primary/20",
      )}
    >
      <div className="mb-1 flex items-center gap-2">
        <span
          className={cn(
            "flex size-6 items-center justify-center rounded-full text-xs font-bold",
            done ? "bg-ok text-white" : locked ? "bg-muted text-muted-foreground" : "bg-primary text-primary-foreground",
          )}
        >
          {done ? <CheckIcon className="size-3.5" /> : locked ? <LockIcon className="size-3" /> : n}
        </span>
        <strong>{title}</strong>
      </div>
      <Meta className="mb-2">{locked ? lockedText : text}</Meta>
      {done ? null : btn}
    </div>
  )
  return (
    <section role="region" aria-label="Set up in this order" className="mb-5 rounded-xl border bg-card p-4">
      <div className="mb-3">
        <strong>Set up in this order</strong>
        <Meta className="inline"> Each step needs the one before it, so nothing can be added out of order.</Meta>
      </div>
      <div className="grid gap-3 md:grid-cols-3">
        {step(
          1,
          "Certificate provider",
          "Where certificates come from: Let's Encrypt or another CA, with the DNS credentials that prove the names. Or import a certificate you already have.",
          doneProvider,
          false,
          "",
          <Button size="sm" onClick={() => providerForm(null)}>
            Add a provider
          </Button>,
        )}
        {step(
          2,
          "Certificate",
          "The names to issue (or the imported certificate), kept renewed by CertSmith.",
          doneCert,
          !st.canCert,
          "Locked: add a certificate provider first (step 1).",
          <Button size="sm" variant={st.canCert ? "default" : "outline"} disabled={!st.canCert} onClick={() => certForm(null)}>
            Add a certificate
          </Button>,
        )}
        {step(
          3,
          "Target",
          "The devices and services that receive the certificate: FortiGate, FortiManager, Proxmox and others.",
          doneTarget,
          !st.canTarget,
          "Locked: add a certificate first (step 2). A Monitor only target, which just watches an address, can be added now.",
          <div className="flex flex-wrap gap-2">
            <Button size="sm" variant={st.canTarget ? "default" : "outline"} disabled={!st.canTarget} onClick={() => targetForm(null)}>
              Add a target
            </Button>
            {!st.canTarget ? (
              <Button size="sm" variant="ghost" onClick={() => targetForm(null)}>
                Monitor an address
              </Button>
            ) : null}
          </div>,
        )}
      </div>
    </section>
  )
}

function Tile({ n, label, tone }: { n: number; label: string; tone?: "ok" | "warn" | "bad" }) {
  return (
    <Card className="gap-0 px-4 py-3.5">
      <div className={cn("text-2xl font-bold tabular-nums", tone === "warn" ? "text-warn" : tone === "bad" ? "text-bad" : tone === "ok" ? "text-ok" : "")}>
        {n}
      </div>
      <Meta>{label}</Meta>
    </Card>
  )
}

// Checks every endpoint now and says at the bottom of the screen when it has finished, and how it went.
async function checkEndpoints(setBusy: (b: boolean) => void) {
  setBusy(true)
  toastBusy("Checking endpoints…")
  try {
    const r = await api("POST", "/api/probe")
    await refresh()
    const n = r.checked || 0
    const pl = n === 1 ? "endpoint" : "endpoints"
    if (!n) toastInfo("Endpoint check finished: no target has an address to check.", 5000)
    else if (!r.problems) toastInfo(`Endpoint check finished: ${n} ${pl} checked, all serving the expected certificate.`, 5000)
    else toastBad(`Endpoint check finished: ${r.problems} of ${n} ${pl} need attention.`, 8000)
  } catch (e) {
    toastBad(errorText(e))
  } finally {
    setBusy(false)
  }
}

export function Overview() {
  const app = useApp()!
  const go = useNav()
  const [folded, setFolded] = useStoredSet("certsmith.collapsed")
  const [probing, setProbing] = React.useState(false)
  const certs = app.db.certificates
  const targets = app.db.targets
  const s = app.db.settings
  const attention = certs.filter(
    (c) =>
      c.enabled &&
      (c.last_error ||
        !c.serial ||
        daysLeft(c.not_after) <= s.warn_days ||
        targets.some((t) => t.cert_id === c.id && targetState(app.schema, t, c) === "action")),
  ).length
  const badTargets = targets.filter((t) => targetState(app.schema, t, byId(certs, t.cert_id)) === "error").length
  const allFolded = certs.length > 0 && certs.every((c) => folded.has(c.id))
  const canCert = setupState(app).canCert
  const needEmail =
    !s.acme_email &&
    s.acme_directory !== "selfsigned" &&
    (!app.db.dns_providers.length || app.db.dns_providers.some((p) => !isEAB(p) || !p.email)) &&
    !(certs.length && certs.every((c) => c.source === "import")) // only imported certificates: nothing is issued
  const watch = targets.filter((t) => !t.cert_id)

  return (
    <div>
      <PageHead
        title="Certificates"
        sub={
          "Certificates issued and renewed by CertSmith, with the targets each one is deployed to." +
          (s.acme_directory === "staging"
            ? " Let's Encrypt is set to staging: certificates it issues are for testing and are not trusted by clients."
            : s.acme_directory === "selfsigned"
              ? " Let's Encrypt is set to the built-in test CA: certificates it issues are not trusted by clients."
              : "")
        }
        actions={
          <>
            {certs.length > 1 ? (
              <Button
                variant="ghost"
                onClick={() =>
                  setFolded(
                    certs.map((c) => c.id),
                    !allFolded,
                  )
                }
              >
                {allFolded ? "Expand all" : "Collapse all"}
              </Button>
            ) : null}
            <Tip text="Connects to every target now and checks the certificate it is serving: the right one, still valid, chain complete. Changes nothing.">
              <Button id="probe-btn" variant="outline" disabled={probing} onClick={() => checkEndpoints(setProbing)}>
                {probing ? <Spinner /> : null}
                Check endpoints
              </Button>
            </Tip>
            <Tip text={canCert ? undefined : "Add a certificate provider first: certificates are proven with its DNS credentials"}>
              <Button disabled={!canCert} onClick={() => certForm(null)}>
                Add certificate
              </Button>
            </Tip>
          </>
        }
      />
      <SetupGuide app={app} />
      {needEmail ? (
        <Alert variant="warn" className="mb-4">
          <AlertDescription>
            <span>
              Set an account email in{" "}
              <a href="#/settings" className="font-semibold text-inherit underline" onClick={(e) => (e.preventDefault(), go("settings"))}>
                Settings
              </a>{" "}
              before issuing certificates.
            </span>
          </AlertDescription>
        </Alert>
      ) : null}
      {app.update?.available ? (
        <Alert variant="info" className="mb-4">
          <AlertDescription className="text-foreground">
            <span>
              Version {plainVersion(app.update.latest)} is available.{" "}
              <a href="#/settings" className="font-semibold" onClick={(e) => (e.preventDefault(), go("settings"))}>
                See Settings
              </a>{" "}
              for how to update.
            </span>
          </AlertDescription>
        </Alert>
      ) : null}
      {app.db.pending_dns.map((p) => (
        <Alert key={p.id} variant="warn" className="mb-4">
          <AlertDescription>
            <span>
              A DNS test may have left a TXT record in the zone: <span className="font-mono">{p.fqdn.replace(/\.$/, "") + " = " + p.value}</span>. Delete it in
              the DNS provider's console, then{" "}
              <button
                type="button"
                className="font-semibold underline"
                onClick={async () => {
                  await api("POST", "/api/dns/pending/" + p.id + "/dismiss")
                  refresh()
                }}
              >
                dismiss this notice
              </button>
              .
            </span>
          </AlertDescription>
        </Alert>
      ))}
      <div className="mb-5 grid grid-cols-2 gap-3 md:grid-cols-4">
        <Tile n={certs.length} label="certificates" />
        <Tile n={attention} label="need attention" tone={attention ? "warn" : "ok"} />
        <Tile n={targets.length} label="deployment targets" />
        <Tile n={badTargets} label="targets with problems" tone={badTargets ? "bad" : "ok"} />
      </div>
      {certs.map((c) => (
        <CertCard key={c.id} app={app} c={c} folded={folded.has(c.id)} setFolded={(f) => setFolded([c.id], f)} />
      ))}
      {watch.length ? (
        <>
          <h2 className="mt-6 mb-2.5 text-[15px] font-semibold">Monitor-only endpoints</h2>
          <Card className="gap-0 py-0">
            {watch.map((t) => (
              <TargetRow key={t.id} app={app} t={t} />
            ))}
          </Card>
        </>
      ) : null}
    </div>
  )
}
