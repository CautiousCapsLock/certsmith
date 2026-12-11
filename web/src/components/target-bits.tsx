import * as React from "react"

import { Breakable, Chip, ErrText, Fold, LogBox, Meta, Mono, Tip } from "@/components/common"
import { Button } from "@/components/ui/button"
import { Spinner } from "@/components/ui/spinner"
import { callsDialog } from "@/dialogs/calls"
import { targetForm } from "@/dialogs/target"
import { api, errorText } from "@/lib/api"
import { callFailed, describeProbeError, isManual, kindLabel, targetAddress, usesAPI, descOf } from "@/lib/domain"
import { ago, daysLeft, stamp, zero } from "@/lib/format"
import { toastBad, toastOk } from "@/lib/notify"
import { refresh, type AppData } from "@/lib/store"
import type { Call, Certificate, Probe, Target } from "@/lib/types"

// Runs a short action on the server and says how it went.
export async function act(method: string, path: string, okMsg: string) {
  try {
    await api(method, path)
    toastOk(okMsg)
    await refresh()
    setTimeout(refresh, 800)
  } catch (e) {
    toastBad(errorText(e))
  }
}

export function TargetStatus({ app, t, c }: { app: AppData; t: Target; c?: Certificate }) {
  const s = app.schema
  if (!t.enabled) return <Chip>disabled</Chip>
  if (t.kind === "watch") return <Chip>monitoring</Chip>
  if (isManual(s, t.kind)) {
    const ps = t.probes || []
    const watched = !t.cert_id // no certificate chosen: only what the device serves is watched
    if (!watched && (!c || !c.serial)) return <Chip tone="warn">waiting for certificate</Chip>
    if (!ps.length) return <Chip>waiting for the first check</Chip>
    if (ps.some((p) => p.error))
      return (
        <Chip tone="bad" title="The device could not be reached on every checked port.">
          unreachable
        </Chip>
      )
    if (watched)
      return (
        <Chip tone="ok" title="No certificate is chosen, so CertSmith only watches what the device serves: expiry and an incomplete chain.">
          monitoring
        </Chip>
      )
    if (ps.every((p) => p.match))
      return (
        <Chip tone="ok" title="The device is serving this certificate.">
          installed
        </Chip>
      )
    return (
      <Chip
        tone="warn"
        title="The device is serving a different certificate. Import the current one in the device console; CertSmith cannot do it for this device."
      >
        import needed
      </Chip>
    )
  }
  if (t.last_error) return <Chip tone="bad">deploy failed</Chip>
  if (!c || !c.serial) return <Chip tone="warn">waiting for certificate</Chip>
  if (t.paused)
    return (
      <Chip tone="warn" title="Automatic deployment is paused. Renewals are still issued but are not pushed to this device until you resume.">
        {t.deployed_serial !== c.serial ? "paused: new certificate waiting" : "paused"}
      </Chip>
    )
  if (t.deployed_serial !== c.serial) return t.auto_deploy ? <Chip tone="warn">pending</Chip> : <Chip tone="info">ready: press Deploy</Chip>
  return <Chip tone="ok">deployed</Chip>
}

// The words of the status, for filtering and sorting the targets list.
export function targetStatusText(app: AppData, t: Target, c?: Certificate): string {
  const s = app.schema
  if (!t.enabled) return "disabled"
  if (t.kind === "watch") return "monitoring"
  if (isManual(s, t.kind)) {
    const ps = t.probes || []
    if (t.cert_id && (!c || !c.serial)) return "waiting for certificate"
    if (!ps.length) return "waiting for the first check"
    if (ps.some((p) => p.error)) return "unreachable"
    if (!t.cert_id) return "monitoring"
    return ps.every((p) => p.match) ? "installed" : "import needed"
  }
  if (t.last_error) return "deploy failed"
  if (!c || !c.serial) return "waiting for certificate"
  if (t.paused) return t.deployed_serial !== c.serial ? "paused: new certificate waiting" : "paused"
  if (t.deployed_serial !== c.serial) return t.auto_deploy ? "pending" : "ready: press Deploy"
  return "deployed"
}

// The one-line summary a plugin returns after a deployment ("a; b; c") as a short list.
export function DeploymentNotes({ message }: { message: string }) {
  const items = String(message || "")
    .split(/;\s+/)
    .map((x) => x.trim())
    .filter(Boolean)
    .map((x) => x.charAt(0).toUpperCase() + x.slice(1))
  if (items.length <= 1) return <Meta>{items[0] || ""}</Meta>
  return (
    <ul className="ml-4 list-disc text-[13px] text-muted-foreground">
      {items.map((x, i) => (
        <li key={i}>{x}</li>
      ))}
    </ul>
  )
}

export function ProbeLine({ app, p, managed, manual }: { app: AppData; p: Probe; managed: boolean; manual: boolean }) {
  const warnDays = app.db.settings.warn_days
  let st: React.ReactNode
  if (p.error) st = <Chip tone={p.bad >= 2 ? "bad" : "warn"}>unreachable</Chip>
  // a device installed by hand that is not serving the current certificate needs an import, which is not a fault
  else if (!p.match && managed && manual)
    st = (
      <Chip tone="warn" title="Import the current certificate on the device.">
        not the current certificate
      </Chip>
    )
  else if (!p.match && managed) st = <Chip tone={p.bad >= 2 ? "bad" : "warn"}>serving a different cert</Chip>
  else st = <Chip tone="ok">serving</Chip>
  const d = p.error ? 0 : daysLeft(p.not_after)
  return (
    <div className="grid grid-cols-[minmax(0,1fr)_auto] gap-x-3 gap-y-0.5 py-1" title={"checked " + ago(p.checked_at)}>
      <Mono className="break-host">
        <Breakable text={p.addr} />
      </Mono>
      <div className="col-start-2 row-start-1 flex flex-wrap justify-end gap-1.5">
        {st}
        {!p.error ? <Chip tone={d <= 7 ? "bad" : d <= warnDays ? "warn" : "ok"}>{d < 0 ? "expired" : d + " d left"}</Chip> : null}
        {!p.error && p.chain_len === 1 && !p.self_signed ? (
          <Chip
            tone="warn"
            title="The server sent only the certificate, not the intermediate CA that signed it. Browsers that cannot fetch it themselves will show the certificate as untrusted."
          >
            chain incomplete
          </Chip>
        ) : null}
      </div>
      {p.error ? (
        <div className="col-span-2">
          <ErrText>{describeProbeError(p.error)}</ErrText>
          <Meta className="font-mono text-[12px]">{p.error}</Meta>
        </div>
      ) : (
        <Meta className="col-span-2">{(p.subject || "?") + " · " + (p.issuer || "?")}</Meta>
      )}
    </div>
  )
}

// Before the first deployment the action is Deploy (always a deliberate click). Once a target has
// been deployed to, renewals go out by themselves and the action becomes Pause / Resume.
export function TargetAction({ app, t, c }: { app: AppData; t: Target; c?: Certificate }) {
  if (t.kind === "watch" || isManual(app.schema, t.kind)) return null
  if (t.deploying)
    return (
      <Button size="sm" variant="outline" disabled>
        <Spinner /> Deploying…
      </Button>
    )
  if (!t.auto_deploy) {
    const ready = !!(c && c.serial && t.deployed_serial !== c.serial)
    return (
      <Tip text="The first deployment is always started by you; renewals after it are automatic">
        <Button size="sm" variant={ready ? "default" : "outline"} onClick={() => act("POST", `/api/targets/${t.id}/deploy`, "Deployment started")}>
          Deploy
        </Button>
      </Tip>
    )
  }
  if (t.paused)
    return (
      <Tip text="Resume automatic deployment: anything renewed meanwhile is deployed">
        <Button size="sm" onClick={() => act("POST", `/api/targets/${t.id}/resume`, "Resumed: renewals will be deployed automatically")}>
          Resume
        </Button>
      </Tip>
    )
  return (
    <Tip text="Pause automatic deployment of renewals to this target">
      <Button
        size="sm"
        variant="outline"
        onClick={() => act("POST", `/api/targets/${t.id}/pause`, "Paused: renewals will not be deployed to this target until you resume")}
      >
        Pause
      </Button>
    </Tip>
  )
}

// Once a target is armed its main button is Pause/Resume, so running the deployment again by hand
// (after changing a setting on the device, or to retry) needs a button of its own.
export function RedeployButton({ app, t }: { app: AppData; t: Target }) {
  if (t.kind === "watch" || isManual(app.schema, t.kind) || t.deploying || !t.auto_deploy) return null
  return (
    <Tip text="Deploy the current certificate to this device again, now">
      <Button size="sm" variant="ghost" onClick={() => act("POST", `/api/targets/${t.id}/deploy`, "Deployment started")}>
        Redeploy
      </Button>
    </Tip>
  )
}

export function CallsButton({ t }: { t: Target }) {
  return (
    <Tip text="Every request sent to this device, and what each plugin call is for">
      <Button size="sm" variant="ghost" onClick={() => callsDialog(t)}>
        API calls
      </Button>
    </Tip>
  )
}

export function EditTargetButton({ t }: { t: Target }) {
  return (
    <Button size="sm" variant="ghost" onClick={() => targetForm(t)}>
      Edit
    </Button>
  )
}

export function callLine(c: Call) {
  const answer = c.proto === "ssh" ? (c.exit! < 0 ? "no reply" : c.exit ? "exit " + c.exit : "ok") : c.status || "no reply"
  return (
    `${stamp(c.time)}  ${c.op.padEnd(6)}  ${c.detail || c.method + " " + c.path}  ->  ${answer}` +
    (c.answer ? "  " + c.answer : "") +
    (c.error ? "  " + c.error : "") +
    `  (${c.ms} ms)`
  )
}

// Which verbose panels are open, kept while the page is redrawn.
const openCalls = new Set<string>()

// A folded "Verbose" panel with the API calls made to a target, like the ACME log under a certificate.
export function CallsPanel({ t }: { t: Target }) {
  const [open, setOpen] = React.useState(openCalls.has(t.id))
  const [calls, setCalls] = React.useState<Call[] | null>(null)
  const [err, setErr] = React.useState("")
  const busy = t.deploying
  React.useEffect(() => {
    if (!open) return
    let gone = false
    const load = () =>
      api<{ calls: Call[] }>("GET", "/api/targets/" + t.id + "/calls")
        .then((r) => !gone && setCalls(r.calls.slice(-80)))
        .catch((e) => !gone && setErr(errorText(e)))
    load()
    const iv = busy ? window.setInterval(load, 2000) : undefined
    return () => {
      gone = true
      if (iv) window.clearInterval(iv)
    }
  }, [open, t.id, busy, t.last_attempt])
  return (
    <Fold
      summary="Verbose · API calls"
      open={open}
      onOpenChange={(o) => {
        setOpen(o)
        if (o) openCalls.add(t.id)
        else openCalls.delete(t.id)
      }}
      className="my-0"
    >
      <LogBox>
        {err
          ? err
          : calls === null
            ? "Loading…"
            : !calls.length
              ? "Nothing has been sent to this device yet. Use Test connection or Deploy."
              : calls.map((c, i) => (
                  <div key={i} className={callFailed(c) ? "text-bad" : ""}>
                    {callLine(c)}
                  </div>
                ))}
      </LogBox>
    </Fold>
  )
}

// One target under its certificate: name and address, status, what the last deployment and live
// checks found, and its buttons.
export function TargetRow({ app, t, c }: { app: AppData; t: Target; c?: Certificate }) {
  const s = app.schema
  const kind = kindLabel(s, t.kind)
  const addr = targetAddress(s, t)
  const probes = t.probes || []
  return (
    <div className="grid grid-cols-1 gap-x-4 gap-y-2 border-t px-4 py-3 first:border-t-0 md:grid-cols-[minmax(0,1.1fr)_minmax(0,0.8fr)_minmax(0,2fr)_300px]">
      <div className="min-w-0">
        <div className="font-semibold">{t.name}</div>
        <Meta className="break-host font-mono text-[12px]">
          <Breakable text={addr || kind} />
        </Meta>
        {addr ? <Meta>{kind}</Meta> : null}
      </div>
      <div className="min-w-0">
        <TargetStatus app={app} t={t} c={c} />
        {t.deployed_at && !zero(t.deployed_at) && t.kind !== "watch" ? <Meta className="mt-1">deployed {ago(t.deployed_at)}</Meta> : null}
      </div>
      <div className="min-w-0">
        {t.last_error ? <ErrText>{t.last_error}</ErrText> : null}
        {t.message && !t.last_error && t.kind !== "watch" ? <DeploymentNotes message={t.message} /> : null}
        {probes.map((p, i) => (
          <ProbeLine key={i} app={app} p={p} managed={!!c} manual={isManual(s, t.kind)} />
        ))}
        {!probes.length && t.kind !== "watch" ? (
          <Meta>{descOf(s, t.kind)?.auto_verify ? "waiting for the first live check" : "no address to check"}</Meta>
        ) : null}
      </div>
      <div className="flex flex-wrap items-start justify-start gap-1.5 md:justify-end">
        <TargetAction app={app} t={t} c={c} />
        <RedeployButton app={app} t={t} />
        <CallsButton t={t} />
        <EditTargetButton t={t} />
      </div>
      {usesAPI(s, t.kind) ? (
        <div className="md:col-span-4">
          <CallsPanel t={t} />
        </div>
      ) : null}
    </div>
  )
}
