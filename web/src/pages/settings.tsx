import * as React from "react"
import { ChevronRightIcon, MinusIcon, PlusIcon } from "lucide-react"
import { cn } from "cn"

import { setUnsavedCheck } from "@/App"
import { CheckRow, Chip, CommandBlock, FormRow, Help, Meta, PasswordInput, Section, Tip } from "@/components/common"
import { releaseNotesDialog, updateDialog } from "@/components/release"
import { act, TargetStatus } from "@/components/target-bits"
import { passwordAction, twoFactorDialog } from "@/components/two-factor"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { Checkbox } from "@/components/ui/checkbox"
import { Input } from "@/components/ui/input"
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select"
import { RadioGroup, RadioGroupItem } from "@/components/ui/radio-group"
import { Spinner } from "@/components/ui/spinner"
import { Table, TableBody, TableCell, TableRow } from "@/components/ui/table"
import { Textarea } from "@/components/ui/textarea"
import { useTheme, type Theme } from "@/components/theme-provider"
import { targetForm } from "@/dialogs/target"
import { addUserForm, deleteUserForm, loginForm, regenerateUICertForm, resetUserForm } from "@/dialogs/users"
import { api, errorText } from "@/lib/api"
import { byId, colonHex, fmt, fmtDate, plainVersion, safeLink, zero } from "@/lib/format"
import { toastBad, toastOk } from "@/lib/notify"
import { refresh, setUpdateInfo, useApp, type AppData } from "@/lib/store"
import type { AlertType, Settings as S } from "@/lib/types"

function SCard({ title, intro, children, className }: { title: string; intro?: string; children: React.ReactNode; className?: string }) {
  return (
    <Card className={cn("gap-3", className)}>
      <CardHeader>
        <CardTitle className="text-[15px] font-semibold">{title}</CardTitle>
        {intro ? <CardDescription className="text-[13px]">{intro}</CardDescription> : null}
      </CardHeader>
      <CardContent>{children}</CardContent>
    </Card>
  )
}

// Settings are grouped under bars that fold, so the page can be reduced to the part being worked on.
// What is folded is remembered in this browser.
const FOLD_KEY = "certsmith.settings.folded"
function loadFolded() {
  try {
    return new Set<string>(JSON.parse(localStorage.getItem(FOLD_KEY) || "[]"))
  } catch {
    return new Set<string>()
  }
}

function Group({
  id,
  title,
  hint,
  folded,
  setFolded,
  children,
}: {
  id: string
  title: string
  hint: string
  folded: Set<string>
  setFolded: (id: string, f: boolean) => void
  children: React.ReactNode
}) {
  const open = !folded.has(id)
  return (
    <section className="mb-5">
      <button
        type="button"
        aria-expanded={open}
        onClick={() => setFolded(id, open)}
        className="mb-3 flex w-full items-center gap-2 rounded-lg border bg-card px-3.5 py-2.5 text-left hover:bg-muted/40"
      >
        <ChevronRightIcon className={cn("size-4 text-muted-foreground transition-transform", open && "rotate-90")} />
        <span className="font-semibold">{title}</span>
        <span className="truncate text-[13px] text-muted-foreground">{hint}</span>
      </button>
      {open ? <div className="grid gap-4">{children}</div> : null}
    </section>
  )
}

function Two({ left, right }: { left: React.ReactNode; right: React.ReactNode }) {
  return (
    <div className="grid items-start gap-4 lg:grid-cols-2">
      <div className="grid gap-4">{left}</div>
      <div className="grid gap-4">{right}</div>
    </div>
  )
}

// DNS resolvers: one row each with an address and a port (53 unless changed), and a button to add another.
type Res = { host: string; port: string }
const splitResolver = (entry: string): Res => {
  const m = /^\[(.+)\]:(\d+)$/.exec(entry) || /^([^:]+):(\d+)$/.exec(entry)
  return m ? { host: m[1], port: m[2] } : { host: entry.replace(/^\[|\]$/g, ""), port: "53" }
}
const joinResolvers = (rows: Res[]) =>
  rows
    .map((r) => {
      const host = r.host.trim()
      if (!host) return null
      const port = parseInt(r.port || "53", 10)
      if (!(port >= 1 && port <= 65535)) throw new Error("Resolver port must be between 1 and 65535")
      return (host.includes(":") ? "[" + host + "]" : host) + ":" + port
    })
    .filter(Boolean) as string[]

function ResolverRows({ rows, onChange }: { rows: Res[]; onChange: (r: Res[]) => void }) {
  const list = rows.length ? rows : [{ host: "", port: "53" }]
  const set = (i: number, r: Partial<Res>) => onChange(list.map((x, j) => (j === i ? { ...x, ...r } : x)))
  return (
    <div className="grid gap-2">
      {list.map((r, i) => (
        <div key={i} className="flex gap-2">
          <Input
            placeholder="e.g. 1.1.1.1"
            spellCheck={false}
            autoComplete="off"
            aria-label="Resolver address"
            className="font-mono text-[13px]"
            value={r.host}
            onChange={(e) => set(i, { host: e.target.value })}
          />
          <Input type="number" min={1} max={65535} aria-label="Port" className="w-24" value={r.port} onChange={(e) => set(i, { port: e.target.value })} />
          <Button
            type="button"
            variant="outline"
            size="icon"
            title="Remove this resolver"
            aria-label="Remove resolver"
            onClick={() => onChange(list.length > 1 ? list.filter((_, j) => j !== i) : [{ host: "", port: "53" }])}
          >
            <MinusIcon />
          </Button>
        </div>
      ))}
      <div>
        <Button type="button" variant="outline" size="sm" onClick={() => onChange([...list, { host: "", port: "53" }])}>
          <PlusIcon /> Add resolver
        </Button>
      </div>
    </div>
  )
}

// The form's own copy of the settings: what is typed stays here until Save.
type Form = {
  acme_directory: string
  acme_email: string
  renew_before_days: string
  warn_days: string
  probe_minutes: string
  keep_on_device: string
  resolvers: Res[]
  dns_check: string
  dns_wait_seconds: string
  webhook_url: string
  update_check: boolean
  test_builds: boolean
  trusted_proxies: string
  routing: { email: string[]; webhook: string[] }
  smtp: {
    enabled: boolean
    host: string
    port: string
    security: string
    username: string
    password: string
    from: string
    to: string
  }
}

const successIds = ["cert.issued", "deploy.ok", "alert.cleared"]

function toForm(s: S, types: AlertType[]): Form {
  // Until a choice has been saved, the earlier behaviour is shown: every problem on both channels,
  // successes only if the old switch was on.
  const routed = (ch: "email" | "webhook") =>
    types
      .filter((t) => (s.alert_routing ? (s.alert_routing[ch] || []).includes(t.id) : t.problem || (!!s.notify_success && successIds.includes(t.id))))
      .map((t) => t.id)
  const m = s.smtp
  return {
    acme_directory: s.acme_directory,
    acme_email: s.acme_email,
    renew_before_days: String(s.renew_before_days ?? ""),
    warn_days: String(s.warn_days ?? ""),
    probe_minutes: String(s.probe_minutes ?? ""),
    keep_on_device: String(s.keep_on_device || 3),
    resolvers: (s.dns_resolvers || []).map(splitResolver),
    dns_check: s.dns_check || "auto",
    dns_wait_seconds: String(s.dns_wait_seconds || 25),
    webhook_url: s.webhook_url || "",
    update_check: !s.update_check_disabled,
    test_builds: !!s.test_builds,
    trusted_proxies: (s.trusted_proxies || []).join("\n"),
    routing: { email: routed("email"), webhook: routed("webhook") },
    smtp: {
      enabled: m.enabled,
      host: m.host,
      port: String(m.port || 587),
      security: m.security || "starttls",
      username: m.username,
      password: m.password,
      from: m.from,
      to: (m.to || []).join(", "),
    },
  }
}

function collect(f: Form, s: S) {
  return {
    acme_directory: f.acme_directory,
    acme_email: f.acme_email,
    renew_before_days: +f.renew_before_days || 30,
    warn_days: +f.warn_days || 14,
    probe_minutes: +f.probe_minutes || 15,
    keep_on_device: +f.keep_on_device || 3,
    dns_resolvers: joinResolvers(f.resolvers),
    dns_check: f.dns_check,
    dns_wait_seconds: +f.dns_wait_seconds || 25,
    notify_success: !!s.notify_success,
    webhook_url: f.webhook_url.trim(),
    update_check_disabled: !f.update_check,
    test_builds: f.test_builds,
    trusted_proxies: f.trusted_proxies.split(/[\s,]+/).filter(Boolean),
    alert_routing: f.routing,
    smtp: {
      enabled: f.smtp.enabled,
      host: f.smtp.host.trim(),
      port: +f.smtp.port || 587,
      security: f.smtp.security,
      username: f.smtp.username,
      password: f.smtp.password,
      from: f.smtp.from.trim(),
      to: f.smtp.to
        .split(",")
        .map((x) => x.trim())
        .filter(Boolean),
    },
  }
}

// a stable picture of the form, for "unsaved changes"; a bad resolver port still counts as a change
const snapshot = (f: Form) => JSON.stringify(f)

function AlertTypes({ types, routing, onChange }: { types: AlertType[]; routing: Form["routing"]; onChange: (r: Form["routing"]) => void }) {
  const col = (ch: "email" | "webhook") => {
    const all = types.length > 0 && types.every((t) => routing[ch].includes(t.id))
    const some = types.some((t) => routing[ch].includes(t.id))
    return (
      <label className="inline-flex flex-col items-center gap-1 text-[12px] font-semibold">
        <Checkbox
          aria-label={"All alert types by " + ch}
          checked={all}
          indeterminate={!all && some}
          onCheckedChange={(v) => onChange({ ...routing, [ch]: v ? types.map((t) => t.id) : [] })}
        />
        {ch === "email" ? "Email" : "Webhook"}
      </label>
    )
  }
  const toggle = (ch: "email" | "webhook", id: string, on: boolean) =>
    onChange({
      ...routing,
      [ch]: on ? types.filter((t) => t.id === id || routing[ch].includes(t.id)).map((t) => t.id) : routing[ch].filter((x) => x !== id),
    })
  let group = ""
  const rows: React.ReactNode[] = []
  types.forEach((t) => {
    if (t.group !== group) {
      group = t.group
      rows.push(
        <TableRow key={"g" + group} className="hover:bg-transparent">
          <TableCell colSpan={3} className="pt-3 pb-1 text-[12px] font-semibold tracking-wide text-muted-foreground uppercase">
            {group}
          </TableCell>
        </TableRow>,
      )
    }
    rows.push(
      <TableRow key={t.id}>
        <TableCell className="whitespace-normal">{t.label}</TableCell>
        {(["email", "webhook"] as const).map((ch) => (
          <TableCell key={ch} className="w-20 text-center">
            <Checkbox aria-label={t.label + " by " + ch} checked={routing[ch].includes(t.id)} onCheckedChange={(v) => toggle(ch, t.id, !!v)} />
          </TableCell>
        ))}
      </TableRow>,
    )
  })
  return (
    <Table>
      <TableBody>
        <TableRow className="hover:bg-transparent">
          <TableCell className="font-semibold">Send an alert when…</TableCell>
          <TableCell className="w-20 text-center">{col("email")}</TableCell>
          <TableCell className="w-20 text-center">{col("webhook")}</TableCell>
        </TableRow>
        {rows}
      </TableBody>
    </Table>
  )
}

function WebUICard({ app }: { app: AppData }) {
  const mine = app.db.targets.find((t) => t.kind === "selfui")
  const cert = mine ? byId(app.db.certificates, mine.cert_id) : undefined
  const u = app.uiCert || {}
  const until = u.not_after && !zero(u.not_after) ? "valid until " + fmtDate(u.not_after) : ""
  const fp = u.fingerprint ? "SHA-256 " + colonHex(u.fingerprint).split(":").slice(0, 12).join(":") + "…" : ""
  let current: React.ReactNode
  if (!u.tls) {
    current = (
      <p>
        <strong>Not used. </strong>This page is served over plain HTTP: HTTPS is provided by a reverse proxy in front of CertSmith, which holds the certificate.
      </p>
    )
  } else if (u.error) {
    current = (
      <p>
        <strong>Unknown. </strong>The certificate file could not be read: {u.error}
      </p>
    )
  } else if (u.self_signed) {
    current = (
      <div className="grid gap-1">
        <div className="flex flex-wrap items-center gap-2">
          <Chip tone="warn">self-signed</Chip>
          <strong>{u.bootstrap ? "Self-signed certificate created by CertSmith" : "Self-signed certificate: " + u.subject}</strong>
        </div>
        <Meta>{[until, fp].filter(Boolean).join(" · ")}</Meta>
        <Meta>
          {u.bootstrap
            ? "CertSmith renews this certificate by itself 30 days before it expires."
            : "This certificate was not created by CertSmith, so it is left alone and not renewed. Use Configure SSL certificate to install a trusted one."}
        </Meta>
        {u.missing_names?.length ? (
          <Meta className="text-warn">It does not list {u.missing_names.join(", ")}, which this server now uses. Regenerate it to include them.</Meta>
        ) : null}
      </div>
    )
  } else {
    const managed = !!(mine && cert && mine.deployed_serial && mine.deployed_serial === cert.serial)
    current = (
      <div className="grid gap-1">
        <div className="flex flex-wrap items-center gap-2">
          <Chip tone="ok">{managed ? "managed by CertSmith" : "installed"}</Chip>
          <strong>{u.subject}</strong>
        </div>
        <Meta>{["issued by " + u.issuer, until].filter(Boolean).join(" · ")}</Meta>
        {u.names?.length ? <Meta>Names: {u.names.slice(0, 6).join(", ") + (u.names.length > 6 ? " …" : "")}</Meta> : null}
        <Meta>
          {managed
            ? `CertSmith renews it automatically (certificate "${cert!.name}").`
            : "It was installed outside CertSmith, or CertSmith has not deployed its own certificate to this page yet."}
        </Meta>
      </div>
    )
  }
  return (
    <SCard
      title="HTTPS certificate"
      intro="This page uses a self-signed certificate until a certificate from a trusted authority is installed. CertSmith can issue one for it and keep it renewed."
    >
      {current}
      {mine && u.tls ? (
        <Meta className="mt-2 flex flex-wrap items-center gap-2">
          Configured certificate: {cert ? cert.name : "none chosen"} <TargetStatus app={app} t={mine} c={cert} />
        </Meta>
      ) : null}
      {u.tls ? (
        <div className="mt-4 flex flex-wrap gap-2">
          <Button
            variant="outline"
            onClick={() => {
              if (mine) return targetForm(mine)
              if (!app.db.certificates.length) return toastBad("Add a certificate first, for the name you will use to open this page")
              targetForm(null, undefined, "selfui")
            }}
          >
            Configure SSL certificate
          </Button>
          {/* installing the chosen certificate is one click here: primary while it is not on the page yet */}
          {mine && cert && cert.serial ? (
            <Tip text={mine.deployed_serial === cert.serial ? "Install the certificate on this page again" : "Install the chosen certificate on this page now"}>
              <Button
                variant={mine.deployed_serial === cert.serial ? "ghost" : "default"}
                disabled={mine.deploying}
                onClick={() => act("POST", `/api/targets/${mine.id}/deploy`, "Installing the certificate on this page…")}
              >
                {mine.deployed_serial === cert.serial ? "Redeploy" : "Deploy now"}
              </Button>
            </Tip>
          ) : null}
          {u.bootstrap ? (
            <Button variant="ghost" onClick={regenerateUICertForm}>
              Regenerate certificate
            </Button>
          ) : null}
        </div>
      ) : null}
    </SCard>
  )
}

// The installed version, and whether a newer release has been published.
function SoftwareCard({ app, form, set }: { app: AppData; form: Form; set: (f: Partial<Form>) => void }) {
  const ver = plainVersion(app.version) || "unknown"
  const build = String(app.version).split("+")[1] || ""
  const info = app.update
  const [busy, setBusy] = React.useState(false)
  const link = safeLink(info?.url)
  const pre = /-/.test(plainVersion(info?.latest))
  return (
    <SCard title="Software" intro="The installed version, and whether a newer release has been published.">
      <div className="mb-2 flex flex-wrap items-baseline gap-2">
        <strong>Version {ver}</strong>
        {build ? <Meta className="inline">build {build}</Meta> : null}
      </div>
      {!info ? (
        <Meta>Update checks are not available in this build.</Meta>
      ) : (
        <div className="grid gap-1.5">
          {info.available ? (
            <>
              <div className="flex flex-wrap items-center gap-2">
                <Chip tone="warn">Update available</Chip>
                <strong>Version {plainVersion(info.latest)}</strong>
                {link ? (
                  <a href={link} target="_blank" rel="noopener">
                    Release page
                  </a>
                ) : null}
              </div>
              {app.canUpdate ? (
                <div className="my-1">
                  <Button onClick={() => updateDialog(info.latest!, app.version)}>Update now</Button>
                </div>
              ) : null}
              <Meta>
                {(app.canUpdate ? "Or run this" : "To update, run this") +
                  " on the server that runs CertSmith, as root or with sudo. Settings and data are kept, and the previous version is restored if the new one does not start."}
              </Meta>
              <CommandBlock
                text={
                  (pre ? "CERTSMITH_VERSION=" + info.latest + " " : "") +
                  'bash -c "$(wget -nv -O- https://raw.githubusercontent.com/' +
                  info.repo +
                  '/main/get.sh)"'
                }
              />
            </>
          ) : info.latest ? (
            <div className="flex flex-wrap items-center gap-2">
              <Chip tone="ok">Up to date</Chip>
              <Meta className="inline">The latest published release is {plainVersion(info.latest)}.</Meta>
            </div>
          ) : null}
          {info.error ? <Meta className="text-warn">Could not check for updates: {info.error}</Meta> : null}
          <Meta>{info.checked_at && !zero(info.checked_at) ? "Last checked " + fmt(info.checked_at) + "." : "Not checked yet."}</Meta>
        </div>
      )}
      <div className="my-3 flex flex-wrap gap-2">
        <Button
          variant="outline"
          disabled={busy}
          onClick={async () => {
            setBusy(true)
            try {
              setUpdateInfo(await api("POST", "/api/update/check"))
            } catch (e) {
              toastBad(errorText(e))
            }
            setBusy(false)
          }}
        >
          {busy ? <Spinner /> : null}
          Check now
        </Button>
        <Tip text="What this version brings, and what a newer one would change">
          <Button variant="outline" onClick={() => releaseNotesDialog(app.update, app.version)}>
            Release notes
          </Button>
        </Tip>
      </div>
      <CheckRow
        checked={form.update_check}
        onChange={(v) => set({ update_check: v })}
        label="Check for updates automatically"
        help="Asks the release host (api.github.com) once a day whether a newer version has been published. Nothing about this installation is sent."
      />
      <CheckRow
        checked={form.test_builds}
        onChange={(v) => set({ test_builds: v })}
        label="Offer test builds"
        help="Also offers pre-releases, which are for trying out before a release. Going back to an older version is not supported: use this on a test installation."
      />
    </SCard>
  )
}

// The colour theme is a preference of this browser, applied at once and kept in localStorage.
function ThemeCard() {
  const { theme, setTheme } = useTheme()
  return (
    <SCard title="Appearance" intro="The colour theme of this page. It applies at once, and is remembered in this browser only.">
      <RadioGroup aria-label="Colour theme" value={theme} onValueChange={(v) => setTheme(v as Theme)} className="flex flex-wrap gap-5">
        {(
          [
            ["light", "Light"],
            ["dark", "Dark"],
            ["system", "Follow system"],
          ] as const
        ).map(([v, label]) => (
          <label key={v} className="flex cursor-pointer items-center gap-2 font-medium">
            <RadioGroupItem value={v} />
            {label}
          </label>
        ))}
      </RadioGroup>
    </SCard>
  )
}

function UsersCard({ app }: { app: AppData }) {
  const [cur, setCur] = React.useState("")
  const [pw, setPw] = React.useState("")
  const [pw2, setPw2] = React.useState("")
  const [busy, setBusy] = React.useState(false)
  const me = app.users.find((u) => u.name === app.me)
  const required = !!app.db.settings.require_two_factor
  return (
    <SCard title="Users" intro="All users listed can sign in and have full administrative access. There are no separate roles.">
      <div className="mb-3 divide-y rounded-lg border">
        {app.users.map((u) => (
          <div key={u.name} className="flex flex-wrap items-center justify-between gap-3 px-3.5 py-2.5">
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <strong>{u.name}</strong>
                {u.name === app.me ? <Chip tone="ok">you</Chip> : null}
                {u.two_factor ? <Chip tone="info">two-factor</Chip> : required ? <Chip tone="warn">no two-factor yet</Chip> : null}
              </div>
              <Meta title={"Added " + fmt(u.created)}>
                {u.last_login && !zero(u.last_login)
                  ? "last signed in " + fmt(u.last_login) + (u.last_login_from ? " from " + u.last_login_from : "")
                  : "no sign-in recorded"}
              </Meta>
            </div>
            {/* your own password and two-factor sign-in have their place below */}
            {u.name === app.me ? (
              <Meta>Change yours below</Meta>
            ) : (
              <div className="flex flex-wrap gap-1.5">
                {u.two_factor ? (
                  <Button
                    size="sm"
                    variant="ghost"
                    onClick={() =>
                      passwordAction({
                        title: "Reset two-factor sign-in for " + u.name + "?",
                        text: (
                          <p>
                            For a lost phone and no recovery codes. {u.name} is signed out
                            {required
                              ? " and sets two-factor sign-in up again at the next sign-in."
                              : " and signs in with the password alone until they set it up again."}
                          </p>
                        ),
                        button: "Reset two-factor sign-in",
                        destructive: true,
                        done: "Two-factor sign-in of " + u.name + " removed",
                        run: (c) => api("POST", "/api/users/" + encodeURIComponent(u.name) + "/2fa/reset", { confirm: c }),
                      })
                    }
                  >
                    Reset two-factor
                  </Button>
                ) : null}
                <Button size="sm" variant="ghost" onClick={() => resetUserForm(u.name)}>
                  Reset password
                </Button>
                <Button size="sm" variant="destructive" onClick={() => deleteUserForm(u.name)}>
                  Delete
                </Button>
              </div>
            )}
          </div>
        ))}
      </div>
      <Button variant="outline" onClick={addUserForm}>
        Add user
      </Button>

      <Section>Your two-factor sign-in</Section>
      {me?.two_factor ? (
        <>
          <div className="mb-2 flex items-center gap-2">
            <Chip tone="ok">on</Chip>
            <Meta className="inline">Signing in asks for a code from your authenticator app.</Meta>
          </div>
          <div className="flex flex-wrap gap-2">
            <Button
              variant="outline"
              onClick={() =>
                passwordAction({
                  title: "Make new recovery codes?",
                  text: <p>New recovery codes replace the old ones, which stop working.</p>,
                  button: "Make new codes",
                  done: "New recovery codes made",
                  run: async (c) => (await api("POST", "/api/2fa/recovery", { confirm: c })).recovery_codes,
                })
              }
            >
              New recovery codes
            </Button>
            <Tip text={required ? "Two-factor sign-in is required for everyone: switch that off first" : undefined}>
              <Button
                variant="ghost"
                disabled={required}
                onClick={() =>
                  passwordAction({
                    title: "Turn off two-factor sign-in?",
                    text: <p>Signing in then needs your password alone.</p>,
                    button: "Turn off",
                    destructive: true,
                    done: "Two-factor sign-in turned off",
                    run: (c) => api("POST", "/api/2fa/disable", { confirm: c }),
                  })
                }
              >
                Turn off
              </Button>
            </Tip>
          </div>
        </>
      ) : (
        <>
          <Meta className="mb-2">
            Off. Signing in needs your password alone. With two-factor sign-in, it also needs a code from an authenticator app on your phone.
          </Meta>
          <Button variant="outline" onClick={twoFactorDialog}>
            Set up two-factor sign-in
          </Button>
        </>
      )}
      <div className="mt-4 rounded-lg border p-3">
        <CheckRow
          checked={required}
          onChange={(v) =>
            passwordAction({
              title: v ? "Require two-factor sign-in for everyone?" : "Stop requiring two-factor sign-in?",
              text: v ? (
                <p>Users who have not set it up are asked to, before anything else, the next time they sign in or use the page.</p>
              ) : (
                <p>Users who have set it up keep using it; others can sign in with a password alone.</p>
              ),
              button: v ? "Require it" : "Stop requiring it",
              done: v ? "Two-factor sign-in is now required" : "Two-factor sign-in is no longer required",
              run: async (c) => {
                await api("POST", "/api/2fa/require", {
                  required: v,
                  confirm: c,
                })
                await refresh()
              },
            })
          }
          label="Require two-factor sign-in for every user"
          help={me?.two_factor ? "Applies to everyone, including users added later." : "Set up your own two-factor sign-in first."}
          disabled={!me?.two_factor && !required}
        />
      </div>

      <Section>Your password</Section>
      <Meta className="mb-3">Changing the password ends your other signed-in sessions.</Meta>
      <FormRow label="Current password" htmlFor="my-cur">
        <PasswordInput id="my-cur" autoComplete="current-password" value={cur} onChange={setCur} />
      </FormRow>
      <div className="grid gap-x-3 sm:grid-cols-2">
        <FormRow label="New password (minimum 12 characters)" htmlFor="my-new">
          <PasswordInput id="my-new" autoComplete="new-password" value={pw} onChange={setPw} />
        </FormRow>
        <FormRow label="Confirm new password" htmlFor="my-new2">
          <PasswordInput id="my-new2" autoComplete="new-password" value={pw2} onChange={setPw2} />
        </FormRow>
      </div>
      <Button
        variant="outline"
        disabled={busy}
        onClick={async () => {
          setBusy(true)
          try {
            if (!cur) throw new Error("Enter your current password first")
            if (pw !== pw2) throw new Error("The two new passwords do not match")
            await api("POST", "/api/password", { current: cur, password: pw })
            setCur("")
            setPw("")
            setPw2("")
            toastOk("Password changed. Other sessions were signed out.")
          } catch (e) {
            toastBad(errorText(e))
          } finally {
            setBusy(false)
          }
        }}
      >
        {busy ? <Spinner /> : null}
        Change password
      </Button>
    </SCard>
  )
}

function LoginsCard({ app, guard }: { app: AppData; guard: () => Promise<boolean> }) {
  const list = app.db.logins
  return (
    <SCard
      title="Server logins"
      intro="Logins that several Linux servers can use, so that a changed password or key is entered once. They are stored encrypted."
    >
      {list.length ? (
        <div className="mb-3 overflow-hidden rounded-lg border">
          <Table>
            <TableBody>
              {list.map((l) => (
                <TableRow key={l.id}>
                  <TableCell className="font-medium">{l.name}</TableCell>
                  <TableCell className="font-mono text-[12.5px]">{l.config.user}</TableCell>
                  <TableCell className="text-muted-foreground">{l.config.auth === "password" ? "password" : "key"}</TableCell>
                  <TableCell className="text-right">
                    <Button size="sm" variant="ghost" onClick={async () => (await guard()) && loginForm(l)}>
                      Edit
                    </Button>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      ) : null}
      <Button variant="outline" onClick={async () => (await guard()) && loginForm(null)}>
        Add login
      </Button>
    </SCard>
  )
}

export function Settings() {
  const app = useApp()!
  const s = app.db.settings
  const types = app.schema.alert_types || []
  const [form, setForm] = React.useState<Form>(() => toForm(s, types))
  const [baseline, setBaseline] = React.useState(() => snapshot(toForm(s, types)))
  const [folded, setFoldedSet] = React.useState(loadFolded)
  const [testMsg, setTestMsg] = React.useState<{
    tone: string
    text: string
  } | null>(null)
  const [testing, setTesting] = React.useState(false)
  const set = (p: Partial<Form>) => setForm((f) => ({ ...f, ...p }))
  const setSmtp = (p: Partial<Form["smtp"]>) => setForm((f) => ({ ...f, smtp: { ...f.smtp, ...p } }))
  const dirty = snapshot(form) !== baseline

  const dirtyRef = React.useRef(dirty)
  React.useEffect(() => {
    dirtyRef.current = dirty
  })
  React.useEffect(() => {
    setUnsavedCheck(() => dirtyRef.current)
    return () => setUnsavedCheck(null)
  }, [])

  const setFolded = (id: string, f: boolean) => {
    const next = new Set(folded)
    if (f) next.add(id)
    else next.delete(id)
    try {
      localStorage.setItem(FOLD_KEY, JSON.stringify([...next]))
    } catch {
      /* not remembered */
    }
    setFoldedSet(next)
  }
  const groups = ["issuing", "alerts", "server", "users"]
  const allFolded = groups.every((g) => folded.has(g))

  // Opening a dialog from here leaves the page's unsaved changes where they are; a login dialog
  // refreshes the data afterwards, which is harmless.
  const guard = async () => true

  const text = (k: keyof Form, label: string, help?: string, type = "text") => (
    <FormRow label={label} htmlFor={"st-" + k} help={help}>
      <Input id={"st-" + k} type={type} value={form[k] as string} onChange={(e) => set({ [k]: e.target.value } as Partial<Form>)} />
    </FormRow>
  )

  return (
    <div>
      <div className="mb-5 flex flex-wrap items-start justify-between gap-3">
        <div className="max-w-3xl">
          <h1 className="text-xl font-semibold tracking-tight">Settings</h1>
          <p className="mt-1 text-muted-foreground">
            Configuration for Let's Encrypt, DNS validation, renewal and monitoring, alerting, the HTTPS certificate for this page, and users.
          </p>
        </div>
        <Button
          variant="ghost"
          onClick={() => {
            const next = allFolded ? new Set<string>() : new Set(groups)
            try {
              localStorage.setItem(FOLD_KEY, JSON.stringify([...next]))
            } catch {
              /* not remembered */
            }
            setFoldedSet(next)
          }}
        >
          {allFolded ? "Expand all" : "Collapse all"}
        </Button>
      </div>

      <Group id="issuing" title="Issuing and renewal" hint="Let's Encrypt, DNS validation, renewal and monitoring" folded={folded} setFolded={setFolded}>
        <Two
          left={
            <>
              <SCard
                title="Let's Encrypt (ACME)"
                intro="Applies to every Let's Encrypt provider. Other certificate authorities are configured under Certificate providers."
              >
                <FormRow
                  label="Let's Encrypt directory"
                  htmlFor="st-dir"
                  help="Production issues publicly trusted certificates. Staging issues untrusted test certificates without rate limits. The built-in test CA is for demonstrations only. Changing the directory reissues every Let's Encrypt certificate and redeploys it to targets that already have one."
                >
                  <NativeSelect id="st-dir" className="w-full" value={form.acme_directory} onChange={(e) => set({ acme_directory: e.target.value })}>
                    <NativeSelectOption value="production">Production</NativeSelectOption>
                    <NativeSelectOption value="staging">Staging (test certificates)</NativeSelectOption>
                    <NativeSelectOption value="selfsigned">Built-in test CA</NativeSelectOption>
                  </NativeSelect>
                </FormRow>
                {text(
                  "acme_email",
                  "Account email",
                  "Contact address registered with Let's Encrypt, which sends expiry notices to it. Providers for other certificate authorities can use their own address; this one is the default.",
                )}
              </SCard>
              <SCard
                title="Renewal & monitoring"
                intro="Renewal threshold, expiry alert threshold, the interval for checking live endpoints, and how many certificates are kept on each device."
              >
                {text("renew_before_days", "Renew when fewer than N days remain", undefined, "number")}
                {text("warn_days", "Alert when fewer than N days remain", undefined, "number")}
                {text("probe_minutes", "Check live endpoints every N minutes", undefined, "number")}
                {text(
                  "keep_on_device",
                  "Certificates to keep on each device",
                  "After a deployment to a FortiGate, FortiManager or FortiAnalyzer, this many CertSmith certificates stay on the device: the one in use and the most recent older ones, so a previous certificate can be chosen again there if needed. Older ones that nothing uses are removed. Minimum 1.",
                  "number",
                )}
              </SCard>
            </>
          }
          right={
            <SCard title="DNS validation" intro="How CertSmith confirms that the DNS challenge record is published. Applies to every certificate provider.">
              <FormRow
                label="DNS resolvers"
                help="Optional. Resolvers used to locate the zone's authoritative nameservers. If empty, the server's own resolver is used, with DNS over HTTPS as the fallback. Add a second entry as a fallback."
              >
                <ResolverRows rows={form.resolvers} onChange={(r) => set({ resolvers: r })} />
              </FormRow>
              <FormRow
                label="Record publication check"
                htmlFor="st-dnscheck"
                help="Automatic queries the zone's nameservers directly. If the network intercepts DNS (some gateways and firewalls answer from a cache), the response cannot be trusted and CertSmith waits for a fixed time instead."
              >
                <NativeSelect id="st-dnscheck" className="w-full" value={form.dns_check} onChange={(e) => set({ dns_check: e.target.value })}>
                  <NativeSelectOption value="auto">Automatic (recommended)</NativeSelectOption>
                  <NativeSelectOption value="check">Always query the zone's nameservers</NativeSelectOption>
                  <NativeSelectOption value="wait">Always wait a fixed time</NativeSelectOption>
                </NativeSelect>
              </FormRow>
              {text(
                "dns_wait_seconds",
                "Fixed wait time (seconds)",
                "Time to wait when the publication check is not used. Cloudflare typically publishes within a few seconds.",
                "number",
              )}
            </SCard>
          }
        />
      </Group>

      <Group id="alerts" title="Alerts" hint="Email, webhook, and which events are sent where" folded={folded} setFolded={setFolded}>
        <Two
          left={
            <>
              <SCard
                title="Email alerts"
                intro="Alerts sent by email when a certificate is close to expiry, issuing or deployment fails, or a device serves an unexpected certificate."
              >
                <CheckRow checked={form.smtp.enabled} onChange={(v) => setSmtp({ enabled: v })} label="Send alerts by email" />
                <div className="grid gap-x-3 sm:grid-cols-[2fr_1fr]">
                  <FormRow label="SMTP host" htmlFor="sm-host">
                    <Input id="sm-host" value={form.smtp.host} onChange={(e) => setSmtp({ host: e.target.value })} />
                  </FormRow>
                  <FormRow label="Port" htmlFor="sm-port">
                    <Input id="sm-port" type="number" value={form.smtp.port} onChange={(e) => setSmtp({ port: e.target.value })} />
                  </FormRow>
                </div>
                <div className="grid gap-x-3 sm:grid-cols-2">
                  <FormRow label="Security" htmlFor="sm-sec">
                    <NativeSelect id="sm-sec" className="w-full" value={form.smtp.security} onChange={(e) => setSmtp({ security: e.target.value })}>
                      {["starttls", "tls", "none"].map((o) => (
                        <NativeSelectOption key={o} value={o}>
                          {o}
                        </NativeSelectOption>
                      ))}
                    </NativeSelect>
                  </FormRow>
                  <FormRow label="Username (optional)" htmlFor="sm-user">
                    <Input id="sm-user" autoComplete="off" value={form.smtp.username} onChange={(e) => setSmtp({ username: e.target.value })} />
                  </FormRow>
                  <FormRow label="Password" htmlFor="sm-pw">
                    <PasswordInput id="sm-pw" autoComplete="off" value={form.smtp.password} onChange={(v) => setSmtp({ password: v })} />
                  </FormRow>
                  <FormRow label="From address" htmlFor="sm-from">
                    <Input id="sm-from" value={form.smtp.from} onChange={(e) => setSmtp({ from: e.target.value })} />
                  </FormRow>
                </div>
                <FormRow label="Recipients" htmlFor="sm-to" help="Comma separated.">
                  <Input id="sm-to" value={form.smtp.to} onChange={(e) => setSmtp({ to: e.target.value })} />
                </FormRow>
              </SCard>
              <SCard title="Other alerts" intro="Optional additional alert channel.">
                {text("webhook_url", "Webhook URL (optional)", 'Slack, Mattermost, Microsoft Teams or any endpoint that accepts JSON with a "text" field.')}
              </SCard>
            </>
          }
          right={
            <SCard
              title="Alert types"
              intro="Select which events are sent to each channel. The channels are configured on the left. Use a column header to select or clear every type for that channel."
            >
              <AlertTypes types={types} routing={form.routing} onChange={(r) => set({ routing: r })} />
            </SCard>
          }
        />
        {/* the test uses what is in the boxes now, saved or not, so it belongs with them */}
        <div className="flex flex-wrap items-center gap-3 rounded-lg border bg-card px-4 py-3">
          <Button
            variant="outline"
            disabled={testing}
            onClick={async () => {
              setTesting(true)
              setTestMsg({ tone: "", text: "Sending…" })
              try {
                await api("POST", "/api/settings/test-alert", collect(form, s))
                setTestMsg({ tone: "ok", text: "✓ test alert sent" })
              } catch (e) {
                setTestMsg({ tone: "bad", text: "✗ " + errorText(e) })
              } finally {
                setTesting(false)
              }
            }}
          >
            {testing ? <Spinner /> : null}
            Send test alert
          </Button>
          {testMsg ? (
            <span className={cn("text-[13px]", testMsg.tone === "ok" ? "text-ok" : testMsg.tone === "bad" ? "text-bad" : "")}>{testMsg.text}</span>
          ) : null}
          <Meta>Sends a test message through the email and webhook settings above, as they are now.</Meta>
        </div>
      </Group>

      <Group id="server" title="This server" hint="The HTTPS certificate of this page, and the installed version" folded={folded} setFolded={setFolded}>
        <Two left={<WebUICard app={app} />} right={<SoftwareCard app={app} form={form} set={set} />} />
        <ThemeCard />
      </Group>

      <Group id="users" title="Users" hint="Accounts, two-factor sign-in and your own password" folded={folded} setFolded={setFolded}>
        <UsersCard app={app} />
        <LoginsCard app={app} guard={guard} />
        <SCard
          title="Reverse proxy"
          intro="If CertSmith is reached through a reverse proxy, list its address here. Sign-in attempts are then counted, limited and recorded against the real client address instead of the proxy, so one person guessing passwords cannot lock everyone else out."
        >
          <FormRow
            label="Trusted proxies"
            htmlFor="st-proxies"
            help="One address or network per line, for example 192.0.2.5 or 192.0.2.0/24. Only a connection from one of these is believed when it says which client it forwards. Leave empty if nothing sits in front of CertSmith, or to treat every connection as the client itself."
          >
            <Textarea
              id="st-proxies"
              rows={3}
              spellCheck={false}
              className="font-mono text-[12.5px]"
              value={form.trusted_proxies}
              onChange={(e) => set({ trusted_proxies: e.target.value })}
            />
          </FormRow>
        </SCard>
      </Group>

      <div className="sticky bottom-3 z-20 mt-6 flex items-center justify-end gap-3 rounded-xl border bg-card/95 px-4 py-3 shadow-lg backdrop-blur">
        {dirty ? <span className="text-[13px] font-medium text-warn">● Unsaved changes</span> : <Help>All changes saved</Help>}
        <SaveButton
          onSave={async () => {
            const next = collect(form, s)
            const switched = next.acme_directory !== s.acme_directory
            await api("PUT", "/api/settings", next)
            setBaseline(snapshot(form)) // saved: nothing is unsaved now
            toastOk(
              switched
                ? "Saved. Let's Encrypt certificates will be reissued from " + next.acme_directory + " and redeployed to targets already deployed to."
                : "Settings saved",
            )
            await refresh()
          }}
        />
      </div>
    </div>
  )
}

function SaveButton({ onSave }: { onSave: () => Promise<void> }) {
  const [busy, setBusy] = React.useState(false)
  return (
    <Button
      disabled={busy}
      onClick={async () => {
        setBusy(true)
        try {
          await onSave()
        } catch (e) {
          toastBad(errorText(e))
        } finally {
          setBusy(false)
        }
      }}
    >
      {busy ? <Spinner /> : null}
      Save settings
    </Button>
  )
}
