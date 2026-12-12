import * as React from "react"

import { Chip, CommandBlock, ErrText, Fold, FormRow, Help, Meta } from "@/components/common"
import { SubmitButton } from "@/components/modal-frame"
import type { Values } from "@/components/schema-form"
import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import { Input } from "@/components/ui/input"
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select"
import { Spinner } from "@/components/ui/spinner"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { confirmTrust } from "@/dialogs/trust"
import { api, ApiError, errorText } from "@/lib/api"
import { nameCovered } from "@/lib/format"
import { confirmAsk, promptAsk } from "@/lib/modal"
import { toastOk } from "@/lib/notify"
import { useApp } from "@/lib/store"
import type { Descriptor } from "@/lib/types"

// What the panels need from the target dialog: the values as they are now, a way to change one, and
// the names of the certificate chosen for the target.
export interface FormAccess {
  values: () => Values
  set: (key: string, value: string) => void
  certDomains: () => string[]
  id: string
  kind: string
}

// Reads the device. An untrusted certificate is asked about once, as Test connection does.
// eslint-disable-next-line @typescript-eslint/no-explicit-any
async function discover(form: FormAccess): Promise<any> {
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      const r = await api("POST", "/api/discover-target", {
        id: form.id,
        kind: form.kind,
        config: form.values(),
      })
      return r.result
    } catch (err) {
      const d = err instanceof ApiError ? err.data : null
      if (d && d.untrusted && attempt === 0) {
        if (await confirmTrust(d.untrusted, form.values().pin_sha256 || "")) {
          form.set("pin_sha256", d.untrusted.fingerprint)
          continue
        }
        throw new Error("Certificate not trusted.", { cause: err })
      }
      throw err
    }
  }
}

// SSL VPN does not exist from FortiOS 7.6.
export const sslVpnGone = (ver: string) => {
  const m = /^v?(\d+)\.(\d+)/.exec(ver || "")
  return !!m && (+m[1] > 7 || (+m[1] === 7 && +m[2] >= 6))
}

type ZtnaRow = {
  kind: string
  name: string
  server?: string
  where?: string
  certs: string[]
}

// The ZTNA part of a FortiGate target: look at the device (read-only), list the ZTNA servers'
// certificates and let the administrator choose which entries CertSmith replaces. Nothing is chosen
// unless ticked. The choice is kept in the hidden "ztna" setting as lines of
// vip;<name>;<certificate>  or  vhost;...
export function ZtnaPanel({ form, runTick }: { form: FormAccess; runTick: number }) {
  const parse = () => {
    const m = new Map<string, string>()
    for (const line of String(form.values().ztna || "")
      .split("\n")
      .map((x) => x.trim())
      .filter(Boolean)) {
      const [k, n, ...rest] = line.split(";")
      if (k && n && rest.length) m.set(k + ":" + n, rest.join(";"))
    }
    return m
  }
  const [chosen, setChosen] = React.useState(parse)
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const [res, setRes] = React.useState<any>(null)
  const [busy, setBusy] = React.useState(false)
  const [note, setNote] = React.useState<{ bad: boolean; text: string } | null>(null)

  const save = (m: Map<string, string>) => {
    setChosen(m)
    form.set("ztna", [...m].map(([key, entry]) => key.replace(":", ";") + ";" + entry).join("\n"))
  }
  const run = React.useCallback(async () => {
    setBusy(true)
    setNote({ bad: false, text: "Asking the FortiGate…" })
    try {
      const r = await discover(form)
      if (r) {
        form.set("fos_version", r.version || "")
        setRes(r)
      }
      setNote(null)
    } catch (e) {
      setNote({ bad: true, text: errorText(e) })
    } finally {
      setBusy(false)
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])
  // a passing connection test looks at the device again
  React.useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect
    if (runTick > 0) run()
  }, [runTick, run])

  const domains = form.certDomains()
  const rows: ZtnaRow[] = res?.ztna || []
  const known = new Set(rows.map((r) => r.kind + ":" + r.name))
  return (
    <div className="mt-1 mb-5 rounded-lg border bg-muted/20 p-3.5">
      <div className="mb-1 font-semibold">ZTNA servers and agentless VPN</div>
      <Meta className="mb-2.5">
        From FortiOS 7.6 the certificate of a ZTNA server is set on its virtual IP or virtual host. Test connection looks at the device and lists them here (or
        press the button to look again). Tick the entries CertSmith should replace each time it deploys. Nothing is replaced unless it is ticked, and only the
        ticked certificate entry changes.
      </Meta>
      <Button type="button" variant="outline" size="sm" disabled={busy} onClick={run}>
        {busy ? <Spinner /> : null}
        Look for ZTNA servers
      </Button>
      {note ? note.bad ? <ErrText className="mt-1">{note.text}</ErrText> : <Help className="mt-1">{note.text}</Help> : null}
      {res ? (
        <div className="mt-3">
          <Meta className="mb-1.5">
            {"FortiOS " + (res.version || "?") + " · " + rows.length + (rows.length === 1 ? " ZTNA object" : " ZTNA objects") + " found."}
            {res.unused_virtual_hosts
              ? " " +
                res.unused_virtual_hosts +
                " virtual host" +
                (res.unused_virtual_hosts === 1 ? "" : "s") +
                " that nothing uses " +
                (res.unused_virtual_hosts === 1 ? "is" : "are") +
                " not listed."
              : ""}
          </Meta>
          {(res.notes || []).map((n: string, i: number) => (
            <Help key={i}>{n}</Help>
          ))}
          {rows.length ? (
            <div className="overflow-hidden rounded-lg border bg-card">
              <Table>
                <TableHeader>
                  <TableRow>
                    {["", "ZTNA", "Name", "Address or host", "Certificate now"].map((x, i) => (
                      <TableHead key={i}>{x}</TableHead>
                    ))}
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {rows.map((r) => {
                    const key = r.kind + ":" + r.name
                    const on = chosen.has(key)
                    const entry = r.certs.length > 1 && on && r.certs.includes(chosen.get(key)!) ? chosen.get(key)! : r.certs[0]
                    const set = (yes: boolean, e = entry) => {
                      const m = new Map(chosen)
                      if (yes && e) m.set(key, e)
                      else m.delete(key)
                      save(m)
                    }
                    const warn = on && r.kind === "vhost" && r.where && domains.length && !nameCovered(r.where, domains)
                    return (
                      <TableRow key={key}>
                        <TableCell>
                          <Checkbox aria-label={"Replace the certificate of " + r.name} checked={on} onCheckedChange={(v) => set(!!v)} />
                        </TableCell>
                        <TableCell className="whitespace-normal">
                          {r.kind === "vip" ? "Virtual IP" : "Virtual host"}
                          {r.server ? <Meta>used by {r.server.replace(/^ZTNA server /, "server ")}</Meta> : null}
                        </TableCell>
                        <TableCell className="font-mono text-[12px]">{r.name}</TableCell>
                        <TableCell className="font-mono text-[12px]">{r.where || "-"}</TableCell>
                        <TableCell className="whitespace-normal">
                          {r.certs.length > 1 ? (
                            <NativeSelect size="sm" value={entry} onChange={(e) => (on ? set(true, e.target.value) : undefined)}>
                              {r.certs.map((c) => (
                                <NativeSelectOption key={c} value={c}>
                                  {c}
                                </NativeSelectOption>
                              ))}
                            </NativeSelect>
                          ) : (
                            r.certs[0] || <span className="text-muted-foreground">none</span>
                          )}
                          {warn ? <ErrText>The certificate chosen for this target does not cover {r.where}.</ErrText> : null}
                        </TableCell>
                      </TableRow>
                    )
                  })}
                </TableBody>
              </Table>
            </div>
          ) : (
            <Meta>This FortiGate has no ZTNA virtual IPs or virtual hosts.</Meta>
          )}
          {/* choices whose object has gone: kept visible so they are not dropped without notice */}
          {[...chosen.keys()]
            .filter((k) => !known.has(k))
            .map((k) => (
              <ErrText key={k} className="mt-1">
                Chosen earlier but no longer on the device: {k.replace(":", " ")}.{" "}
                <button
                  type="button"
                  className="underline"
                  onClick={() => {
                    const m = new Map(chosen)
                    m.delete(k)
                    save(m)
                  }}
                >
                  Remove it
                </button>
              </ErrText>
            ))}
        </div>
      ) : null}
    </div>
  )
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Binding = Record<string, any> & { id: string; where: string }
type BindingRow = {
  where: string
  value?: Binding
  rules?: string[]
  restart?: boolean
  group?: string
  files?: string[]
  subject?: string
  expires?: string
  why?: string
  name?: string
  create?: string[] // files that are not there yet: the first deployment creates them
}

// What a Linux server (or an appliance with several places) uses certificates for: read from the
// device, ticked here, stored with the target in the hidden "bindings" setting. Nothing is replaced
// unless it is ticked.
export function BindingsPanel({ form, runTick }: { form: FormAccess; runTick: number }) {
  const onDevice = form.kind !== "linux" // an appliance: places that use a certificate, and no sudo
  const parse = () => {
    const m = new Map<string, Binding>()
    try {
      for (const b of JSON.parse(form.values().bindings || "[]")) m.set(b.id, b)
    } catch {
      /* chosen again */
    }
    return m
  }
  const [chosen, setChosen] = React.useState(parse)
  const [res, setRes] = React.useState<{
    rows: BindingRow[]
    system?: string
    notes?: string[]
  } | null>(null)
  const [busy, setBusy] = React.useState(false)
  const [note, setNote] = React.useState<{ bad: boolean; text: string } | null>(null)
  const chosenRef = React.useRef(chosen)
  const [editing, setEditing] = React.useState<Binding | null>(null)

  const save = (m: Map<string, Binding>) => {
    chosenRef.current = m
    setChosen(m)
    form.set("bindings", m.size ? JSON.stringify([...m.values()]) : "")
  }
  const run = React.useCallback(async () => {
    setBusy(true)
    setNote({
      bad: false,
      text: onDevice ? "Looking at the device…" : "Looking at the server…",
    })
    try {
      const r = await discover(form)
      if (r) {
        // what the server has now replaces what was stored for the ones already chosen
        const m = new Map(chosenRef.current)
        for (const row of r.rows as BindingRow[]) if (row.value && m.has(row.value.id)) m.set(row.value.id, row.value)
        save(m)
        setRes(r)
      }
      setNote(null)
    } catch (e) {
      setNote({ bad: true, text: errorText(e) })
    } finally {
      setBusy(false)
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])
  // a passing connection test looks at the device again
  React.useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect
    if (runTick > 0) run()
  }, [runTick, run])

  const toggle = (b: Binding, yes: boolean) => {
    const m = new Map(chosen)
    if (yes) m.set(b.id, b)
    else m.delete(b.id)
    save(m)
  }
  const domains = form.certDomains()
  const ids = new Set((res?.rows || []).filter((r) => r.value).map((r) => r.value!.id))
  const rules = [...new Set([...chosen.keys()].flatMap((id) => (res?.rows || []).find((r) => r.value?.id === id)?.rules || []))].join("\n")

  const chosenList = (list: Binding[]) =>
    list.map((b) => (
      <div key={b.id} className="flex flex-wrap items-center gap-x-3 py-0.5 text-[13px]">
        <label className="flex items-center gap-2">
          <Checkbox checked onCheckedChange={(v) => toggle(b, !!v)} />
          {b.where}
        </label>
        {b.manual ? (
          <button type="button" className="text-[13px] text-primary underline" onClick={() => setEditing(b)}>
            Edit
          </button>
        ) : null}
      </div>
    ))

  return (
    <div className="mt-1 mb-5 rounded-lg border bg-muted/20 p-3.5">
      <div className="mb-1 font-semibold">{onDevice ? "Where the device uses certificates" : "Certificates on this server"}</div>
      <Meta className="mb-2.5">
        {onDevice
          ? "Test connection looks at the device and lists them here (or press the button to look again). Tick the places that should use this certificate. Nothing changes until you deploy."
          : "Test connection looks at the server and lists them here (or press the button to look again). Tick the ones to replace with this certificate. Looking changes nothing."}
      </Meta>
      <Button type="button" variant="outline" size="sm" disabled={busy} onClick={run}>
        {busy ? <Spinner /> : null}
        Find certificates
      </Button>
      {note ? note.bad ? <ErrText className="mt-1">{note.text}</ErrText> : <Help className="mt-1">{note.text}</Help> : null}
      {!res && chosen.size ? (
        <div className="mt-2">
          <Meta>Chosen:</Meta>
          {chosenList([...chosen.values()])}
        </div>
      ) : null}
      {res ? (
        <div className="mt-3">
          <Meta className="mb-1.5">
            {(res.system || "Linux") +
              " · " +
              res.rows.length +
              (onDevice ? (res.rows.length === 1 ? " place" : " places") : res.rows.length === 1 ? " certificate" : " certificates") +
              " found."}
          </Meta>
          {(res.notes || []).map((n, i) => (
            <Help key={i}>{n}</Help>
          ))}
          {res.rows.length ? (
            <div className="overflow-hidden rounded-lg border bg-card">
              <Table>
                <TableHeader>
                  <TableRow>
                    {["", onDevice ? "Where" : "Service", onDevice ? "Certificate now" : "Files", onDevice ? "" : "Certificate now"].map((x, i) => (
                      <TableHead key={i}>{x}</TableHead>
                    ))}
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {res.rows.map((r, i) => {
                    const v = r.value
                    const on = !!v && chosen.has(v.id)
                    const warn = on && r.name && domains.length && !nameCovered(r.name, domains)
                    return (
                      <TableRow key={v?.id || "r" + i}>
                        <TableCell className="align-top">
                          <Checkbox
                            aria-label={"Replace the certificate of " + r.where}
                            checked={on}
                            disabled={!v}
                            onCheckedChange={(x) => v && toggle(v, !!x)}
                          />
                        </TableCell>
                        <TableCell className="align-top whitespace-normal">
                          {r.where}
                          {v?.manual ? (
                            <>
                              {" "}
                              <Chip>entered by hand</Chip>
                            </>
                          ) : null}
                          {r.restart && v ? (
                            <Meta>
                              {r.group === "Gunicorn"
                                ? "Gunicorn is reloaded (or restarted, if its service file has no reload)"
                                : r.group === "Files"
                                  ? (v.container ? "The container is restarted" : "The service is restarted") + ": its applications are briefly unavailable"
                                  : r.group + " is restarted: its applications are briefly unavailable"}
                            </Meta>
                          ) : v && r.group === "Files" ? (
                            <Meta>Nothing is restarted</Meta>
                          ) : null}
                          {v?.manual ? (
                            <div className="flex gap-3">
                              <button type="button" className="text-[13px] text-primary underline" onClick={() => setEditing(chosen.get(v.id) || v)}>
                                Edit
                              </button>
                              <button
                                type="button"
                                className="text-[13px] text-primary underline"
                                onClick={() => {
                                  const m = new Map(chosen)
                                  m.delete(v.id)
                                  if (editing?.id === v.id) setEditing(null)
                                  save(m)
                                  run()
                                }}
                              >
                                Remove
                              </button>
                            </div>
                          ) : null}
                        </TableCell>
                        <TableCell className="align-top font-mono text-[12px] whitespace-normal">
                          {(r.files || []).map((f) => (
                            <div key={f}>
                              {f}
                              {r.create?.includes(f) ? <span className="font-sans text-muted-foreground"> (not there yet: created)</span> : null}
                            </div>
                          ))}
                        </TableCell>
                        <TableCell className="align-top whitespace-normal">
                          {r.subject || (onDevice ? "" : r.create?.length ? "none yet" : "-")}
                          {r.expires ? <Meta>expires {r.expires}</Meta> : null}
                          {r.why ? <ErrText>{r.why}</ErrText> : null}
                          {warn ? <ErrText>The certificate chosen for this target does not cover {r.name}.</ErrText> : null}
                        </TableCell>
                      </TableRow>
                    )
                  })}
                </TableBody>
              </Table>
            </div>
          ) : null}
          {[...chosen.values()]
            .filter((b) => !ids.has(b.id))
            .map((b) => (
              <div key={b.id} className="mt-2">
                <ErrText>Chosen earlier but not found now:</ErrText>
                {chosenList([b])}
              </div>
            ))}
          {!onDevice ? (
            <Fold summary="Limit what this account may do with sudo (optional)">
              <Help className="mb-2">
                An account with full sudo can do anything on the server. These rules allow only what deploying to the ticked services needs. Put them in a file
                made with visudo -f /etc/sudoers.d/certsmith and remove the account's other sudo rights. Finding certificates again then needs full sudo for a
                moment.
              </Help>
              <CommandBlock text={rules || "Tick a service first."} what="Rules" />
            </Fold>
          ) : null}
        </div>
      ) : null}
      {!onDevice ? (
        <ManualFiles
          key={editing?.id ?? "new"}
          editing={editing}
          onCancel={() => setEditing(null)}
          onAdd={(b) => {
            // an edited entry keeps its place, under its new id if the certificate file changed
            const m = new Map<string, Binding>()
            for (const [id, x] of chosen) {
              if (editing && id === editing.id) m.set(b.id, b)
              else if (id !== b.id) m.set(id, x)
            }
            m.set(b.id, b)
            setEditing(null)
            save(m)
            run() // shows it with what the files hold now, or why it cannot be used
          }}
        />
      ) : null}
    </div>
  )
}

// Any server that reads its certificate from files, when it is not recognised: the paths, and what to restart.
function ManualFiles({ onAdd, editing, onCancel }: { onAdd: (b: Binding) => void; editing: Binding | null; onCancel: () => void }) {
  // Edit on an entry mounts this again (keyed by the entry) with the entry filled in
  const [cert, setCert] = React.useState(editing?.cert || "")
  const [key, setKey] = React.useState(editing?.key || "")
  const [chain, setChain] = React.useState(editing?.chain || "")
  const [how, setHow] = React.useState(editing ? (editing.container ? "container" : editing.unit ? "unit" : "none") : "container")
  const [name, setName] = React.useState(editing?.container || editing?.unit || "")
  const [port, setPort] = React.useState(editing?.port || "")
  const [msg, setMsg] = React.useState("")
  const [open, setOpen] = React.useState(!!editing)
  const clear = () => {
    setCert("")
    setKey("")
    setChain("")
    setHow("container")
    setName("")
    setPort("")
    setMsg("")
  }
  const path = /^\/[A-Za-z0-9@._/+-]+$/
  const add = () => {
    setMsg("")
    const p = (s: string) => s.trim()
    if (!path.test(p(cert))) return setMsg("Give the full path of the certificate file on the server, starting with /.")
    for (const [f, what] of [
      [key, "key"],
      [chain, "chain"],
    ])
      if (p(f) && !path.test(p(f))) return setMsg("The " + what + " file needs a full path starting with /.")
    if (how !== "none" && !/^[A-Za-z0-9][A-Za-z0-9@._-]*$/.test(p(name)))
      return setMsg("Name the " + (how === "unit" ? "systemd service" : "container") + " to restart.")
    if (p(port) && !(+p(port) >= 1 && +p(port) <= 65535)) return setMsg("The port is a number from 1 to 65535, or empty.")
    const b: Binding = {
      id: "files|manual|" + p(cert),
      type: "files",
      manual: true,
      cert: p(cert),
      key: p(key),
      chain: p(chain),
      port: p(port),
      unit: how === "unit" ? p(name) : "",
      container: how === "container" ? p(name) : "",
      where: "",
    }
    b.where = (b.container ? "Docker container " + b.container : b.unit ? "Service " + b.unit : "Files") + (b.port ? ":" + b.port : "")
    clear()
    onAdd(b)
  }
  const box = (id: string, v: string, set: (s: string) => void, ph: string, extra?: React.ComponentProps<typeof Input>) => (
    <Input
      id={id}
      spellCheck={false}
      autoCapitalize="none"
      placeholder={ph}
      value={v}
      onChange={(e) => set(e.target.value)}
      className="font-mono text-[12.5px]"
      {...extra}
    />
  )
  return (
    <Fold summary={editing ? "Change the files entered by hand" : "Enter the files yourself"} className="mt-3" open={open} onOpenChange={setOpen}>
      <Help className="mb-3">
        For a server that reads its certificate from files but is not recognised: an application that starts Hypercorn or Uvicorn from its own code, or any
        other. For a container, give the files as they are on this server, in a folder mounted into the container.
      </Help>
      <FormRow label="Certificate file (the full chain is written to it)" htmlFor="mf-cert">
        {box("mf-cert", cert, setCert, "/srv/app/tls/fullchain.pem")}
      </FormRow>
      <FormRow label="Key file (empty: the key goes into the certificate file)" htmlFor="mf-key">
        {box("mf-key", key, setKey, "/srv/app/tls/privkey.pem")}
      </FormRow>
      <FormRow label="Chain file (only if the server reads the chain from its own file)" htmlFor="mf-chain">
        {box("mf-chain", chain, setChain, "optional")}
      </FormRow>
      <FormRow label="Then" htmlFor="mf-how">
        <div className="flex flex-wrap gap-2">
          <NativeSelect id="mf-how" value={how} onChange={(e) => setHow(e.target.value)}>
            <NativeSelectOption value="container">Restart a Docker container</NativeSelectOption>
            <NativeSelectOption value="unit">Restart a systemd service</NativeSelectOption>
            <NativeSelectOption value="none">Restart nothing (the server reads them again by itself)</NativeSelectOption>
          </NativeSelect>
          <div className="min-w-48 flex-1">
            {box("mf-name", name, setName, "container or service name", {
              disabled: how === "none",
              "aria-label": "Container or service name",
            })}
          </div>
        </div>
      </FormRow>
      <FormRow label="Port it serves HTTPS on (optional, to check the new certificate is in use)" htmlFor="mf-port">
        {box("mf-port", port, setPort, "443", {
          inputMode: "numeric",
          className: "max-w-28 font-mono text-[12.5px]",
        })}
      </FormRow>
      {msg ? <ErrText className="mb-2">{msg}</ErrText> : null}
      <div className="flex gap-2">
        <Button type="button" variant="outline" size="sm" onClick={add}>
          {editing ? "Save changes" : "Add these files"}
        </Button>
        {editing ? (
          <Button
            type="button"
            variant="ghost"
            size="sm"
            onClick={() => {
              clear()
              onCancel()
            }}
          >
            Cancel
          </Button>
        ) : null}
      </div>
    </Fold>
  )
}

// Makes the key for a server reached over SSH and shows the one line the server needs. Replacing the
// key of a saved target means adding the new line on the server, so that is said before it is done.
export function SshKeyPanel({ form }: { form: FormAccess }) {
  const [pub, setPub] = React.useState("")
  return (
    <div className="mt-1">
      <SubmitButton
        type="button"
        variant="outline"
        size="sm"
        onRun={async () => {
          if (
            form.values().private_key &&
            !(await confirmAsk({
              title: "Replace the key?",
              description: "The new one has to be added on the server before it works.",
              confirm: "Replace",
            }))
          )
            return
          const r = await api("POST", "/api/ssh-key")
          form.set("private_key", r.private_key)
          setPub(r.public_key)
        }}
      >
        Generate key
      </SubmitButton>
      {pub ? (
        <>
          <Help className="mt-2">
            Add this line to ~/.ssh/authorized_keys of the account on the server. Copy it now: it is not shown again (a new key can be made at any time).
            Putting from="ADDRESS",restrict and a space before it limits it to this server and to running commands.
          </Help>
          <CommandBlock text={pub} what="Key" />
        </>
      ) : null}
    </div>
  )
}

// Choosing a saved login, or entering one for this server alone. The select sits above the login
// fields; the link to save what was typed as a shared login sits under them.
const savedLogins = new Map<string, { id: string; name: string; user: string }>()

export function LoginSelect({ form }: { form: FormAccess }) {
  const app = useApp()!
  const logins = [
    ...app.db.logins.map((l) => ({
      id: l.id,
      name: l.name,
      user: l.config.user,
    })),
    ...[...savedLogins.values()].filter((x) => !app.db.logins.some((l) => l.id === x.id)),
  ]
  return (
    <FormRow label="Login" htmlFor="tf-login">
      <NativeSelect id="tf-login" className="w-full" value={form.values().login || ""} onChange={(e) => form.set("login", e.target.value)}>
        <NativeSelectOption value="">Enter a login for this server</NativeSelectOption>
        {logins.map((l) => (
          <NativeSelectOption key={l.id} value={l.id}>
            {l.name + " (" + l.user + ")"}
          </NativeSelectOption>
        ))}
      </NativeSelect>
    </FormRow>
  )
}

export function SaveLoginLink({ form, d, current }: { form: FormAccess; d: Descriptor; current: { id: string } }) {
  return (
    <div className="-mt-2 mb-4">
      <SubmitButton
        type="button"
        variant="link"
        size="sm"
        className="h-auto px-0"
        onRun={async () => {
          const name = await promptAsk({
            title: "Save as a login",
            label: "Name for this login, so that other servers can use it:",
            confirm: "Save login",
          })
          if (!name) return
          const v = form.values()
          const config = Object.fromEntries((d.shared_login || []).map((k) => [k, v[k] || ""]))
          const r = await api("POST", "/api/logins", {
            name,
            config,
            from_target: current.id || "",
          })
          savedLogins.set(r.id, { id: r.id, name, user: config.user })
          form.set("login", r.id)
          toastOk("Saved. This server now uses it: save the target to keep that.")
        }}
      >
        Save as a login other servers can use…
      </SubmitButton>
    </div>
  )
}
