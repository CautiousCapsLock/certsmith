import * as React from "react"
import { CheckIcon, XIcon } from "lucide-react"
import { cn } from "cn"

import { CheckRow, FormRow, Help, Meta } from "@/components/common"
import { Grow, ModalFrame, SubmitButton } from "@/components/modal-frame"
import { cond, initialValues, missingField, SchemaForm, type ChoiceState, type Slots, type Values } from "@/components/schema-form"
import { Alert, AlertDescription } from "@/components/ui/alert"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select"
import { Spinner } from "@/components/ui/spinner"
import { callsDialog } from "@/dialogs/calls"
import { BindingsPanel, LoginSelect, SaveLoginLink, SshKeyPanel, sslVpnGone, ZtnaPanel, type FormAccess } from "@/dialogs/target-panels"
import { confirmTrust } from "@/dialogs/trust"
import { api, ApiError, errorText } from "@/lib/api"
import { isManual } from "@/lib/domain"
import { byId } from "@/lib/format"
import { confirmAsk, openModal } from "@/lib/modal"
import { toastOk } from "@/lib/notify"
import { useApp } from "@/lib/store"
import type { Call, Descriptor, Target } from "@/lib/types"

const VENDOR_ORDER = ["Fortinet", "Proxmox", "Linux server", "Generic"]
// the main product of each vendor first, the rest alphabetical
const KIND_ORDER = ["fortigate", "fortimanager", "fortianalyzer", "fortiadc", "fortiweb", "forticlientems", "pve", "webhook", "files", "watch"]
const vendorOf = (d: Descriptor) => d.vendor || "Other"
const kindRank = (d: Descriptor) => {
  const i = KIND_ORDER.indexOf(d.kind)
  return i < 0 ? 99 : i
}

function TargetForm({ t, presetCert, presetKind, close }: { t: Target | null; presetCert?: string; presetKind?: string; close: () => void }) {
  const app = useApp()!
  const schema = app.schema
  const isNew = !t
  const has = (k: string) => schema.targets.some((d) => d.kind === k)
  const noCerts = !app.db.certificates.length

  // Types marked hidden are not offered in the general list. The Settings page opens the dialog for
  // one of them directly (shown alone, no vendor or type to choose), and an existing target of that
  // type still opens normally. Before the first certificate exists only a target that needs none
  // (monitor only, or a device whose certificate is installed by hand) can be added.
  const kinds = React.useMemo(() => {
    let ks = presetKind ? schema.targets.filter((d) => d.kind === presetKind) : schema.targets.filter((d) => !d.hidden || d.kind === t?.kind)
    if (isNew && !presetKind && noCerts) ks = ks.filter((d) => d.kind === "watch" || d.manual)
    return ks
  }, [schema, presetKind, t, isNew, noCerts])

  const startKind = (() => {
    if (t) return t.kind
    let k = presetKind && has(presetKind) ? presetKind : has("fortigate") ? "fortigate" : schema.targets[0].kind
    if (!presetKind && noCerts && kinds.length && !kinds.some((d) => d.kind === k)) k = (kinds.find((d) => d.kind === "watch") || kinds[0]).kind
    return k
  })()
  const current =
    t ||
    ({
      id: "",
      name: "",
      kind: startKind,
      cert_id: presetCert || app.db.certificates[0]?.id || "",
      enabled: true,
      config: {},
    } as unknown as Target)
  const own = (presetKind || current.kind) === "selfui" // this page's own certificate: nothing is called over an API
  const locked = !!t

  const vendors = [...new Set(kinds.map(vendorOf))].sort((a, b) => {
    const ia = VENDOR_ORDER.indexOf(a)
    const ib = VENDOR_ORDER.indexOf(b)
    return (ia < 0 ? 99 : ia) - (ib < 0 ? 99 : ib) || a.localeCompare(b)
  })
  const [kind, setKind] = React.useState(startKind)
  const d = kinds.find((k) => k.kind === kind) || kinds[0]
  const [vendor, setVendor] = React.useState(vendorOf(d))
  const kindsOf = (v: string) => kinds.filter((k) => vendorOf(k) === v).sort((a, b) => kindRank(a) - kindRank(b) || a.label.localeCompare(b.label))

  const [name, setName] = React.useState(current.name || (presetKind === "selfui" ? (schema.hostname || "This server") + " (This server)" : ""))
  const [enabled, setEnabled] = React.useState(current.enabled)
  const [values, setValuesState] = React.useState<Values>(() => initialValues(d.fields, current.config))
  const vref = React.useRef(values)
  const set = React.useCallback((k: string, v: string) => {
    vref.current = { ...vref.current, [k]: v }
    setValuesState(vref.current)
  }, [])

  // "none" is offered only where it works: a monitor-only target, or a device whose certificate is
  // installed by hand. Any other type receives a certificate, so it needs one.
  const noneOK = !presetKind && (d.kind === "watch" || !!d.manual)
  const certIds = [...(noneOK ? [""] : []), ...app.db.certificates.map((c) => c.id)]
  const [certPick, setCertPick] = React.useState(current.cert_id || "")
  const certId = certIds.includes(certPick) ? certPick : (certIds[0] ?? "")
  const certRef = React.useRef(certId)
  React.useEffect(() => {
    certRef.current = certId
  })

  const [testMsg, setTestMsg] = React.useState<{
    tone: "" | "ok" | "bad"
    text: string
  }>({ tone: "", text: "" })
  const [testing, setTesting] = React.useState(false)
  const [runTick, setRunTick] = React.useState(0)
  const testCalls = React.useRef<Call[]>([])

  const pickKind = (k: string) => {
    const nd = kinds.find((x) => x.kind === k)!
    setKind(k)
    vref.current = initialValues(nd.fields, k === current.kind ? current.config : null)
    setValuesState(vref.current)
    setTestMsg({ tone: "", text: "" })
    setRunTick(0)
  }

  const form: FormAccess = {
    values: () => vref.current,
    set,
    certDomains: () => byId(app.db.certificates, certRef.current)?.domains || [],
    id: isNew ? "" : current.id,
    kind,
  }

  // Runs the connection test. A device whose certificate cannot be verified is not just reported as
  // failed: the person is shown it and asked whether to trust it, and the test is repeated.
  const runTest = async (): Promise<{ ok: boolean; text: string }> => {
    setTesting(true)
    setTestMsg({ tone: "", text: "Testing…" })
    try {
      for (let attempt = 0; attempt < 2; attempt++) {
        try {
          const r = await api("POST", "/api/test-target", {
            id: isNew ? "" : current.id,
            kind,
            config: vref.current,
          })
          testCalls.current = r.calls || []
          setTestMsg({ tone: "ok", text: r.message })
          setRunTick((n) => n + 1) // what the device offers (a FortiGate's version and ZTNA servers)
          return { ok: true, text: r.message }
        } catch (err) {
          const data = err instanceof ApiError ? err.data : null
          testCalls.current = (data && data.calls) || []
          if (data && data.untrusted && attempt === 0) {
            setTestMsg({ tone: "", text: "Waiting for your decision…" })
            if (await confirmTrust(data.untrusted, vref.current.pin_sha256 || "")) {
              set("pin_sha256", data.untrusted.fingerprint)
              setTestMsg({ tone: "", text: "Testing…" })
              continue
            }
            const text = data.untrusted.kind === "ssh" ? "Host key not trusted" : "Certificate not trusted"
            setTestMsg({ tone: "bad", text })
            return { ok: false, text }
          }
          setTestMsg({ tone: "bad", text: errorText(err) })
          return { ok: false, text: errorText(err) }
        }
      }
      return { ok: false, text: "no answer" }
    } finally {
      setTesting(false)
    }
  }

  // ---- what goes around the plugin's own fields
  const slots: Slots = { beside: {}, below: {}, after: {}, before: {} }
  const fieldKeys = new Set(d.fields.map((f) => f.key))
  const hide = new Set<string>()

  const testButton = (
    <Button
      type="button"
      variant="outline"
      disabled={testing}
      title="Needs only the address and the credentials. A passing test reads the device and shows what it can use the certificate for."
      onClick={() => runTest()}
    >
      {testing ? <Spinner /> : null}
      Test connection
    </Button>
  )
  const testLine = testMsg.text ? (
    <div
      className={cn("flex items-start gap-1.5 text-[13px]", testMsg.tone === "ok" ? "text-ok" : testMsg.tone === "bad" ? "text-bad" : "text-muted-foreground")}
    >
      {testMsg.tone === "ok" ? (
        <CheckIcon className="mt-0.5 size-3.5 shrink-0" />
      ) : testMsg.tone === "bad" ? (
        <XIcon className="mt-0.5 size-3.5 shrink-0" />
      ) : null}
      <span>{testMsg.text}</span>
    </div>
  ) : null
  const connAt = d.fields.some((f) => f.row === "conn") ? "row:conn" : d.fields[0]?.key

  if (!own && d.kind !== "watch") {
    // Test connection sits right under the address and the token: they are all it needs
    const secret = d.fields.find((f) => f.type === "password" && f.secret && !f.show_if)
    if (secret) {
      slots.beside![secret.key] = <div className="tokenrow">{testButton}</div>
      if (testLine) slots.below![secret.key] = testLine
    } else if (connAt) {
      // no token to sit beside (FortiClient EMS, files): its own line under the address
      slots.after![connAt] = (
        <div className="testblock mb-4 border-b pb-4">
          <div className="flex flex-wrap items-center gap-3">
            {testButton}
            {testLine}
          </div>
          <Help className="mt-1.5">A passing test reads the device and shows what it can use the certificate for.</Help>
        </div>
      )
    }
  }

  if (fieldKeys.has("pin_sha256")) {
    // a certificate (or host key) the person chose to trust: say so, and let them undo it
    const pin = (values.pin_sha256 || "").replace(/[:\s]/g, "").toLowerCase()
    if (pin && connAt) {
      const trust = (
        <Meta className="-mt-2 mb-4">
          {(fieldKeys.has("private_key")
            ? "Trusting the SSH host key this server presented (SHA-256 "
            : "Trusting the certificate this device presented (SHA-256 ") +
            pin.slice(0, 16) +
            "…) "}
          <button type="button" className="text-primary underline" onClick={() => set("pin_sha256", "")}>
            Forget
          </button>
        </Meta>
      )
      slots.after![connAt] = (
        <>
          {slots.after![connAt]}
          {trust}
        </>
      )
    }
  }

  if (d.auto_verify && fieldKeys.has("verify")) {
    // the address to check is already known: say so instead of making the person type it again
    const host = (values.host || "").trim()
    const port = (values.port || "").trim() || d.auto_verify_port || "443"
    if (host)
      slots.below!.verify = (
        <Help className="text-ok">
          {!d.auto_verify_when || cond(d.auto_verify_when, values)
            ? "✓ Checked automatically: " + host + ":" + port + ". Add more addresses above if needed."
            : "Nothing is checked automatically for the ticked options. Add the address that serves the certificate above."}
        </Help>
      )
  }

  const choiceState: Record<string, ChoiceState> = {}
  if (d.discover && fieldKeys.has("ztna")) {
    // under the "Use this certificate for" ticks and the IPsec phase 1 names they reveal, above "Verify addresses"
    const anchor = ["ipsec_phase1", "uses", "fos_version", "ztna"].find((k) => fieldKeys.has(k))!
    slots.after![anchor] = <ZtnaPanel key={kind} form={form} runTick={runTick} />
    const ver = values.fos_version || ""
    if (fieldKeys.has("uses") && sslVpnGone(ver)) {
      choiceState.uses = {
        "ssl-vpn": {
          disabled: true,
          help:
            "SSL VPN was removed in FortiOS 7.6 and later (this FortiGate runs " +
            ver.replace(/^v/, "") +
            "). ZTNA and agentless VPN replace it: see ZTNA servers below.",
        },
      }
    }
  }
  if (d.discover && fieldKeys.has("bindings")) {
    slots.before!.verify = <BindingsPanel key={kind} form={form} runTick={runTick} />
  }
  if (fieldKeys.has("private_key")) slots.below!.private_key = <SshKeyPanel form={form} />
  if (fieldKeys.has("login") && d.shared_login?.length) {
    const first = d.shared_login[0]
    const last = d.shared_login[d.shared_login.length - 1]
    slots.before![first] = (
      <>
        {slots.before![first]}
        <LoginSelect form={form} />
      </>
    )
    if (values.login) d.shared_login.forEach((k) => hide.add(k))
    else
      slots.after![last] = (
        <>
          {slots.after![last]}
          <SaveLoginLink form={form} d={d} current={{ id: isNew ? "" : current.id }} />
        </>
      )
  }

  const save = async () => {
    // what is missing is said here, in the dialog, before anything is tested or sent
    if (!name.trim()) throw new Error("Name is required.")
    const missing = missingField(d.fields, vref.current)
    if (missing) throw new Error(missing + " is required.")
    if (!certId && !noneOK)
      throw new Error(
        "Choose a certificate. A target that receives one needs it: add a provider, then a certificate, first (or use the Monitor only type to just watch an address).",
      )
    // test first, so an untrusted certificate or a wrong token is caught here and not at the first deployment
    if (!own) {
      const r = await runTest()
      if (
        !r.ok &&
        !(await confirmAsk({
          title: "Save this target anyway?",
          description: "The connection test did not pass:\n\n" + (r.text || "no answer"),
          confirm: "Save anyway",
        }))
      )
        return
    }
    const saved = await api(isNew ? "POST" : "PUT", isNew ? "/api/targets" : "/api/targets/" + current.id, {
      name,
      cert_id: certId,
      enabled,
      kind,
      config: vref.current,
    })
    const id = (saved && saved.id) || current.id
    if (own && id) {
      // Choosing the certificate for this page is the request to install it, so it is installed now
      // rather than left waiting for a second click. (Any other target's first deployment is started by you.)
      await api("POST", "/api/targets/" + id + "/deploy")
      close()
      toastOk("Installing the certificate on this page: new connections use it within seconds.")
    } else {
      close()
      toastOk(isNew ? "Added. Nothing has been installed yet: press Deploy on the target to do the first deployment." : "Saved")
    }
  }

  return (
    <ModalFrame
      title={own ? "Configure SSL certificate" : isNew ? "Add target" : "Edit target"}
      size="lg"
      onClose={close}
      footer={
        <>
          {!isNew ? (
            <SubmitButton
              variant="destructive"
              onRun={async () => {
                const ok = await confirmAsk(
                  own
                    ? {
                        title: "Stop managing this page's certificate?",
                        description: "The certificate now in use stays until it expires, and the page keeps working.",
                        confirm: "Stop managing",
                        destructive: true,
                      }
                    : {
                        title: `Delete target "${current.name}"?`,
                        description: "The certificate stays on the device.",
                        confirm: "Delete",
                        destructive: true,
                      },
                )
                if (!ok) return
                await api("DELETE", "/api/targets/" + current.id)
                close()
                toastOk("Deleted")
              }}
            >
              {own ? "Stop managing" : "Delete"}
            </SubmitButton>
          ) : null}
          {!isNew && current.kind !== "watch" && !isManual(schema, current.kind) ? (
            <SubmitButton
              variant="outline"
              title="Deploy the current certificate to this device now, with the settings as last saved"
              onRun={async () => {
                await api("POST", "/api/targets/" + current.id + "/deploy")
                close()
                toastOk("Deployment started")
              }}
            >
              Deploy now
            </SubmitButton>
          ) : null}
          <Grow />
          {own ? null : (
            <Button
              variant="ghost"
              title="What the plugin sends to the device, and what was sent"
              onClick={() => callsDialog({ id: isNew ? "" : current.id, kind, name }, isNew ? testCalls.current : [])}
            >
              API calls
            </Button>
          )}
          <Button variant="outline" onClick={close}>
            Cancel
          </Button>
          <SubmitButton onRun={save}>Save</SubmitButton>
        </>
      }
    >
      {kinds.length > 1 ? (
        <div className="grid gap-x-3 sm:grid-cols-2">
          <FormRow label="Vendor" htmlFor="tf-vendor">
            <NativeSelect
              id="tf-vendor"
              className="w-full"
              value={vendor}
              disabled={locked}
              onChange={(e) => {
                setVendor(e.target.value)
                pickKind(kindsOf(e.target.value)[0].kind)
              }}
            >
              {vendors.map((v) => (
                <NativeSelectOption key={v} value={v}>
                  {v}
                </NativeSelectOption>
              ))}
            </NativeSelect>
          </FormRow>
          <FormRow label="Type" htmlFor="tf-kind">
            <NativeSelect id="tf-kind" className="w-full" value={kind} disabled={locked} onChange={(e) => pickKind(e.target.value)}>
              {kindsOf(vendor).map((k) => (
                <NativeSelectOption key={k.kind} value={k.kind}>
                  {k.label}
                </NativeSelectOption>
              ))}
            </NativeSelect>
          </FormRow>
        </div>
      ) : null}
      {isNew && !presetKind && noCerts ? (
        <Alert variant="info" className="mb-4">
          <AlertDescription className="text-foreground">
            There is no certificate yet, so only targets that need none are offered here. Add a provider, then a certificate, and the FortiGate, FortiManager,
            Proxmox and other targets that receive one become available.
          </AlertDescription>
        </Alert>
      ) : null}
      <FormRow label="Name" htmlFor="tf-name" required>
        <Input id="tf-name" autoFocus={isNew} value={name} onChange={(e) => setName(e.target.value)} />
      </FormRow>
      <FormRow label="Certificate" htmlFor="tf-cert">
        <NativeSelect id="tf-cert" className="w-full" value={certId} onChange={(e) => setCertPick(e.target.value)}>
          {noneOK ? <NativeSelectOption value="">- none (monitor only) -</NativeSelectOption> : null}
          {app.db.certificates.map((c) => (
            <NativeSelectOption key={c.id} value={c.id}>
              {c.name + " (" + c.domains[0] + ")"}
            </NativeSelectOption>
          ))}
        </NativeSelect>
        {!noneOK && !app.db.certificates.length ? (
          <Help className="text-warn">
            There is no certificate yet. Add one on the Certificates page first, or choose the Monitor only type (under Generic) to just watch an address.
          </Help>
        ) : null}
      </FormRow>
      <CheckRow checked={enabled} onChange={setEnabled} label="Enabled" />
      {d.help ? <Help className="mt-1 mb-4">{d.help}</Help> : null}
      <SchemaForm key={kind} fields={d.fields} values={values} onChange={set} slots={slots} hide={hide} choiceState={choiceState} />
    </ModalFrame>
  )
}

export function targetForm(t: Target | null, presetCert?: string, presetKind?: string) {
  openModal((close) => <TargetForm t={t} presetCert={presetCert} presetKind={presetKind} close={close} />)
}
