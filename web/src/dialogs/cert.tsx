import * as React from "react"
import { CheckIcon, MinusIcon, PlusIcon, XIcon } from "lucide-react"
import { cn } from "cn"

import { CheckRow, Chip, ErrText, FormRow, Help, Meta, PasswordInput, Section } from "@/components/common"
import { Grow, ModalFrame, SubmitButton } from "@/components/modal-frame"
import { Alert, AlertDescription } from "@/components/ui/alert"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { NativeSelect, NativeSelectOptGroup, NativeSelectOption } from "@/components/ui/native-select"
import { Spinner } from "@/components/ui/spinner"
import { providerForm } from "@/dialogs/provider"
import { api, errorText } from "@/lib/api"
import { authorityLabel, dnsLabel, isEAB } from "@/lib/domain"
import { byId, fmt } from "@/lib/format"
import { confirmAsk, openModal } from "@/lib/modal"
import { toastOk } from "@/lib/notify"
import { useApp } from "@/lib/store"
import type { Certificate } from "@/lib/types"

// One domain per line, each with a delete button, and an "Add domain" button.
export function DomainRows({ value, onChange }: { value: string[]; onChange: (v: string[]) => void }) {
  const rows = value.length ? value : [""]
  const refs = React.useRef<(HTMLInputElement | null)[]>([])
  const focusAt = React.useRef<number | null>(null)
  React.useEffect(() => {
    if (focusAt.current != null) {
      refs.current[focusAt.current]?.focus()
      focusAt.current = null
    }
  })
  const set = (i: number, v: string) => onChange(rows.map((x, j) => (j === i ? v : x)))
  return (
    <div className="grid gap-2">
      {rows.map((d, i) => (
        <div key={i} className="flex gap-2">
          <Input
            ref={(el) => {
              refs.current[i] = el
            }}
            placeholder="example.com or *.example.com"
            spellCheck={false}
            autoComplete="off"
            aria-label="Domain name"
            className="font-mono text-[13px]"
            value={d}
            onChange={(e) => set(i, e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter") {
                e.preventDefault()
                focusAt.current = i + 1
                onChange([...rows.slice(0, i + 1), "", ...rows.slice(i + 1)])
              }
            }}
          />
          <Button
            type="button"
            variant="outline"
            size="icon"
            title="Remove this domain"
            aria-label="Remove domain"
            onClick={() => onChange(rows.length > 1 ? rows.filter((_, j) => j !== i) : [""])}
          >
            <MinusIcon />
          </Button>
        </div>
      ))}
      <div>
        <Button
          type="button"
          variant="outline"
          size="sm"
          onClick={() => {
            focusAt.current = rows.length
            onChange([...rows, ""])
          }}
        >
          <PlusIcon /> Add domain
        </Button>
      </div>
    </div>
  )
}

// a pasted "a.com b.com" in one box is split too; duplicates and case are normalised
export const cleanDomains = (rows: string[]) => [
  ...new Set(
    rows
      .flatMap((v) => v.split(/[\s,]+/))
      .map((x) => x.trim().toLowerCase())
      .filter(Boolean),
  ),
]

// "Test DNS challenge": proves the credentials work end to end and shows what the zone actually serves.
export function DnsTestPanel({ getRequest }: { getRequest: () => Record<string, unknown> }) {
  const [hold, setHold] = React.useState(false)
  const [busy, setBusy] = React.useState(false)
  const [res, setRes] = React.useState<{
    ok: boolean
    steps: { ok: boolean; info?: boolean; msg: string }[]
  } | null>(null)
  const [err, setErr] = React.useState("")
  return (
    <FormRow
      label="Check that DNS works"
      help="Creates a temporary TXT record, asks your zone's own nameservers whether they serve it, then removes it. No certificate is requested."
    >
      <div className="flex flex-wrap items-center gap-3">
        <Button
          type="button"
          variant="outline"
          size="sm"
          disabled={busy}
          onClick={async () => {
            let req: Record<string, unknown>
            setErr("")
            setRes(null)
            try {
              req = getRequest()
            } catch (e) {
              setErr(errorText(e))
              return
            }
            req.hold_seconds = hold ? 45 : 0
            setBusy(true)
            try {
              setRes(await api("POST", "/api/dns/test", req))
            } catch (e) {
              setErr(errorText(e))
            } finally {
              setBusy(false)
            }
          }}
        >
          {busy ? <Spinner /> : null}
          Test DNS challenge
        </Button>
        <label className="flex items-center gap-2 text-[13px]">
          <input type="checkbox" className="accent-primary" checked={hold} onChange={(e) => setHold(e.target.checked)} />
          Keep the test record for 45 s so I can see it in my provider dashboard
        </label>
      </div>
      {busy ? (
        <Meta className="flex items-center gap-2">
          <Spinner /> Testing - this can take up to a minute…
          {hold ? " Look in your provider's DNS dashboard now." : ""}
        </Meta>
      ) : null}
      {err ? <ErrText>{err}</ErrText> : null}
      {res ? (
        <div className="mt-1 rounded-lg border p-3">
          <div className={cn("mb-1.5 font-semibold", res.ok ? "text-ok" : "text-bad")}>
            {res.ok ? "The DNS challenge works" : "The DNS challenge does not work"}
          </div>
          {res.steps.map((st, i) => (
            <div key={i} className={cn("flex gap-2 text-[13px]", st.info ? "text-muted-foreground" : st.ok ? "text-foreground" : "text-bad")}>
              <span className="w-4 shrink-0">{st.info ? "•" : st.ok ? <CheckIcon className="size-3.5 text-ok" /> : <XIcon className="size-3.5" />}</span>
              <span>{st.msg}</span>
            </div>
          ))}
        </div>
      ) : null}
    </FormRow>
  )
}

function CertForm({ c, close }: { c: Certificate | null; close: () => void }) {
  const app = useApp()!
  const isNew = !c
  const cur =
    c ||
    ({
      name: "",
      domains: [],
      dns_id: "",
      key_type: "rsa2048",
      enabled: true,
      auto_renew: true,
      propagation_seconds: 0,
    } as unknown as Certificate)
  const selfSigned = app.db.settings.acme_directory === "selfsigned" // the built-in test CA validates nothing
  const providers = app.db.dns_providers
  const [name, setName] = React.useState(cur.name)
  const [domains, setDomains] = React.useState<string[]>(cur.domains.length ? cur.domains : [""])
  const [dnsId, setDnsId] = React.useState(cur.dns_id || (providers[0] ? providers[0].id : ""))
  const [prop, setProp] = React.useState(cur.propagation_seconds ? String(cur.propagation_seconds) : "")
  const [key, setKey] = React.useState(cur.key_type)
  const [auto, setAuto] = React.useState(cur.auto_renew)
  const [en, setEn] = React.useState(cur.enabled)
  const le = providers.filter((p) => !isEAB(p))
  const eab = providers.filter(isEAB)
  const optionFor = (p: (typeof providers)[number]) => (
    <NativeSelectOption key={p.id} value={p.id}>
      {p.name + " (" + authorityLabel(app.schema, p) + " · " + dnsLabel(app.schema, p) + ")"}
    </NativeSelectOption>
  )
  return (
    <ModalFrame
      title={isNew ? "Add certificate" : "Edit certificate"}
      onClose={close}
      footer={
        <>
          {!isNew ? (
            <SubmitButton
              variant="destructive"
              onRun={async () => {
                if (
                  !(await confirmAsk({
                    title: `Delete certificate "${cur.name}"?`,
                    description: "Its stored key is deleted too.",
                    confirm: "Delete",
                    destructive: true,
                  }))
                )
                  return
                await api("DELETE", "/api/certs/" + cur.id)
                close()
                toastOk("Deleted")
              }}
            >
              Delete
            </SubmitButton>
          ) : null}
          <Grow />
          <Button variant="outline" onClick={close}>
            Cancel
          </Button>
          <SubmitButton
            onRun={async () => {
              const ds = cleanDomains(domains)
              if (!name.trim()) throw new Error("Give the certificate a name")
              if (!ds.length) throw new Error("Add at least one domain name")
              if (!dnsId && !selfSigned) throw new Error("Choose a certificate provider (add one under Certificate providers first)")
              await api(isNew ? "POST" : "PUT", isNew ? "/api/certs" : "/api/certs/" + cur.id, {
                name: name.trim(),
                domains: ds,
                dns_id: dnsId,
                key_type: key,
                auto_renew: auto,
                enabled: en,
                propagation_seconds: +prop || 0,
              })
              close()
              toastOk(isNew ? "Added - issuing now" : "Saved")
            }}
          >
            Save
          </SubmitButton>
        </>
      }
    >
      <FormRow label="Name" htmlFor="cert-name" required help='A label for this certificate, e.g. "lab wildcard".'>
        <Input id="cert-name" autoFocus value={name} onChange={(e) => setName(e.target.value)} />
      </FormRow>
      <FormRow label="Domain names" required help="One name per line (Enter adds another). Plain host names and wildcards such as *.example.com both work.">
        <DomainRows value={domains} onChange={setDomains} />
      </FormRow>
      <FormRow
        label="Certificate provider"
        htmlFor="cert-dns"
        required
        help="Which certificate authority issues it, and the DNS credentials CertSmith uses to prove you own the names (a temporary TXT record, DNS-01). Manage providers under Certificate providers."
      >
        <NativeSelect id="cert-dns" className="w-full" value={dnsId} onChange={(e) => setDnsId(e.target.value)}>
          {selfSigned ? <NativeSelectOption value="">None needed (built-in test CA)</NativeSelectOption> : null}
          {providers.length || selfSigned ? null : (
            <NativeSelectOption value="" disabled>
              (none saved yet)
            </NativeSelectOption>
          )}
          {le.length ? <NativeSelectOptGroup label="Let's Encrypt">{le.map(optionFor)}</NativeSelectOptGroup> : null}
          {eab.length ? <NativeSelectOptGroup label="EAB providers">{eab.map(optionFor)}</NativeSelectOptGroup> : null}
        </NativeSelect>
        {providers.length || selfSigned ? null : (
          <Help>
            No certificate provider is saved yet, and every certificate needs one:{" "}
            <button
              type="button"
              className="text-primary underline"
              onClick={() => {
                close()
                providerForm(null)
              }}
            >
              add a certificate provider
            </button>{" "}
            first.
          </Help>
        )}
      </FormRow>
      <FormRow
        label="Max DNS propagation wait (seconds)"
        htmlFor="cert-prop"
        help="Optional. Empty uses the default (5 minutes). CertSmith continues as soon as the record is visible."
      >
        <Input id="cert-prop" type="number" value={prop} onChange={(e) => setProp(e.target.value)} className="max-w-40" />
      </FormRow>
      <DnsTestPanel
        getRequest={() => {
          const domain = cleanDomains(domains)[0]
          if (!domain) throw new Error("Add a domain name first")
          if (!dnsId) throw new Error("Choose a certificate provider first")
          const chosen = byId(providers, dnsId)
          if (chosen && chosen.kind === "") throw new Error("This provider has no DNS credentials, so there is no DNS challenge to test")
          return { id: dnsId, domain }
        }}
      />
      <FormRow label="Key type" htmlFor="cert-key" help="RSA 2048 is the safest choice for appliances; ECDSA is smaller and faster where supported.">
        <NativeSelect id="cert-key" className="w-full max-w-60" value={key} onChange={(e) => setKey(e.target.value)}>
          {["rsa2048", "rsa3072", "rsa4096", "ec256", "ec384"].map((k) => (
            <NativeSelectOption key={k} value={k}>
              {k}
            </NativeSelectOption>
          ))}
        </NativeSelect>
      </FormRow>
      <CheckRow checked={auto} onChange={setAuto} label="Renew automatically" />
      <CheckRow checked={en} onChange={setEn} label="Enabled" />
    </ModalFrame>
  )
}

export function certForm(c: Certificate | null) {
  openModal((close) => <CertForm c={c} close={close} />)
}

// An imported certificate's names, key and dates come from its file, so only its label and whether
// it is in use are edited here.
function ImportedEditForm({ c, close }: { c: Certificate; close: () => void }) {
  const [name, setName] = React.useState(c.name)
  const [en, setEn] = React.useState(c.enabled)
  return (
    <ModalFrame
      title="Edit imported certificate"
      onClose={close}
      footer={
        <>
          <SubmitButton
            variant="destructive"
            onRun={async () => {
              if (
                !(await confirmAsk({
                  title: `Delete certificate "${c.name}"?`,
                  description: "Its stored key is deleted too.",
                  confirm: "Delete",
                  destructive: true,
                }))
              )
                return
              await api("DELETE", "/api/certs/" + c.id)
              close()
              toastOk("Deleted")
            }}
          >
            Delete
          </SubmitButton>
          <Grow />
          <Button variant="outline" onClick={close}>
            Cancel
          </Button>
          <SubmitButton
            onRun={async () => {
              if (!name.trim()) throw new Error("Give the certificate a name")
              await api("PUT", "/api/certs/" + c.id, {
                name: name.trim(),
                enabled: en,
              })
              close()
              toastOk("Saved")
            }}
          >
            Save
          </SubmitButton>
        </>
      }
    >
      <FormRow label="Name" htmlFor="imp-name" required>
        <Input id="imp-name" value={name} onChange={(e) => setName(e.target.value)} />
      </FormRow>
      <FormRow label="Names in the certificate" help="Fixed by the certificate. To change them, import a different certificate with Replace.">
        <Meta className="font-mono">{(c.domains || []).join(", ")}</Meta>
      </FormRow>
      <CheckRow checked={en} onChange={setEn} label="Enabled" />
    </ModalFrame>
  )
}

export function importedEditForm(c: Certificate) {
  openModal((close) => <ImportedEditForm c={c} close={close} />)
}

// ---- uploading a certificate somebody else issued (a PKCS#12 file, or PEM files)

type Summary = {
  names?: string[]
  issuer?: string
  not_after?: string
  key_type?: string
  chain_length?: number
  root_supplied?: boolean
  serial?: string
  warnings?: string[]
}

export interface ImportPanelHandle {
  payload: () => Promise<Record<string, unknown>>
  check: () => Promise<void>
}

const readB64 = async (f: File) => {
  const buf = new Uint8Array(await f.arrayBuffer())
  let s = ""
  for (let i = 0; i < buf.length; i += 0x8000) s += String.fromCharCode.apply(null, Array.from(buf.subarray(i, i + 0x8000)))
  return btoa(s)
}

function FileInput({ id, accept, onFile }: { id: string; accept: string; onFile: (f: File | null) => void }) {
  return (
    <Input
      id={id}
      type="file"
      accept={accept}
      className="cursor-pointer file:mr-3 file:cursor-pointer file:rounded-md file:bg-muted file:px-2"
      onChange={(e) => onFile(e.target.files?.[0] || null)}
    />
  )
}

export const ImportPanel = React.forwardRef<ImportPanelHandle, { replacing: boolean }>(function ImportPanel({ replacing }, ref) {
  const [format, setFormat] = React.useState("p12")
  const [p12, setP12] = React.useState<File | null>(null)
  const [pw, setPw] = React.useState("")
  const [cert, setCert] = React.useState<File | null>(null)
  const [key, setKey] = React.useState<File | null>(null)
  const [chain, setChain] = React.useState<File | null>(null)
  const [summary, setSummary] = React.useState<Summary | null>(null)
  const payload = async () => {
    if (format === "p12") {
      if (!p12) throw new Error("Choose the PKCS#12 file")
      return { p12: await readB64(p12), password: pw }
    }
    if (!cert) throw new Error("Choose the certificate file")
    if (!key) throw new Error("Choose the private key file")
    return {
      cert_pem: await cert.text(),
      key_pem: await key.text(),
      chain_pem: chain ? await chain.text() : "",
    }
  }
  React.useImperativeHandle(ref, () => ({
    payload,
    check: async () => setSummary((await api("POST", "/api/certs/import/check", await payload())).summary),
  }))
  return (
    <div>
      <Meta className="mb-4">
        {replacing
          ? "Upload the new certificate for this entry. Targets that were deployed to receive it automatically, as they would a renewal."
          : "Use this for a certificate that was issued outside CertSmith: by a company CA, bought from a CA, or supplied with a product. CertSmith deploys it to your targets and warns before it expires, but cannot renew it: upload the new one with Replace when it arrives."}
      </Meta>
      <FormRow label="Format" htmlFor="imp-format">
        <NativeSelect
          id="imp-format"
          className="w-full"
          value={format}
          onChange={(e) => {
            setFormat(e.target.value)
            setSummary(null)
          }}
        >
          <NativeSelectOption value="p12">PKCS#12 file (.p12 or .pfx)</NativeSelectOption>
          <NativeSelectOption value="pem">PEM files (certificate and private key)</NativeSelectOption>
        </NativeSelect>
      </FormRow>
      {format === "p12" ? (
        <>
          <FormRow label="PKCS#12 file" required htmlFor="imp-p12" help="The file that holds the certificate, its private key and usually its CA chain.">
            <FileInput id="imp-p12" accept=".p12,.pfx,application/x-pkcs12" onFile={setP12} />
          </FormRow>
          <FormRow label="Password of the PKCS#12 file" htmlFor="imp-p12pw">
            <PasswordInput id="imp-p12pw" autoComplete="off" value={pw} onChange={setPw} />
          </FormRow>
        </>
      ) : (
        <>
          <FormRow
            label="Certificate file"
            required
            htmlFor="imp-cert"
            help="PEM text starting with -----BEGIN CERTIFICATE-----. The CA chain may follow the certificate in the same file."
          >
            <FileInput id="imp-cert" accept=".pem,.crt,.cer" onFile={setCert} />
          </FormRow>
          <FormRow
            label="Private key file"
            required
            htmlFor="imp-key"
            help="PEM text starting with -----BEGIN PRIVATE KEY----- (or RSA or EC PRIVATE KEY). It must not be protected by a passphrase."
          >
            <FileInput id="imp-key" accept=".pem,.key" onFile={setKey} />
          </FormRow>
          <FormRow label="CA chain file (optional)" htmlFor="imp-chain" help="Only needed when the chain is not already in the certificate file.">
            <FileInput id="imp-chain" accept=".pem,.crt,.cer" onFile={setChain} />
          </FormRow>
        </>
      )}
      {summary ? (
        <div className="mt-3 rounded-lg border p-3">
          <div className="mb-1.5 flex items-center gap-2">
            <Chip tone="ok">Readable</Chip>
            <strong>This is what will be imported</strong>
          </div>
          {(
            [
              ["Names", (summary.names || []).join(", ")],
              ["Issued by", summary.issuer || "unknown"],
              ["Valid until", fmt(summary.not_after)],
              ["Key", summary.key_type || ""],
              [
                "CA chain",
                summary.chain_length
                  ? summary.chain_length + " CA certificate" + (summary.chain_length === 1 ? "" : "s") + " will be sent with it"
                  : summary.root_supplied
                    ? "none to send: issued directly by the root CA"
                    : "none supplied",
              ],
              ["Serial", String(summary.serial || "").slice(0, 20) + "…"],
            ] as [string, string][]
          ).map(([k, v]) => (
            <Meta key={k}>
              <strong className="text-foreground">{k}: </strong>
              {v}
            </Meta>
          ))}
          {(summary.warnings || []).map((w, i) => (
            <Alert key={i} variant="warn" className="mt-2">
              <AlertDescription>{w}</AlertDescription>
            </Alert>
          ))}
        </div>
      ) : null}
    </div>
  )
})

// Replace the certificate of an imported entry with a newly uploaded one.
function ImportForm({ c, close }: { c: Certificate; close: () => void }) {
  const panel = React.useRef<ImportPanelHandle>(null)
  return (
    <ModalFrame
      title="Replace certificate"
      onClose={close}
      footer={
        <>
          <Grow />
          <Button variant="outline" onClick={close}>
            Cancel
          </Button>
          <SubmitButton variant="outline" title="Reads the files and shows what they contain, without replacing" onRun={() => panel.current!.check()}>
            Check files
          </SubmitButton>
          <SubmitButton
            onRun={async () => {
              await api("POST", "/api/certs/" + c.id + "/import", Object.assign({ name: c.name }, await panel.current!.payload()))
              close()
              toastOk("Certificate replaced")
            }}
          >
            Replace certificate
          </SubmitButton>
        </>
      }
    >
      <FormRow label="Name" htmlFor="rep-name">
        <Input id="rep-name" value={c.name} disabled />
      </FormRow>
      <ImportPanel ref={panel} replacing />
    </ModalFrame>
  )
}

export function importForm(c: Certificate) {
  openModal((close) => <ImportForm c={c} close={close} />)
}

// Download a certificate and its private key as a file, to install by hand on a device that has no
// API (FortiClient EMS, for example). It asks for the person's own password, and the audit log
// records it.
function ExportForm({ c, close }: { c: Certificate; close: () => void }) {
  const [format, setFormat] = React.useState("p12")
  const [pw, setPw] = React.useState("")
  const [pw2, setPw2] = React.useState("")
  const [older, setOlder] = React.useState(false)
  const [mine, setMine] = React.useState("")
  const run = async () => {
    if (format === "p12") {
      if (pw.length < 8) throw new Error("Choose a password of at least 8 characters for the file")
      if (pw !== pw2) throw new Error("The two passwords for the file do not match")
    }
    if (!mine) throw new Error("Enter your own password to confirm")
    const r = await fetch("/api/certs/" + c.id + "/export", {
      method: "POST",
      credentials: "same-origin",
      headers: { "X-Certsmith": "1", "Content-Type": "application/json" },
      body: JSON.stringify({ format, password: pw, older, confirm: mine }),
    })
    if (!r.ok) {
      let msg = r.statusText
      try {
        msg = (await r.json()).error || msg
      } catch {
        /* not JSON */
      }
      throw new Error(msg)
    }
    const name = /filename="([^"]+)"/.exec(r.headers.get("Content-Disposition") || "")
    const url = URL.createObjectURL(await r.blob())
    const a = document.createElement("a")
    a.href = url
    a.download = name ? name[1] : "certificate"
    document.body.append(a)
    a.click()
    a.remove()
    setTimeout(() => URL.revokeObjectURL(url), 10000)
    return name ? name[1] : "the file"
  }
  return (
    <ModalFrame
      title={"Download certificate: " + c.name}
      onClose={close}
      footer={
        <>
          <Grow />
          <Button variant="outline" onClick={close}>
            Cancel
          </Button>
          <SubmitButton
            onRun={async () => {
              const f = await run()
              close()
              toastOk("Downloaded " + f)
            }}
          >
            Download
          </SubmitButton>
        </>
      }
    >
      <Alert variant="warn" className="mb-4">
        <AlertDescription>
          The file contains the private key. Anyone who holds it can act as {(c.domains || []).join(", ")}. Keep it only as long as the import needs it and
          delete it afterwards. The download is recorded in the audit log.
        </AlertDescription>
      </Alert>
      <FormRow label="Format" htmlFor="exp-format">
        <NativeSelect id="exp-format" className="w-full" value={format} onChange={(e) => setFormat(e.target.value)}>
          <NativeSelectOption value="p12">PKCS#12 file (.p12), protected by a password</NativeSelectOption>
          <NativeSelectOption value="pem">PEM files in a zip archive (certificate, chain, full chain and key)</NativeSelectOption>
        </NativeSelect>
      </FormRow>
      {format === "p12" ? (
        <>
          <FormRow label="Password for the file (minimum 8 characters)" htmlFor="exp-pw">
            <PasswordInput id="exp-pw" autoComplete="new-password" value={pw} onChange={setPw} />
          </FormRow>
          <FormRow label="Repeat the password for the file" htmlFor="exp-pw2">
            <PasswordInput id="exp-pw2" autoComplete="new-password" value={pw2} onChange={setPw2} />
          </FormRow>
          <CheckRow
            checked={older}
            onChange={setOlder}
            label="For an older system: use 3DES and SHA-1 instead of AES-256"
            help="Only if the device refuses the file with its password. AES-256 is stronger."
          />
        </>
      ) : null}
      <Section>Confirm that it is you</Section>
      <FormRow label="Your password, to confirm" htmlFor="exp-mine">
        <PasswordInput id="exp-mine" autoComplete="current-password" value={mine} onChange={setMine} />
      </FormRow>
    </ModalFrame>
  )
}

export function exportForm(c: Certificate) {
  openModal((close) => <ExportForm c={c} close={close} />)
}
