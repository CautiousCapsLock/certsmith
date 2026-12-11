import * as React from "react"
import { CheckIcon, XIcon } from "lucide-react"

import { CheckRow, FormRow, Help, Meta, PasswordInput, Section } from "@/components/common"
import { Grow, ModalFrame, SubmitButton } from "@/components/modal-frame"
import { initialValues, SchemaForm, type Values } from "@/components/schema-form"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select"
import { Spinner } from "@/components/ui/spinner"
import { DnsTestPanel, ImportPanel, type ImportPanelHandle } from "@/dialogs/cert"
import { api, errorText } from "@/lib/api"
import { isEAB, isPersist, sortedDNS } from "@/lib/domain"
import { confirmAsk, openModal } from "@/lib/modal"
import { toastOk } from "@/lib/notify"
import { useApp } from "@/lib/store"
import type { Provider } from "@/lib/types"

// Add or edit a certificate provider. Let's Encrypt needs only DNS credentials (its directory is in
// Settings). Another CA, reached with External Account Binding, adds the CA, the key it issued, and
// an optional account email; it still needs DNS credentials, because names are always proven with
// DNS-01 (unless the CA validates them in the account, or a standing dns-persist-01 record is used).
function ProviderForm({ p, close }: { p: Provider | null; close: () => void }) {
  const app = useApp()!
  const schema = app.schema
  const isNew = !p
  const cur: Provider = p || {
    id: "",
    name: "",
    kind: "cloudflare",
    config: {},
    authority: "",
  }
  const presets = schema.eab_cas || []
  const kinds = sortedDNS(schema)

  const [name, setName] = React.useState(cur.name)
  const [auth, setAuth] = React.useState(isEAB(cur) ? "eab" : "letsencrypt")
  const [ca, setCa] = React.useState(presets.some((c) => c.id === cur.ca) ? cur.ca! : isNew ? presets[0]?.id || "custom" : "custom")
  const [dir, setDir] = React.useState(cur.directory || (isNew ? presets[0]?.directory || "" : ""))
  const [kid, setKid] = React.useState(cur.eab_kid || "")
  const [hmac, setHmac] = React.useState(cur.eab_hmac || "")
  const [email, setEmail] = React.useState(cur.email || "")
  const [acct, setAcct] = React.useState<{ ok: boolean; msg: string } | null>(null)
  const [acctBusy, setAcctBusy] = React.useState(false)
  const [kind, setKind] = React.useState(kinds.some((d) => d.kind === cur.kind) ? cur.kind : kinds[0]?.kind || "")
  const desc = kinds.find((d) => d.kind === kind)
  const [values, setValues] = React.useState<Values>(() => initialValues(desc?.fields || [], cur.config))
  const [noDns, setNoDns] = React.useState(!isNew && cur.kind === "")
  const [validation, setValidation] = React.useState(isPersist(cur) ? "dns-persist-01" : "dns-01")
  const [until, setUntil] = React.useState(cur.persist_until && !cur.persist_until.startsWith("0001-") ? String(cur.persist_until).slice(0, 10) : "")
  const [testDomain, setTestDomain] = React.useState("")
  const imp = React.useRef<ImportPanelHandle>(null)

  const importing = auth === "import"
  const eab = auth === "eab"
  const preset = presets.find((c) => c.id === ca)
  const persist = !importing && validation === "dns-persist-01"
  const prevalidated = eab && !!preset?.prevalidated
  const canSkip = persist || prevalidated
  const skipDns = importing || (canSkip && noDns)

  const pickKind = (k: string) => {
    setKind(k)
    const d = kinds.find((x) => x.kind === k)
    setValues(initialValues(d?.fields || [], k === cur.kind ? cur.config : null))
  }
  const eabFields = () => ({
    authority: "eab",
    ca,
    directory: dir.trim(),
    eab_kid: kid.trim(),
    eab_hmac: hmac,
    email: email.trim(),
  })

  return (
    <ModalFrame
      title={importing ? "Import certificate" : isNew ? "Add certificate provider" : "Edit certificate provider"}
      size="lg"
      onClose={close}
      footer={
        <>
          {!isNew ? (
            <SubmitButton
              variant="destructive"
              onRun={async () => {
                if (
                  !(await confirmAsk({
                    title: `Delete provider "${cur.name}"?`,
                    confirm: "Delete",
                    destructive: true,
                  }))
                )
                  return
                await api("DELETE", "/api/dns/" + cur.id)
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
          {importing ? (
            <SubmitButton variant="outline" title="Reads the files and shows what they contain, without importing" onRun={() => imp.current!.check()}>
              Check files
            </SubmitButton>
          ) : null}
          <SubmitButton
            onRun={async () => {
              if (!name.trim()) throw new Error(importing ? "Give the certificate a name" : "Enter a name for this provider")
              if (importing) {
                await api("POST", "/api/certs/import", Object.assign({ name: name.trim() }, await imp.current!.payload()))
                close()
                toastOk("Certificate imported")
                return
              }
              const extra = eab ? eabFields() : { authority: "letsencrypt" }
              const val = persist
                ? {
                    validation: "dns-persist-01",
                    persist_until: until ? until + "T23:59:59Z" : "0001-01-01T00:00:00Z",
                  }
                : { validation: "dns-01" }
              const dns = canSkip && noDns ? { kind: "", config: {} } : { kind, config: values }
              await api(isNew ? "POST" : "PUT", isNew ? "/api/dns" : "/api/dns/" + cur.id, Object.assign({ name }, dns, extra, val))
              close()
              toastOk("Saved")
            }}
          >
            {importing ? "Import certificate" : "Save"}
          </SubmitButton>
        </>
      }
    >
      <FormRow label="Name" htmlFor="pv-name" required>
        <Input
          id="pv-name"
          autoFocus
          value={name}
          onChange={(e) => setName(e.target.value)}
          placeholder={
            importing ? "A name you will recognise, for example Corporate wildcard" : "A name you will recognise, for example Cloudflare (example.com)"
          }
        />
      </FormRow>
      <FormRow label="Certificate authority" htmlFor="pv-auth">
        <NativeSelect
          id="pv-auth"
          className="w-full"
          value={auth}
          disabled={!isNew}
          title={isNew ? "" : "The CA of an existing provider cannot be changed: add a new provider instead"}
          onChange={(e) => setAuth(e.target.value)}
        >
          <NativeSelectOption value="letsencrypt">Let's Encrypt</NativeSelectOption>
          <NativeSelectOption value="eab">Another CA (External Account Binding)</NativeSelectOption>
          {/* not a provider: a certificate somebody else issued is uploaded instead */}
          {isNew ? <NativeSelectOption value="import">Import an existing certificate (upload files)</NativeSelectOption> : null}
        </NativeSelect>
      </FormRow>

      {eab ? (
        <>
          <FormRow label="Which CA" htmlFor="pv-ca">
            <NativeSelect
              id="pv-ca"
              className="w-full"
              value={ca}
              onChange={(e) => {
                setCa(e.target.value)
                setDir(presets.find((c) => c.id === e.target.value)?.directory || "")
              }}
            >
              {presets.map((c) => (
                <NativeSelectOption key={c.id} value={c.id}>
                  {c.label}
                </NativeSelectOption>
              ))}
            </NativeSelect>
            {preset?.help ? <Help>{preset.help}</Help> : null}
          </FormRow>
          <FormRow
            label="CA directory URL"
            htmlFor="pv-dir"
            required
            help="Where the CA's ACME service lives. If your CA's account page shows a different URL (Sectigo has one per product), use that."
          >
            <Input id="pv-dir" spellCheck={false} value={dir} onChange={(e) => setDir(e.target.value)} />
          </FormRow>
          <FormRow label="EAB key ID" htmlFor="pv-kid" required help="Also called the Key Identifier or KID.">
            <Input id="pv-kid" spellCheck={false} autoComplete="off" value={kid} onChange={(e) => setKid(e.target.value)} />
          </FormRow>
          <FormRow
            label="EAB HMAC key"
            htmlFor="pv-hmac"
            required
            help="The MAC key the CA shows when it creates the key, often only once. It is stored encrypted and never shown again."
          >
            <PasswordInput id="pv-hmac" autoComplete="off" value={hmac} onChange={setHmac} />
          </FormRow>
          <FormRow label="Account email (optional)" htmlFor="pv-email" help="Registered with the CA. Empty uses the address in Settings.">
            <Input id="pv-email" value={email} onChange={(e) => setEmail(e.target.value)} />
          </FormRow>
          <FormRow
            label="Check the CA account"
            help="Signs in to the CA with these credentials (and creates the account there the first time). No certificate is requested."
          >
            <div>
              <Button
                type="button"
                variant="outline"
                size="sm"
                disabled={acctBusy}
                onClick={async () => {
                  setAcctBusy(true)
                  setAcct(null)
                  try {
                    const r = await api("POST", "/api/dns/check-account", Object.assign({ id: isNew ? undefined : cur.id }, eabFields()))
                    setAcct({
                      ok: true,
                      msg: "The CA accepted these credentials: " + r.message,
                    })
                  } catch (e) {
                    setAcct({ ok: false, msg: errorText(e) })
                  } finally {
                    setAcctBusy(false)
                  }
                }}
              >
                {acctBusy ? <Spinner /> : null}
                Check CA account
              </Button>
            </div>
            {acctBusy ? <Meta>Contacting the CA…</Meta> : null}
            {acct ? (
              <div className={"flex gap-2 text-[13px] " + (acct.ok ? "text-ok" : "text-bad")}>
                {acct.ok ? <CheckIcon className="mt-0.5 size-3.5 shrink-0" /> : <XIcon className="mt-0.5 size-3.5 shrink-0" />}
                <span>{acct.msg}</span>
              </div>
            ) : null}
          </FormRow>
        </>
      ) : !importing ? (
        <Help className="-mt-2 mb-4">Let's Encrypt needs no account details here: it uses the directory and email set under Settings.</Help>
      ) : null}

      {importing ? <ImportPanel ref={imp} replacing={false} /> : null}

      {!importing ? (
        <>
          <Section>How names are validated</Section>
          <FormRow label="Validation method" htmlFor="pv-val">
            <NativeSelect id="pv-val" className="w-full" value={validation} onChange={(e) => setValidation(e.target.value)}>
              <NativeSelectOption value="dns-01">DNS-01: a temporary record, written and removed on every issuance</NativeSelectOption>
              <NativeSelectOption value="dns-persist-01">dns-persist-01: one standing record, published once (experimental)</NativeSelectOption>
            </NativeSelect>
            {persist ? (
              <Help>
                You publish one TXT record per domain, at _validation-persist.&lt;domain&gt;, naming the CA and this ACME account. After that nothing is written
                to DNS when certificates are issued or renewed, so no DNS credentials are needed. The ACME account key becomes the authorisation: whoever holds
                it can get certificates for these names until the record is removed or the end date passes. Few CAs offer this yet. If this one does not, and
                DNS credentials are given below, CertSmith falls back to DNS-01.
              </Help>
            ) : null}
          </FormRow>
          {persist ? (
            <FormRow
              label="Authorisation ends (optional)"
              htmlFor="pv-until"
              help="Written into the record, so the CA stops accepting it after the end of that day (UTC). CertSmith alerts 30 days before. Changing it changes the record: publish the new one first. Empty means it stays valid until you remove the record."
            >
              <Input id="pv-until" type="date" className="max-w-52" value={until} onChange={(e) => setUntil(e.target.value)} />
            </FormRow>
          ) : null}
          {canSkip ? (
            <CheckRow
              checked={noDns}
              onChange={setNoDns}
              label={
                persist
                  ? "No DNS credentials: names are validated with the standing record only"
                  : "This CA validates my domains in my account: no DNS credentials"
              }
              help={
                persist
                  ? "Choose this to renew without any DNS access. If the record is ever missing, issuance stops and says which record to publish. With credentials instead, CertSmith falls back to DNS-01."
                  : "Choose this if you validate your domains in the CA account ahead of time. CertSmith then answers no challenges. If the CA does ask for one, the issuance fails and says so."
              }
            />
          ) : null}
        </>
      ) : null}

      {!skipDns ? (
        <>
          <Section>{persist ? "DNS credentials (fallback)" : "DNS credentials"}</Section>
          <Meta className="mb-3">
            {persist
              ? "Only used if the standing record is missing or the CA does not offer dns-persist-01: they then publish the temporary DNS-01 record."
              : "Used to publish the temporary TXT record that proves you own the names (DNS-01)."}
          </Meta>
          <FormRow label="DNS provider" htmlFor="pv-kind">
            <NativeSelect id="pv-kind" className="w-full" value={kind} onChange={(e) => pickKind(e.target.value)}>
              {kinds.map((d) => (
                <NativeSelectOption key={d.kind} value={d.kind}>
                  {d.label}
                </NativeSelectOption>
              ))}
            </NativeSelect>
            {desc?.help ? <Help>{desc.help}</Help> : null}
          </FormRow>
          {desc ? <SchemaForm fields={desc.fields} values={values} onChange={(k, v) => setValues((o) => ({ ...o, [k]: v }))} /> : null}
          <Section>Test</Section>
          <FormRow label="Domain to test with" htmlFor="pv-td" help="A domain in the zone these DNS credentials manage, e.g. example.com.">
            <Input id="pv-td" spellCheck={false} value={testDomain} onChange={(e) => setTestDomain(e.target.value)} />
          </FormRow>
          <DnsTestPanel
            getRequest={() => ({
              id: isNew ? undefined : cur.id,
              kind,
              config: values,
              domain: testDomain,
            })}
          />
        </>
      ) : null}
    </ModalFrame>
  )
}

export function providerForm(p: Provider | null) {
  openModal((close) => <ProviderForm p={p} close={close} />)
}
