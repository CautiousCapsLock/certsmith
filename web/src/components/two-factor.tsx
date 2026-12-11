import * as React from "react"

import { CommandBlock, ErrText, FormRow, Help, Meta, PasswordInput } from "@/components/common"
import { Grow, ModalFrame, SubmitButton } from "@/components/modal-frame"
import { Alert, AlertDescription } from "@/components/ui/alert"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { api } from "@/lib/api"
import { openModal } from "@/lib/modal"
import { toastOk } from "@/lib/notify"

// Setting up two-factor sign-in: the person's password, then a key for their authenticator app (a QR
// code, or the key as text), a code from the app to prove it works, and finally the recovery codes,
// which are shown this once.
export function TwoFactorSteps({ onDone, onCancel, cancelLabel = "Cancel" }: { onDone: () => void; onCancel?: () => void; cancelLabel?: string }) {
  const [step, setStep] = React.useState<"password" | "scan" | "codes">("password")
  const [pw, setPw] = React.useState("")
  const [setup, setSetup] = React.useState<{
    secret: string
    uri: string
    qr: string
  } | null>(null)
  const [code, setCode] = React.useState("")
  const [codes, setCodes] = React.useState<string[]>([])
  const [err, setErr] = React.useState("")
  const [busy, setBusy] = React.useState(false)

  const start = async (confirm: string) => {
    setErr("")
    setBusy(true)
    try {
      setSetup(await api("POST", "/api/2fa/setup", { confirm }))
      setStep("scan")
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e))
    } finally {
      setBusy(false)
    }
  }

  if (step === "password")
    return (
      <form
        onSubmit={(e) => {
          e.preventDefault()
          start(pw)
        }}
      >
        <p className="mb-4">You need an authenticator app on your phone, such as Google Authenticator, Microsoft Authenticator, 1Password or Bitwarden.</p>
        <FormRow label="Your password, to confirm" htmlFor="tf-pw">
          <PasswordInput id="tf-pw" autoFocus autoComplete="current-password" value={pw} onChange={setPw} />
        </FormRow>
        {err ? <ErrText className="mb-3">{err}</ErrText> : null}
        <div className="flex gap-2">
          <Grow />
          {onCancel ? (
            <Button type="button" variant="outline" onClick={onCancel}>
              {cancelLabel}
            </Button>
          ) : null}
          <Button type="submit" disabled={busy || !pw}>
            Continue
          </Button>
        </div>
      </form>
    )

  if (step === "scan")
    return (
      <form
        onSubmit={async (e) => {
          e.preventDefault()
          setErr("")
          setBusy(true)
          try {
            const r = await api("POST", "/api/2fa/enable", { code })
            setCodes(r.recovery_codes || [])
            setStep("codes")
          } catch (e2) {
            setErr(e2 instanceof Error ? e2.message : String(e2))
          } finally {
            setBusy(false)
          }
        }}
      >
        {!setup ? (
          <Meta>{err || "Making a key…"}</Meta>
        ) : (
          <>
            <p className="mb-3">Scan this code with your authenticator app, or type the key into it.</p>
            <div className="mb-3 flex flex-wrap items-center gap-4">
              <img src={setup.qr} alt="QR code for your authenticator app" width={180} height={180} className="rounded-lg border bg-white p-2" />
              <div className="min-w-48 flex-1">
                <Meta>Key</Meta>
                <CommandBlock text={setup.secret} what="Key" />
                <Help>Time-based, six digits, every 30 seconds.</Help>
              </div>
            </div>
            <FormRow label="Code the app shows now" htmlFor="tf-code">
              <Input
                id="tf-code"
                autoFocus
                inputMode="numeric"
                autoComplete="one-time-code"
                spellCheck={false}
                className="max-w-40 font-mono tracking-widest"
                value={code}
                onChange={(e) => setCode(e.target.value)}
              />
            </FormRow>
            {err ? <ErrText className="mb-3">{err}</ErrText> : null}
            <div className="flex gap-2">
              <Grow />
              {onCancel ? (
                <Button type="button" variant="outline" onClick={onCancel}>
                  {cancelLabel}
                </Button>
              ) : null}
              <Button type="submit" disabled={busy || !code.trim()}>
                Turn on two-factor sign-in
              </Button>
            </div>
          </>
        )}
      </form>
    )

  return (
    <div>
      <Alert variant="ok" className="mb-3">
        <AlertDescription>Two-factor sign-in is on. Your other sessions were signed out.</AlertDescription>
      </Alert>
      <RecoveryCodes codes={codes} />
      <div className="mt-4 flex">
        <Grow />
        <Button onClick={onDone}>I have kept the recovery codes</Button>
      </div>
    </div>
  )
}

export function RecoveryCodes({ codes }: { codes: string[] }) {
  return (
    <>
      <p className="mb-2">
        These recovery codes each let you sign in once without your phone. Keep them somewhere safe, apart from your phone. They are not shown again.
      </p>
      <CommandBlock text={codes.join("\n")} what="Recovery codes" />
    </>
  )
}

export function twoFactorDialog() {
  openModal((close) => (
    <ModalFrame title="Set up two-factor sign-in" onClose={close} footer={null}>
      <TwoFactorSteps onDone={close} onCancel={close} />
    </ModalFrame>
  ))
}

// Asks for the person's password, runs something with it, and may show what came back.
function PasswordAction(props: {
  title: string
  text: React.ReactNode
  button: string
  destructive?: boolean
  run: (pw: string) => Promise<string[] | void>
  done: string
  close: () => void
}) {
  const [pw, setPw] = React.useState("")
  const [codes, setCodes] = React.useState<string[] | null>(null)
  return (
    <ModalFrame
      title={props.title}
      onClose={props.close}
      footer={
        codes ? (
          <>
            <Grow />
            <Button onClick={props.close}>I have kept the recovery codes</Button>
          </>
        ) : (
          <>
            <Grow />
            <Button variant="outline" onClick={props.close}>
              Cancel
            </Button>
            <SubmitButton
              variant={props.destructive ? "destructive" : "default"}
              onRun={async () => {
                const r = await props.run(pw)
                toastOk(props.done)
                if (r && r.length) setCodes(r)
                else props.close()
              }}
            >
              {props.button}
            </SubmitButton>
          </>
        )
      }
    >
      {codes ? (
        <RecoveryCodes codes={codes} />
      ) : (
        <>
          <div className="mb-4">{props.text}</div>
          <FormRow label="Your password, to confirm" htmlFor="pa-pw">
            <PasswordInput id="pa-pw" autoFocus autoComplete="current-password" value={pw} onChange={setPw} />
          </FormRow>
        </>
      )}
    </ModalFrame>
  )
}

export function passwordAction(p: Omit<React.ComponentProps<typeof PasswordAction>, "close">) {
  openModal((close) => <PasswordAction {...p} close={close} />)
}
