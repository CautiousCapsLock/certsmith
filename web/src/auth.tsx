import * as React from "react"

import { FormRow, Meta, PasswordInput } from "@/components/common"
import { Button } from "@/components/ui/button"
import { Card, CardContent } from "@/components/ui/card"
import { Input } from "@/components/ui/input"
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select"
import { Spinner } from "@/components/ui/spinner"
import { TwoFactorSteps } from "@/components/two-factor"
import { api, errorText } from "@/lib/api"

function AuthCard({ children }: { children: React.ReactNode }) {
  return (
    <div className="flex min-h-svh items-start justify-center px-4 pt-[12vh]">
      <Card className="w-full max-w-sm">
        <CardContent className="px-6 py-2">
          <div className="mb-1 flex items-center justify-center gap-2.5">
            <img src="favicon.svg" alt="" width={30} height={30} className="rounded-[7px]" />
            <h1 className="text-xl font-semibold">CertSmith</h1>
          </div>
          {children}
        </CardContent>
      </Card>
    </div>
  )
}

function FormError({ msg }: { msg: string }) {
  return (
    <div role="alert" className="mt-1 mb-2 min-h-5 text-[13px] text-bad">
      {msg}
    </div>
  )
}

export function Login({ onDone }: { onDone: () => void }) {
  const [user, setUser] = React.useState("")
  const [pw, setPw] = React.useState("")
  const [code, setCode] = React.useState("")
  const [needCode, setNeedCode] = React.useState(false)
  const [msg, setMsg] = React.useState("")
  const [busy, setBusy] = React.useState(false)
  return (
    <AuthCard>
      <p className="mb-5 text-center text-muted-foreground">Sign in to continue.</p>
      <form
        onSubmit={async (e) => {
          e.preventDefault()
          setMsg("")
          setBusy(true)
          try {
            await api("POST", "/api/login", needCode ? { username: user, password: pw, code } : { username: user, password: pw })
            setPw("")
            onDone()
          } catch (err) {
            // eslint-disable-next-line @typescript-eslint/no-explicit-any
            const d = (err as any).data
            if (d && d.two_factor && !needCode) setNeedCode(true)
            else setMsg(errorText(err))
          } finally {
            setBusy(false)
          }
        }}
      >
        <FormRow label="Username" htmlFor="login-user">
          <Input
            id="login-user"
            autoFocus
            autoComplete="username"
            autoCapitalize="none"
            spellCheck={false}
            value={user}
            onChange={(e) => setUser(e.target.value)}
            disabled={needCode}
          />
        </FormRow>
        <FormRow label="Password" htmlFor="login-pw">
          <PasswordInput id="login-pw" autoComplete="current-password" value={pw} onChange={setPw} disabled={needCode} />
        </FormRow>
        {needCode ? (
          <FormRow
            label="Code from your authenticator app"
            htmlFor="login-code"
            help="The six digits your authenticator app shows for CertSmith, or one of your recovery codes."
          >
            <Input
              id="login-code"
              autoFocus
              inputMode="numeric"
              autoComplete="one-time-code"
              spellCheck={false}
              value={code}
              onChange={(e) => setCode(e.target.value)}
            />
          </FormRow>
        ) : null}
        <FormError msg={msg} />
        <Button type="submit" size="lg" className="w-full" disabled={busy}>
          {busy ? <Spinner /> : null}
          Sign in
        </Button>
      </form>
    </AuthCard>
  )
}

// First-run wizard. Step 1 creates the first user; step 2 collects the one setting issuance cannot
// work without, the ACME account email.
function Steps({ n }: { n: number }) {
  return (
    <div className="mb-3 flex items-center justify-center gap-2">
      {[1, 2].map((i) => (
        <span
          key={i}
          className={
            "flex size-6 items-center justify-center rounded-full text-xs font-semibold " +
            (i === n ? "bg-primary text-primary-foreground" : i < n ? "bg-ok-soft text-ok" : "bg-muted text-muted-foreground")
          }
        >
          {i}
        </span>
      ))}
      <Meta>{n === 1 ? "Create your account" : "Certificate authority"}</Meta>
    </div>
  )
}

export function Wizard({ onDone }: { onDone: () => void }) {
  const [step, setStep] = React.useState(1)
  const [user, setUser] = React.useState("")
  const [pw, setPw] = React.useState("")
  const [pw2, setPw2] = React.useState("")
  const [email, setEmail] = React.useState("")
  const [mode, setMode] = React.useState("production")
  const [msg, setMsg] = React.useState("")
  const [busy, setBusy] = React.useState(false)

  if (step === 1) {
    return (
      <AuthCard>
        <Steps n={1} />
        <p className="mb-5 text-center text-muted-foreground">Create the first administrator account. Further users can be added later under Settings.</p>
        <form
          onSubmit={async (e) => {
            e.preventDefault()
            setMsg("")
            if (!/^[a-zA-Z0-9][a-zA-Z0-9._-]{1,31}$/.test(user.trim())) return setMsg("Username: 2-32 letters, digits, dot, dash or underscore.")
            if (pw.length < 12) return setMsg("Use at least 12 characters for the password.")
            if (pw !== pw2) return setMsg("The two passwords do not match.")
            setBusy(true)
            try {
              await api("POST", "/api/setup", {
                username: user.trim(),
                password: pw,
              })
              setPw("")
              setPw2("")
              setStep(2)
            } catch (err) {
              setMsg(errorText(err))
            } finally {
              setBusy(false)
            }
          }}
        >
          <FormRow label="Username" htmlFor="wz-user">
            <Input
              id="wz-user"
              autoFocus
              autoComplete="username"
              autoCapitalize="none"
              spellCheck={false}
              placeholder="e.g. admin"
              value={user}
              onChange={(e) => setUser(e.target.value)}
            />
          </FormRow>
          <FormRow label="Password (12+ characters)" htmlFor="wz-pw">
            <PasswordInput id="wz-pw" autoComplete="new-password" value={pw} onChange={setPw} />
          </FormRow>
          <FormRow label="Confirm password" htmlFor="wz-pw2">
            <PasswordInput id="wz-pw2" autoComplete="new-password" value={pw2} onChange={setPw2} />
          </FormRow>
          <FormError msg={msg} />
          <Button type="submit" size="lg" className="w-full" disabled={busy}>
            {busy ? <Spinner /> : null}
            Continue
          </Button>
          <Meta className="mt-4">
            This screen works once. Until you finish it, anyone who can reach this page could create the first user, so complete it now.
          </Meta>
        </form>
      </AuthCard>
    )
  }
  return (
    <AuthCard>
      <Steps n={2} />
      <p className="mb-5 text-center text-muted-foreground">
        Enter the contact email address for the Let's Encrypt account. Certificates are requested from Let's Encrypt.
      </p>
      <form
        onSubmit={async (e) => {
          e.preventDefault()
          setMsg("")
          if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email.trim())) return setMsg("Enter a valid email address.")
          setBusy(true)
          try {
            const cur = (await api("GET", "/api/state")).db.settings
            cur.acme_email = email.trim()
            cur.acme_directory = mode
            await api("PUT", "/api/settings", cur)
            onDone()
          } catch (err) {
            setMsg(errorText(err))
            setBusy(false)
          }
        }}
      >
        <FormRow label="Email address" htmlFor="wz-email" help="Let's Encrypt uses it for expiry warnings if renewals ever stop working.">
          <Input
            id="wz-email"
            type="email"
            autoFocus
            autoComplete="email"
            placeholder="you@example.com"
            spellCheck={false}
            value={email}
            onChange={(e) => setEmail(e.target.value)}
          />
        </FormRow>
        <FormRow
          label="Start with"
          htmlFor="wz-mode"
          help="Real certificates are trusted by browsers. Choose test certificates only to practise: they are not trusted, and you can switch to real ones later in Settings (existing certificates are reissued automatically)."
        >
          <NativeSelect id="wz-mode" className="w-full" value={mode} onChange={(e) => setMode(e.target.value)}>
            <NativeSelectOption value="production">Real certificates (production)</NativeSelectOption>
            <NativeSelectOption value="staging">Test certificates (staging, not trusted by browsers)</NativeSelectOption>
          </NativeSelect>
        </FormRow>
        <FormError msg={msg} />
        <Button type="submit" size="lg" className="w-full" disabled={busy}>
          {busy ? <Spinner /> : null}
          Finish setup
        </Button>
        <Meta className="mt-4 text-center">
          <a
            href="#"
            onClick={(e) => {
              e.preventDefault()
              onDone()
            }}
          >
            Skip for now
          </a>{" "}
          (you will be reminded until it is set)
        </Meta>
      </form>
    </AuthCard>
  )
}

// Shown after signing in when every user must use two-factor sign-in and this one has not set it up.
export function Enrol({ onDone, onSignOut }: { onDone: () => void; onSignOut: () => void }) {
  return (
    <div className="flex min-h-svh items-start justify-center px-4 pt-[8vh]">
      <Card className="w-full max-w-md">
        <CardContent className="px-6 py-2">
          <div className="mb-1 flex items-center justify-center gap-2.5">
            <img src="favicon.svg" alt="" width={30} height={30} className="rounded-[7px]" />
            <h1 className="text-xl font-semibold">Set up two-factor sign-in</h1>
          </div>
          <p className="mb-4 text-center text-muted-foreground">
            Every CertSmith user must sign in with a code from an authenticator app as well as their password. Set yours up to continue.
          </p>
          <TwoFactorSteps onDone={onDone} onCancel={onSignOut} cancelLabel="Sign out" />
        </CardContent>
      </Card>
    </div>
  )
}
