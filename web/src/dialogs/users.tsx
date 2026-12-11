import * as React from "react"

import { FormRow, Meta, PasswordInput, Section } from "@/components/common"
import { Grow, ModalFrame, SubmitButton } from "@/components/modal-frame"
import { initialValues, SchemaForm, type Values } from "@/components/schema-form"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { SshKeyPanel } from "@/dialogs/target-panels"
import { api } from "@/lib/api"
import { confirmAsk, openModal } from "@/lib/modal"
import { toastOk } from "@/lib/notify"
import { refresh, useApp } from "@/lib/store"
import type { Login } from "@/lib/types"

function Confirm({ value, onChange, id = "me-pw" }: { value: string; onChange: (v: string) => void; id?: string }) {
  return (
    <FormRow label="Your own password, to confirm" htmlFor={id}>
      <PasswordInput id={id} autoComplete="current-password" value={value} onChange={onChange} />
    </FormRow>
  )
}

function AddUser({ close }: { close: () => void }) {
  const [u, setU] = React.useState("")
  const [p, setP] = React.useState("")
  const [p2, setP2] = React.useState("")
  const [c, setC] = React.useState("")
  return (
    <ModalFrame
      title="Add user"
      onClose={close}
      footer={
        <>
          <Grow />
          <Button variant="outline" onClick={close}>
            Cancel
          </Button>
          <SubmitButton
            onRun={async () => {
              if (p !== p2) throw new Error("The two passwords for the new user do not match")
              await api("POST", "/api/users", {
                username: u,
                password: p,
                confirm: c,
              })
              close()
              toastOk("User added")
            }}
          >
            Add user
          </SubmitButton>
        </>
      }
    >
      <FormRow label="Username" htmlFor="au-user" required>
        <Input id="au-user" autoFocus autoComplete="off" autoCapitalize="none" spellCheck={false} value={u} onChange={(e) => setU(e.target.value)} />
      </FormRow>
      <FormRow label="New user's password (minimum 12 characters)" htmlFor="au-pw" required>
        <PasswordInput id="au-pw" autoComplete="new-password" value={p} onChange={setP} />
      </FormRow>
      <FormRow label="Repeat the new user's password" htmlFor="au-pw2" required>
        <PasswordInput id="au-pw2" autoComplete="new-password" value={p2} onChange={setP2} />
      </FormRow>
      <Section>Confirm that it is you</Section>
      <Meta className="mb-3">
        Adding a user asks for the password of the account you are signed in with, so a signed-in browser alone cannot create accounts.
      </Meta>
      <Confirm value={c} onChange={setC} />
    </ModalFrame>
  )
}

export const addUserForm = () => openModal((close) => <AddUser close={close} />)

function ResetUser({ name, close }: { name: string; close: () => void }) {
  const [p, setP] = React.useState("")
  const [p2, setP2] = React.useState("")
  const [c, setC] = React.useState("")
  return (
    <ModalFrame
      title="Reset password"
      onClose={close}
      footer={
        <>
          <Grow />
          <Button variant="outline" onClick={close}>
            Cancel
          </Button>
          <SubmitButton
            onRun={async () => {
              if (p !== p2) throw new Error("The two new passwords do not match")
              await api("POST", "/api/users/" + encodeURIComponent(name) + "/password", { password: p, confirm: c })
              close()
              toastOk(name + " was signed out and must use the new password")
            }}
          >
            Reset password
          </SubmitButton>
        </>
      }
    >
      <FormRow label={"New password for " + name + " (minimum 12 characters)"} htmlFor="ru-pw" required>
        <PasswordInput id="ru-pw" autoComplete="new-password" value={p} onChange={setP} />
      </FormRow>
      <FormRow label="Repeat the new password" htmlFor="ru-pw2" required>
        <PasswordInput id="ru-pw2" autoComplete="new-password" value={p2} onChange={setP2} />
      </FormRow>
      <Meta className="mb-3">Resetting the password also turns off two-factor sign-in for {name}, so they can set it up again.</Meta>
      <Section>Confirm that it is you</Section>
      <Confirm value={c} onChange={setC} />
    </ModalFrame>
  )
}

export const resetUserForm = (name: string) => openModal((close) => <ResetUser name={name} close={close} />)

function DeleteUser({ name, close }: { name: string; close: () => void }) {
  const [c, setC] = React.useState("")
  return (
    <ModalFrame
      title={"Delete " + name + "?"}
      size="sm"
      onClose={close}
      footer={
        <>
          <Grow />
          <Button variant="outline" onClick={close}>
            Cancel
          </Button>
          <SubmitButton
            variant="destructive"
            onRun={async () => {
              await api("DELETE", "/api/users/" + encodeURIComponent(name), {
                confirm: c,
              })
              close()
              toastOk("User deleted")
            }}
          >
            Delete user
          </SubmitButton>
        </>
      }
    >
      <p className="mb-4">{name} will no longer be able to sign in.</p>
      <FormRow label="Your password, to confirm" htmlFor="du-pw">
        <PasswordInput id="du-pw" autoComplete="current-password" value={c} onChange={setC} />
      </FormRow>
    </ModalFrame>
  )
}

export const deleteUserForm = (name: string) => openModal((close) => <DeleteUser name={name} close={close} />)

// A new self-signed certificate for this page. Confirmed with the password because a reverse proxy
// that pins the old certificate stops working until it is told about the new one.
function RegenerateUICert({ close }: { close: () => void }) {
  const [c, setC] = React.useState("")
  return (
    <ModalFrame
      title="Regenerate the self-signed certificate?"
      onClose={close}
      footer={
        <>
          <Grow />
          <Button variant="outline" onClick={close}>
            Cancel
          </Button>
          <SubmitButton
            onRun={async () => {
              await api("POST", "/api/ui-cert/regenerate", { confirm: c })
              close()
              toastOk("New self-signed certificate created")
              await refresh()
            }}
          >
            Regenerate certificate
          </SubmitButton>
        </>
      }
    >
      <p className="mb-3">
        CertSmith creates a new key and a new self-signed certificate for this page, valid for five years and covering the names and addresses this server has
        now. It applies to new connections straight away, and nobody is signed out.
      </p>
      <p className="mb-4">
        Browsers ask again whether to trust the page. A reverse proxy that pins or trusts the current certificate must be given the new fingerprint, which is
        shown here afterwards.
      </p>
      <FormRow label="Your password, to confirm" htmlFor="rg-pw">
        <PasswordInput id="rg-pw" autoComplete="current-password" value={c} onChange={setC} />
      </FormRow>
    </ModalFrame>
  )
}

export const regenerateUICertForm = () => openModal((close) => <RegenerateUICert close={close} />)

// Add or edit a saved login.
function LoginForm({ l, close }: { l: Login | null; close: () => void }) {
  const app = useApp()!
  const isNew = !l
  const [name, setName] = React.useState(l?.name || "")
  const [values, setValues] = React.useState<Values>(() => initialValues(app.schema.login_fields, l?.config))
  const vref = React.useRef(values)
  const set = (k: string, v: string) => {
    vref.current = { ...vref.current, [k]: v }
    setValues(vref.current)
  }
  const users = isNew ? [] : app.db.targets.filter((t) => t.config.login === l!.id).map((t) => t.name)
  const hasKey = app.schema.login_fields.some((f) => f.key === "private_key")
  return (
    <ModalFrame
      title={isNew ? "Add server login" : "Edit server login"}
      onClose={close}
      footer={
        <>
          {!isNew ? (
            <SubmitButton
              variant="destructive"
              onRun={async () => {
                if (
                  !(await confirmAsk({
                    title: 'Delete the login "' + l!.name + '"?',
                    confirm: "Delete",
                    destructive: true,
                  }))
                )
                  return
                await api("DELETE", "/api/logins/" + l!.id)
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
              await api(isNew ? "POST" : "PUT", isNew ? "/api/logins" : "/api/logins/" + l!.id, { name, config: vref.current })
              close()
              toastOk("Saved")
            }}
          >
            Save
          </SubmitButton>
        </>
      }
    >
      <FormRow label="Name" htmlFor="lg-name" required>
        <Input id="lg-name" autoFocus value={name} onChange={(e) => setName(e.target.value)} />
      </FormRow>
      <SchemaForm
        fields={app.schema.login_fields}
        values={values}
        onChange={set}
        slots={
          hasKey
            ? {
                below: {
                  private_key: (
                    <SshKeyPanel
                      form={{
                        values: () => vref.current,
                        set,
                        certDomains: () => [],
                        id: "",
                        kind: "login",
                      }}
                    />
                  ),
                },
              }
            : undefined
        }
      />
      {users.length ? <Meta>Used by {users.join(", ")}.</Meta> : null}
    </ModalFrame>
  )
}

export const loginForm = (l: Login | null) => openModal((close) => <LoginForm l={l} close={close} />)
