import * as React from "react"

import { Meta } from "@/components/common"
import { Button } from "@/components/ui/button"
import { AlertDialog, AlertDialogContent, AlertDialogFooter, AlertDialogHeader, AlertDialogTitle } from "@/components/ui/alert-dialog"
import { colonHex, fmt } from "@/lib/format"
import { openModal } from "@/lib/modal"

export interface Untrusted {
  kind?: string
  endpoint: string
  subject: string
  issuer?: string
  not_after?: string
  expired?: boolean
  names?: string[]
  fingerprint: string
  display?: string
  self_signed?: boolean
}

function KV({ rows }: { rows: [string, React.ReactNode][] }) {
  return (
    <table className="my-3 w-full text-[13px]">
      <tbody>
        {rows.map(([k, v]) => (
          <tr key={k} className="border-b last:border-0">
            <th className="py-1.5 pr-3 text-left align-top font-medium whitespace-nowrap text-muted-foreground">{k}</th>
            <td className="py-1.5 break-all">{v}</td>
          </tr>
        ))}
      </tbody>
    </table>
  )
}

function ask(title: string, body: React.ReactNode, yes: string): Promise<boolean> {
  return new Promise((resolve) => {
    let done = false
    openModal(
      (close) => {
        const finish = (ok: boolean) => {
          if (done) return
          done = true
          close()
          resolve(ok)
        }
        return (
          <AlertDialog open onOpenChange={(o) => !o && finish(false)}>
            <AlertDialogContent className="sm:max-w-lg">
              <AlertDialogHeader>
                <AlertDialogTitle>{title}</AlertDialogTitle>
              </AlertDialogHeader>
              <div className="text-[13.5px]">{body}</div>
              <AlertDialogFooter>
                <Button variant="outline" onClick={() => finish(false)}>
                  Cancel
                </Button>
                <Button onClick={() => finish(true)}>{yes}</Button>
              </AlertDialogFooter>
            </AlertDialogContent>
          </AlertDialog>
        )
      },
      { noRefresh: true },
    )
  })
}

// Asks whether to trust the certificate a device presented. Resolves true when confirmed.
export function confirmTrust(info: Untrusted, previousPin: string): Promise<boolean> {
  if (info.kind === "ssh") return confirmHostKey(info, previousPin)
  const prev = (previousPin || "").replace(/[:\s]/g, "").toLowerCase()
  const changed = !!prev && prev !== info.fingerprint
  return ask(
    changed ? "This device is presenting a different certificate" : "Trust this device's certificate?",
    <>
      <p>
        {info.self_signed
          ? "The device uses a self-signed certificate, which is normal for a new appliance that has no real certificate yet."
          : "The device presented a certificate that is not signed by an authority this server trusts, or that does not match the address used."}
      </p>
      {changed ? (
        <p className="mt-2 text-bad">It is not the certificate you trusted before. Only continue if you replaced the certificate on the device.</p>
      ) : null}
      <KV
        rows={[
          ["Address", info.endpoint],
          ["Subject", info.subject],
          ["Issued by", info.issuer || ""],
          ["Valid until", fmt(info.not_after) + (info.expired ? " (expired)" : "")],
          ...(info.names?.length ? ([["Names", info.names.join(", ")]] as [string, React.ReactNode][]) : []),
          ["SHA-256", <span className="font-mono text-[12px]">{colonHex(info.fingerprint)}</span>],
        ]}
      />
      <Meta>
        Compare the fingerprint with the one on the device if you can. CertSmith remembers exactly this certificate. Once a normally trusted certificate is
        installed, that works too.
      </Meta>
    </>,
    "Trust this certificate",
  )
}

// The same for the host key of an SSH server: there is no name or issuer to judge by, only the key itself.
export function confirmHostKey(info: Untrusted, previousPin: string): Promise<boolean> {
  const changed = !!(previousPin || "").trim()
  return ask(
    changed ? "This server is presenting a different host key" : "Trust this server's SSH host key?",
    <>
      {changed ? (
        <p className="text-bad">It is not the key you trusted before. Only continue if the server was reinstalled or its host keys were replaced.</p>
      ) : (
        <p>The host key proves that this is the server you mean. Compare it with the one on the server before trusting it.</p>
      )}
      <KV
        rows={[
          ["Address", info.endpoint],
          ["Key type", info.subject],
          ["Fingerprint", <span className="font-mono text-[12px]">{info.display}</span>],
        ]}
      />
      <Meta className="mb-1">On the server, this prints the fingerprints of its host keys; one of them must be the one above:</Meta>
      <pre className="rounded-lg border bg-muted/50 p-2.5 font-mono text-[12px] whitespace-pre-wrap">
        for k in /etc/ssh/ssh_host_*_key.pub; do ssh-keygen -lf $k; done
      </pre>
    </>,
    "Trust this key",
  )
}
