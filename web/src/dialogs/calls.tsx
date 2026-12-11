import * as React from "react"

import { Chip, ErrText, Meta } from "@/components/common"
import { Grow, ModalFrame } from "@/components/modal-frame"
import { Button } from "@/components/ui/button"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { api, errorText } from "@/lib/api"
import { callFailed, descOf } from "@/lib/domain"
import { stamp } from "@/lib/format"
import { openModal } from "@/lib/modal"
import { useApp } from "@/lib/store"
import type { Call } from "@/lib/types"

const opName: Record<string, string> = {
  test: "Connection test",
  deploy: "Deployment",
}

function StatusChip({ c }: { c: Call }) {
  if (c.proto === "ssh") return callFailed(c) ? <Chip tone="bad">{c.exit! > 0 ? "exit " + c.exit : "no reply"}</Chip> : <Chip tone="ok">ok</Chip>
  return !callFailed(c) ? <Chip tone="ok">{String(c.status)}</Chip> : <Chip tone="bad">{c.status ? String(c.status) : "no reply"}</Chip>
}

// The API calls page for one target: what was really sent to the device (newest first), and the
// plugin's own account of what each call is for. Bodies, tokens and keys are never recorded.
// `pending` is the calls of a connection test on a target that is not saved yet.
function CallsDialog({ t, pending, close }: { t: { id: string; kind: string; name: string }; pending?: Call[]; close: () => void }) {
  const app = useApp()!
  const desc = descOf(app.schema, t.kind) || { label: t.kind, calls: [] }
  const [calls, setCalls] = React.useState<Call[] | null>(t.id ? null : pending || [])
  const [err, setErr] = React.useState("")
  React.useEffect(() => {
    if (!t.id) return
    api<{ calls: Call[] }>("GET", "/api/targets/" + t.id + "/calls")
      .then((r) => setCalls(r.calls.concat(pending || []).sort((a, b) => new Date(a.time).getTime() - new Date(b.time).getTime())))
      .catch((e) => setErr(errorText(e)))
  }, [t.id, pending])
  const docs = desc.calls || []
  const docTable = (op: string) => {
    const rows = docs.filter((d) => d.op === op)
    if (!rows.length) return null
    return (
      <div className="mb-4">
        <h4 className="mb-1.5 font-semibold">{opName[op]}</h4>
        <div className="overflow-hidden rounded-lg border">
          <Table>
            <TableBody>
              {rows.map((d, i) => (
                <TableRow key={i}>
                  <TableCell className="align-top font-mono text-[12px]">{d.method + " " + d.path}</TableCell>
                  <TableCell className="whitespace-normal">
                    {d.purpose}
                    {d.when ? <Meta>Sent when: {d.when}</Meta> : null}
                  </TableCell>
                  <TableCell className="align-top">{d.changes ? <Chip tone="warn">changes the device</Chip> : <Chip>read only</Chip>}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      </div>
    )
  }
  return (
    <ModalFrame
      title={"API calls" + (t.name ? ": " + t.name : "")}
      size="xl"
      onClose={close}
      footer={
        <>
          <Grow />
          <Button variant="outline" onClick={close}>
            Close
          </Button>
        </>
      }
    >
      <Meta className="mb-4">
        Everything CertSmith sends to this device is listed here with the answer it got. Certificates, private keys, tokens and request bodies are never
        recorded; query values that look like credentials are hidden.
      </Meta>
      <h3 className="mb-2 text-[15px] font-semibold">What was sent</h3>
      {err ? (
        <ErrText>{err}</ErrText>
      ) : calls === null ? (
        <Meta>Loading…</Meta>
      ) : !calls.length ? (
        <Meta>Nothing has been sent to this device yet. Run a connection test or a deployment and its requests appear here.</Meta>
      ) : (
        <div className="mb-6 max-h-[45vh] overflow-auto rounded-lg border">
          <Table>
            <TableHeader>
              <TableRow className="bg-muted/40 hover:bg-muted/40">
                {["When", "For", "Request", "Answer", ""].map((x) => (
                  <TableHead key={x}>{x}</TableHead>
                ))}
              </TableRow>
            </TableHeader>
            <TableBody>
              {calls
                .slice()
                .reverse()
                .map((c, i) => (
                  <TableRow key={i} className={callFailed(c) ? "bg-bad-soft/40" : ""}>
                    <TableCell className="align-top">{stamp(c.time)}</TableCell>
                    <TableCell className="align-top">
                      <Chip>{opName[c.op] || c.op}</Chip>
                    </TableCell>
                    <TableCell className="align-top whitespace-normal">
                      <span className="font-mono text-[12px]">{c.method + " " + c.path}</span>
                      {c.detail ? <Meta className="font-mono">{c.detail}</Meta> : null}
                      <Meta>{c.host}</Meta>
                    </TableCell>
                    <TableCell className="align-top whitespace-normal">
                      <StatusChip c={c} />
                      {c.answer ? callFailed(c) ? <ErrText>{c.answer}</ErrText> : <Meta>{c.answer}</Meta> : null}
                      {c.error ? <ErrText>{c.error}</ErrText> : null}
                    </TableCell>
                    <TableCell className="align-top text-muted-foreground">{c.ms} ms</TableCell>
                  </TableRow>
                ))}
            </TableBody>
          </Table>
        </div>
      )}
      <h3 className="mt-4 mb-1 text-[15px] font-semibold">What {desc.label} sends</h3>
      <Meta className="mb-3">Descriptions of every call this plugin can make. A call only happens when its condition applies.</Meta>
      {docTable("test")}
      {docTable("deploy")}
      <Meta>
        Separately, CertSmith opens a plain TLS connection to the addresses it checks and reads the certificate being served. That is not an API call and sends
        nothing.
      </Meta>
    </ModalFrame>
  )
}

export function callsDialog(t: { id: string; kind: string; name: string }, pending?: Call[]) {
  openModal((close) => <CallsDialog t={t} pending={pending} close={close} />, {
    noRefresh: true,
  })
}
