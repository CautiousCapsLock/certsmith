import * as React from "react"
import { SearchIcon } from "lucide-react"
import { cn } from "cn"

import { PageHead } from "@/components/common"
import { Badge } from "@/components/ui/badge"
import { Card } from "@/components/ui/card"
import { InputGroup, InputGroupAddon, InputGroupInput } from "@/components/ui/input-group"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs"
import { fmt, matchesAll } from "@/lib/format"
import { useApp } from "@/lib/store"

// What each administrative action is called in the audit log.
export const AUDIT_LABELS: Record<string, string> = {
  signin: "Signed in",
  "signin.failed": "Failed sign-in",
  signout: "Signed out",
  "user.setup": "First user created",
  "user.create": "User created",
  "user.delete": "User deleted",
  "user.password_change": "Changed own password",
  "user.password_reset": "Reset a password",
  "user.two_factor_on": "Two-factor sign-in turned on",
  "user.two_factor_off": "Two-factor sign-in turned off",
  "user.two_factor_reset": "Two-factor sign-in reset",
  "user.recovery_codes": "New recovery codes made",
  "settings.require_two_factor": "Two-factor requirement changed",
  "settings.update": "Settings changed",
  "ui_cert.regenerate": "Web page certificate regenerated",
  "ui_cert.renew": "Web page certificate renewed automatically",
  "provider.create": "Provider added",
  "provider.update": "Provider changed",
  "provider.delete": "Provider deleted",
  "provider.dns_test": "DNS challenge tested",
  "provider.check_account": "CA account checked",
  "cert.create": "Certificate added",
  "cert.update": "Certificate changed",
  "cert.delete": "Certificate deleted",
  "cert.import": "Certificate imported",
  "cert.replace": "Imported certificate replaced",
  "cert.export": "Certificate and key downloaded",
  "cert.issue": "Issuance started",
  "cert.cancel": "Issuance stopped",
  "cert.persist_check": "Standing DNS record checked",
  "target.create": "Target added",
  "target.update": "Target changed",
  "target.delete": "Target deleted",
  "target.deploy": "Deployment started",
  "target.pause": "Automatic deployment paused",
  "target.resume": "Automatic deployment resumed",
  "target.ssh_key": "SSH key generated",
  "login.create": "Server login added",
  "login.update": "Server login changed",
  "login.delete": "Server login deleted",
  "endpoints.check": "Endpoints checked",
  "update.check": "Update check",
  "update.apply": "Update started",
  "signin.blocked": "Sign-in blocked",
  event: "Security event",
}

let keptTab = "certs"
let keptEventFilter = ""
let keptAuditFilter = ""

function FilterBox(props: { label: string; placeholder: string; value: string; onChange: (v: string) => void }) {
  return (
    <InputGroup className="mb-3 max-w-md">
      <InputGroupAddon>
        <SearchIcon />
      </InputGroupAddon>
      <InputGroupInput
        type="search"
        aria-label={props.label}
        placeholder={props.placeholder}
        spellCheck={false}
        autoComplete="off"
        value={props.value}
        onChange={(e) => props.onChange(e.target.value)}
      />
    </InputGroup>
  )
}

function EmptyRow({ cols, any }: { cols: number; any: boolean }) {
  return (
    <TableRow>
      <TableCell colSpan={cols} className="py-6 text-center text-muted-foreground">
        {any ? "Nothing matches that filter." : "Nothing recorded yet."}
      </TableCell>
    </TableRow>
  )
}

// Two lists, because they answer different questions: what CertSmith did with certificates, and who
// did what to CertSmith.
export function Events() {
  const app = useApp()!
  const [tab, setTab] = React.useState(keptTab)
  const [evf, setEvf] = React.useState(keptEventFilter)
  const [auf, setAuf] = React.useState(keptAuditFilter)
  React.useEffect(() => {
    keptTab = tab
    keptEventFilter = evf
    keptAuditFilter = auf
  }, [tab, evf, auf])
  const ev = app.db.events
  const au = app.db.audit
  const evRows = ev.filter((e) => matchesAll(evf, e.subject, e.message, e.level, fmt(e.time)))
  const auRows = au.filter((a) => matchesAll(auf, a.user, a.action, AUDIT_LABELS[a.action], a.subject, a.detail, a.ip))
  return (
    <div>
      <PageHead
        title="Events"
        sub={
          tab === "certs"
            ? "Certificate operations performed by CertSmith: issuing, renewal, deployment, endpoint checks and alerts. Newest first."
            : "Administrative activity: sign-ins, user changes, settings, providers, certificates and targets, with the user and source address. Newest first."
        }
      />
      <Tabs value={tab} onValueChange={(v) => setTab(String(v))} className="mb-4">
        <TabsList>
          <TabsTrigger value="certs">
            Certificate operations{" "}
            <Badge variant="idle" className="ml-1">
              {ev.length}
            </Badge>
          </TabsTrigger>
          <TabsTrigger value="audit">
            Admin audit log{" "}
            <Badge variant="idle" className="ml-1">
              {au.length}
            </Badge>
          </TabsTrigger>
        </TabsList>
      </Tabs>
      {tab === "certs" ? (
        <>
          <FilterBox label="Filter the certificate operations log" placeholder="Filter by subject or message…" value={evf} onChange={setEvf} />
          <Card className="gap-0 overflow-hidden py-0">
            <Table>
              <TableHeader>
                <TableRow className="bg-muted/40 hover:bg-muted/40">
                  <TableHead>Time</TableHead>
                  <TableHead>Subject</TableHead>
                  <TableHead>Message</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {evRows.length ? (
                  evRows.map((e, i) => (
                    <TableRow key={i}>
                      <TableCell className="text-muted-foreground">{fmt(e.time)}</TableCell>
                      <TableCell className="whitespace-normal">{e.subject}</TableCell>
                      <TableCell
                        className={cn("whitespace-normal", e.level === "error" ? "text-bad" : e.level === "warn" ? "text-warn" : "text-muted-foreground")}
                      >
                        {e.message}
                      </TableCell>
                    </TableRow>
                  ))
                ) : (
                  <EmptyRow cols={3} any={ev.length > 0} />
                )}
              </TableBody>
            </Table>
          </Card>
        </>
      ) : (
        <>
          <FilterBox label="Filter the audit log" placeholder="Filter by user, action or name…" value={auf} onChange={setAuf} />
          <Card className="gap-0 overflow-hidden py-0">
            <Table>
              <TableHeader>
                <TableRow className="bg-muted/40 hover:bg-muted/40">
                  {["Time", "User", "Action", "Subject", "Details", "From"].map((x) => (
                    <TableHead key={x}>{x}</TableHead>
                  ))}
                </TableRow>
              </TableHeader>
              <TableBody>
                {auRows.length ? (
                  auRows.map((a, i) => (
                    <TableRow key={i} className={a.action === "signin.failed" ? "bg-bad-soft/50" : ""}>
                      <TableCell className="text-muted-foreground">{fmt(a.time)}</TableCell>
                      <TableCell>{a.user || <span className="text-muted-foreground">-</span>}</TableCell>
                      <TableCell>{AUDIT_LABELS[a.action] || a.action}</TableCell>
                      <TableCell className="whitespace-normal">{a.subject || ""}</TableCell>
                      <TableCell className="whitespace-normal text-muted-foreground">{a.detail || ""}</TableCell>
                      <TableCell className="font-mono text-[12px] text-muted-foreground">{a.ip || ""}</TableCell>
                    </TableRow>
                  ))
                ) : (
                  <EmptyRow cols={6} any={au.length > 0} />
                )}
              </TableBody>
            </Table>
          </Card>
        </>
      )}
    </div>
  )
}
