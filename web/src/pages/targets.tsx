import * as React from "react"
import { ArrowDownIcon, ArrowUpIcon, SearchIcon } from "lucide-react"
import { cn } from "cn"

import { Meta, PageHead } from "@/components/common"
import { CallsButton, CallsPanel, EditTargetButton, RedeployButton, TargetStatus, targetStatusText } from "@/components/target-bits"
import { Button } from "@/components/ui/button"
import { Card } from "@/components/ui/card"
import { InputGroup, InputGroupAddon, InputGroupInput } from "@/components/ui/input-group"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { targetForm } from "@/dialogs/target"
import { kindLabel, targetAddress, usesAPI } from "@/lib/domain"
import { byId, matchesAll } from "@/lib/format"
import { useApp } from "@/lib/store"
import { SetupGuide } from "@/pages/overview"

type Key = "name" | "addr" | "type" | "cert" | "status"

// kept while the person moves between pages
let keptFilter = ""
let keptSort: { key: Key; dir: 1 | -1 } = { key: "name", dir: 1 }

export function Targets() {
  const app = useApp()!
  const [filter, setFilter] = React.useState(keptFilter)
  const [sort, setSort] = React.useState(keptSort)
  React.useEffect(() => {
    keptFilter = filter
    keptSort = sort
  }, [filter, sort])

  const rows = app.db.targets.map((t) => {
    const c = byId(app.db.certificates, t.cert_id)
    return {
      t,
      c,
      name: t.name,
      addr: targetAddress(app.schema, t),
      type: kindLabel(app.schema, t.kind),
      cert: c ? c.name : "",
      status: targetStatusText(app, t, c),
    }
  })
  const shown = rows
    .filter((r) => matchesAll(filter, r.name, r.addr, r.type, r.cert, r.status))
    .sort(
      (a, b) =>
        String(a[sort.key]).localeCompare(String(b[sort.key]), undefined, {
          numeric: true,
          sensitivity: "base",
        }) * sort.dir,
    )
  const heads: [Key, string][] = [
    ["name", "Name"],
    ["addr", "Address"],
    ["type", "Type"],
    ["cert", "Certificate"],
    ["status", "Status"],
  ]

  return (
    <div>
      <PageHead
        title="Targets"
        sub="Devices and services that receive certificates. Each target is updated automatically when its certificate is issued or renewed."
        actions={<Button onClick={() => targetForm(null)}>Add target</Button>}
      />
      <SetupGuide app={app} />
      {!rows.length ? (
        <Card className="items-center py-10 text-muted-foreground">No targets yet.</Card>
      ) : (
        <>
          <div className="mb-3 flex flex-wrap items-center gap-3">
            <InputGroup className="max-w-md">
              <InputGroupAddon>
                <SearchIcon />
              </InputGroupAddon>
              <InputGroupInput
                type="search"
                placeholder="Filter by name, IP or domain, type or status…"
                aria-label="Filter targets"
                spellCheck={false}
                autoComplete="off"
                value={filter}
                onChange={(e) => setFilter(e.target.value)}
              />
            </InputGroup>
            <Meta>{shown.length === rows.length ? rows.length + (rows.length === 1 ? " target" : " targets") : shown.length + " of " + rows.length}</Meta>
          </div>
          <Card className="gap-0 overflow-hidden py-0">
            <Table>
              <TableHeader>
                <TableRow className="bg-muted/40 hover:bg-muted/40">
                  {heads.map(([key, label]) => (
                    <TableHead key={key} aria-sort={sort.key === key ? (sort.dir > 0 ? "ascending" : "descending") : undefined}>
                      <button
                        type="button"
                        title={"Sort by " + label.toLowerCase()}
                        className={cn("inline-flex items-center gap-1 hover:text-foreground", sort.key === key ? "text-foreground" : "text-muted-foreground")}
                        onClick={() =>
                          setSort({
                            key,
                            dir: sort.key === key ? (-sort.dir as 1 | -1) : 1,
                          })
                        }
                      >
                        {label}
                        {sort.key === key ? sort.dir > 0 ? <ArrowUpIcon className="size-3" /> : <ArrowDownIcon className="size-3" /> : null}
                      </button>
                    </TableHead>
                  ))}
                  <TableHead />
                </TableRow>
              </TableHeader>
              <TableBody>
                {shown.length ? (
                  shown.map((r) => (
                    <React.Fragment key={r.t.id}>
                      <TableRow className={usesAPI(app.schema, r.t.kind) ? "border-b-0" : ""}>
                        <TableCell className="font-medium">{r.name}</TableCell>
                        <TableCell className="break-host max-w-72 font-mono text-[12.5px] whitespace-normal">{r.addr || "-"}</TableCell>
                        <TableCell className="max-w-56 whitespace-normal">{r.type}</TableCell>
                        <TableCell className="break-host max-w-48 whitespace-normal">{r.cert || "-"}</TableCell>
                        <TableCell>
                          <TargetStatus app={app} t={r.t} c={r.c} />
                        </TableCell>
                        <TableCell className="text-right whitespace-nowrap">
                          <RedeployButton app={app} t={r.t} />
                          <CallsButton t={r.t} />
                          <EditTargetButton t={r.t} />
                        </TableCell>
                      </TableRow>
                      {usesAPI(app.schema, r.t.kind) ? (
                        <TableRow className="hover:bg-transparent">
                          <TableCell colSpan={6} className="pt-0 whitespace-normal">
                            <CallsPanel t={r.t} />
                          </TableCell>
                        </TableRow>
                      ) : null}
                    </React.Fragment>
                  ))
                ) : (
                  <TableRow>
                    <TableCell colSpan={6} className="py-6 text-center text-muted-foreground">
                      No target matches "{filter}"
                    </TableCell>
                  </TableRow>
                )}
              </TableBody>
            </Table>
          </Card>
        </>
      )}
    </div>
  )
}
