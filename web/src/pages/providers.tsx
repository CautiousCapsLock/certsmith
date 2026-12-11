import * as React from "react"

import { Meta, PageHead, Tip } from "@/components/common"
import { Button } from "@/components/ui/button"
import { Card } from "@/components/ui/card"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { importedEditForm, importForm } from "@/dialogs/cert"
import { providerForm } from "@/dialogs/provider"
import { caLabel, dnsLabel, isEAB } from "@/lib/domain"
import { fmt } from "@/lib/format"
import { useApp } from "@/lib/store"
import { SetupGuide } from "@/pages/overview"

function ListTable({ head, children }: { head: string[]; children: React.ReactNode }) {
  return (
    <Card className="gap-0 overflow-hidden py-0">
      <Table>
        <TableHeader>
          <TableRow className="bg-muted/40 hover:bg-muted/40">
            {head.map((x) => (
              <TableHead key={x}>{x}</TableHead>
            ))}
            <TableHead />
          </TableRow>
        </TableHeader>
        <TableBody>{children}</TableBody>
      </Table>
    </Card>
  )
}

function Part({ title, intro, children }: { title: string; intro: string; children: React.ReactNode }) {
  return (
    <section className="mb-7">
      <h2 className="text-[15px] font-semibold">{title}</h2>
      <Meta className="mt-0.5 mb-3 max-w-3xl">{intro}</Meta>
      {children}
    </section>
  )
}

function None({ children }: { children: React.ReactNode }) {
  return <Card className="items-center px-4 py-7 text-center text-muted-foreground">{children}</Card>
}

export function Providers() {
  const app = useApp()!
  const ps = app.db.dns_providers
  const le = ps.filter((p) => !isEAB(p))
  const eab = ps.filter(isEAB)
  const imported = app.db.certificates.filter((c) => c.source === "import")
  const usedBy = (id: string) =>
    app.db.certificates
      .filter((c) => c.dns_id === id)
      .map((c) => c.name)
      .join(", ") || "-"
  // the row buttons sit against the right-hand edge, in an "act" cell
  const edit = (p: (typeof ps)[number]) => (
    <TableCell className="act text-right">
      <Button size="sm" variant="ghost" onClick={() => providerForm(p)}>
        Edit
      </Button>
    </TableCell>
  )
  return (
    <div>
      <PageHead
        title="Certificate providers"
        sub="A provider defines the certificate authority that issues certificates and the DNS credentials used to validate domain ownership. Each certificate is assigned one provider. Certificates issued elsewhere are imported here too."
        actions={<Button onClick={() => providerForm(null)}>Add provider</Button>}
      />
      <SetupGuide app={app} />
      <Part
        title="Let's Encrypt"
        intro="Certificates from Let's Encrypt, using the directory selected under Settings. Each provider holds the DNS credentials used for domain validation."
      >
        {le.length ? (
          <ListTable head={["Name", "DNS provider", "Used by"]}>
            {le.map((p) => (
              <TableRow key={p.id}>
                <TableCell className="font-medium">{p.name}</TableCell>
                <TableCell>{dnsLabel(app.schema, p)}</TableCell>
                <TableCell className="whitespace-normal">{usedBy(p.id)}</TableCell>
                {edit(p)}
              </TableRow>
            ))}
          </ListTable>
        ) : (
          <None>No Let's Encrypt providers configured.</None>
        )}
      </Part>
      <Part
        title="EAB providers"
        intro="Certificate authorities that use External Account Binding (EAB), such as ZeroSSL, Sectigo and Google Trust Services. Each provider holds the CA directory, its EAB key and, where required, DNS credentials."
      >
        {eab.length ? (
          <ListTable head={["Name", "Certificate authority", "DNS provider", "Used by"]}>
            {eab.map((p) => (
              <TableRow key={p.id}>
                <TableCell className="font-medium">{p.name}</TableCell>
                <TableCell>{caLabel(app.schema, p)}</TableCell>
                <TableCell>{dnsLabel(app.schema, p)}</TableCell>
                <TableCell className="whitespace-normal">{usedBy(p.id)}</TableCell>
                {edit(p)}
              </TableRow>
            ))}
          </ListTable>
        ) : (
          <None>No EAB providers configured. Select Add provider, then Another CA (External Account Binding), to add one.</None>
        )}
      </Part>
      <Part
        title="Imported certificates"
        intro="Certificates that were issued outside CertSmith and uploaded as files. CertSmith deploys and monitors them but cannot renew them: upload the new certificate with Replace when it arrives."
      >
        {imported.length ? (
          <ListTable head={["Name", "Issued by", "Names", "Expires"]}>
            {imported.map((c) => (
              <TableRow key={c.id}>
                <TableCell className="font-medium">{c.name}</TableCell>
                <TableCell className="whitespace-normal">{c.issuer || "unknown"}</TableCell>
                <TableCell className="whitespace-normal">{(c.domains || []).join(", ")}</TableCell>
                <TableCell>{fmt(c.not_after)}</TableCell>
                <TableCell className="act text-right whitespace-nowrap">
                  <Tip text="Upload the new certificate; targets that were deployed to receive it">
                    <Button size="sm" variant="outline" onClick={() => importForm(c)}>
                      Replace
                    </Button>
                  </Tip>{" "}
                  <Button size="sm" variant="ghost" onClick={() => importedEditForm(c)}>
                    Edit
                  </Button>
                </TableCell>
              </TableRow>
            ))}
          </ListTable>
        ) : (
          <None>No imported certificates. Select Add provider, then Import an existing certificate, to upload one.</None>
        )}
      </Part>
    </div>
  )
}
