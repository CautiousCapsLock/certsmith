import * as React from "react"

import { CommandBlock, Meta } from "@/components/common"
import { Grow, ModalFrame, SubmitButton } from "@/components/modal-frame"
import { Button } from "@/components/ui/button"
import { FormRow, PasswordInput } from "@/components/common"
import { api } from "@/lib/api"
import { fmtDate, plainVersion, zero } from "@/lib/format"
import { openModal } from "@/lib/modal"
import type { UpdateInfo } from "@/lib/types"

// Release notes are a small piece of Markdown: ## headings, - bullets, **bold**, `code`,
// [text](https://...) links, fenced code and paragraphs. They are drawn as text, never as HTML, and
// only https links are made.
function inline(text: string): React.ReactNode[] {
  const out: React.ReactNode[] = []
  const re = /(\*\*[^*]+\*\*|`[^`]+`|\[[^\]]+\]\(https:\/\/[^\s)"'<>]+\))/g
  let last = 0
  let m: RegExpExecArray | null
  let k = 0
  while ((m = re.exec(text))) {
    if (m.index > last) out.push(text.slice(last, m.index))
    const tok = m[0]
    if (tok.startsWith("**")) out.push(<strong key={k++}>{tok.slice(2, -2)}</strong>)
    else if (tok.startsWith("`")) out.push(<code key={k++}>{tok.slice(1, -1)}</code>)
    else {
      const l = /^\[([^\]]+)\]\((https:\/\/[^)]+)\)$/.exec(tok)!
      out.push(
        <a key={k++} href={l[2]} target="_blank" rel="noopener">
          {l[1]}
        </a>,
      )
    }
    last = m.index + tok.length
  }
  if (last < text.length) out.push(text.slice(last))
  return out
}

export function NotesView({ md }: { md: string }) {
  type Block = { t: "h"; level: number; text: string } | { t: "p"; text: string } | { t: "ul"; items: string[] } | { t: "code"; text: string }
  const blocks: Block[] = []
  let list: string[] | null = null
  let para: string[] = []
  let code: string[] | null = null
  const flushPara = () => {
    if (para.length) blocks.push({ t: "p", text: para.join(" ") })
    para = []
  }
  const flushList = () => {
    list = null
  }
  for (const raw of String(md || "")
    .replace(/\r/g, "")
    .split("\n")) {
    if (code) {
      if (/^```/.test(raw)) {
        blocks.push({ t: "code", text: code.join("\n") })
        code = null
      } else code.push(raw)
      continue
    }
    const line = raw.trimEnd()
    let m: RegExpExecArray | null
    if (/^```/.test(line)) {
      flushPara()
      flushList()
      code = []
      continue
    }
    if ((m = /^(#{1,6})\s+(.*)$/.exec(line))) {
      flushPara()
      flushList()
      blocks.push({ t: "h", level: m[1].length, text: m[2] })
      continue
    }
    if ((m = /^\s*[-*]\s+(.*)$/.exec(line))) {
      flushPara()
      if (!list) {
        list = []
        blocks.push({ t: "ul", items: list })
      }
      list.push(m[1])
      continue
    }
    if (line.trim() === "") {
      flushPara()
      flushList()
      continue
    }
    if (list && /^\s+\S/.test(line)) {
      // a wrapped bullet continues the one above
      const l: string[] = list
      l[l.length - 1] += " " + line.trim()
      continue
    }
    flushList()
    para.push(line.trim())
  }
  if (code) blocks.push({ t: "code", text: (code as string[]).join("\n") })
  flushPara()
  return (
    <div className="grid gap-2 text-[13.5px] leading-relaxed">
      {blocks.map((b, i) =>
        b.t === "h" ? (
          b.level <= 2 ? (
            <h3 key={i} className="mt-2 font-semibold">
              {inline(b.text)}
            </h3>
          ) : (
            <h4 key={i} className="mt-1 font-semibold text-muted-foreground">
              {inline(b.text)}
            </h4>
          )
        ) : b.t === "p" ? (
          <p key={i}>{inline(b.text)}</p>
        ) : b.t === "ul" ? (
          <ul key={i} className="ml-5 list-disc space-y-1">
            {b.items.map((x, j) => (
              <li key={j}>{inline(x)}</li>
            ))}
          </ul>
        ) : (
          <CommandBlock key={i} text={b.text} what="Text" />
        ),
      )}
    </div>
  )
}

type Upcoming = {
  version: string
  published?: string
  notes?: string
  url?: string
}

function ReleaseNotes({ info, version, close }: { info: UpdateInfo | null; version: string; close: () => void }) {
  const [up, setUp] = React.useState<Upcoming[] | null>(null)
  const [mineText, setMineText] = React.useState<string | null>(null)
  const mine = plainVersion(version)
  const dev = /-/.test(mine)
  React.useEffect(() => {
    if (info?.available) {
      api<{ upcoming: Upcoming[] }>("GET", "/api/release-notes")
        .then((r) => setUp(r.upcoming || []))
        .catch(() => setUp([]))
    }
    // the notes of the running version are a file that ships with the program; a development build
    // shows the notes being written for the release it leads to
    fetch("releases/v" + mine.split("-")[0] + ".md", {
      credentials: "same-origin",
    })
      .then(async (r) => {
        const t = r.ok ? await r.text() : ""
        setMineText(/^\s*</.test(t) ? "" : t)
      })
      .catch(() => setMineText(""))
  }, [info, mine])
  const newest = up && up.length ? plainVersion(up[0].version) : plainVersion(info?.latest)
  return (
    <ModalFrame
      title="Release notes"
      size="lg"
      onClose={close}
      footer={
        <>
          {info?.repo ? (
            <a className="text-[13px]" href={"https://github.com/" + info.repo + "/releases"} target="_blank" rel="noopener">
              All releases on GitHub
            </a>
          ) : null}
          <Grow />
          <Button onClick={close}>Close</Button>
        </>
      }
    >
      {info?.available ? (
        <div className="mb-6">
          <div className="mb-3 rounded-lg border border-primary/30 bg-primary/5 px-3 py-2">
            <strong>
              Upgrading from {mine} to {newest}
            </strong>
            <Meta>
              This is what the upgrade changes
              {up && up.length > 1 ? ", newest first." : "."}
            </Meta>
          </div>
          {up === null ? <Meta>Loading…</Meta> : null}
          {up && !up.length ? <Meta>The notes for version {newest} could not be loaded just now. They are on the release page.</Meta> : null}
          {(up || []).map((n) => (
            <section key={n.version} className="mb-5 border-b pb-4 last:border-0">
              <h3 className="mb-2 text-base font-semibold">
                Version {plainVersion(n.version)}
                {n.published && !zero(n.published) ? <span className="font-normal text-muted-foreground"> · {fmtDate(n.published)}</span> : null}
              </h3>
              {n.notes ? <NotesView md={n.notes} /> : <Meta>This release has no notes.</Meta>}
              {n.url ? (
                <p className="mt-2">
                  <a href={n.url} target="_blank" rel="noopener">
                    Release page
                  </a>
                </p>
              ) : null}
            </section>
          ))}
        </div>
      ) : null}
      <div className="mb-3 rounded-lg bg-muted px-3 py-2">
        <strong>{dev ? "This build (" + mine + "), notes for the release in progress" : "This version: " + mine}</strong>
      </div>
      {mineText === null ? <Meta>Loading…</Meta> : mineText ? <NotesView md={mineText} /> : <Meta>No release notes are bundled with this build.</Meta>}
    </ModalFrame>
  )
}

export function releaseNotesDialog(info: UpdateInfo | null, version: string) {
  openModal((close) => <ReleaseNotes info={info} version={version} close={close} />, { noRefresh: true })
}

// Updates CertSmith from the page: the user's own password, then the progress. The page loses its
// connection while the service restarts, which is expected, and reloads once the new version answers.
function UpdateDialog({ version, from, close }: { version: string; from: string; close: () => void }) {
  const [pw, setPw] = React.useState("")
  const [line, setLine] = React.useState("")
  const running = React.useRef(false)
  const follow = async (began: number) => {
    const started = Date.now()
    while (Date.now() - started < 15 * 60 * 1000) {
      await new Promise((r) => setTimeout(r, 2000))
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      let r: any
      try {
        const resp = await fetch("/api/update/status", {
          credentials: "same-origin",
          headers: { "X-Certsmith": "1" },
        })
        if (resp.status === 401 || resp.status === 403) {
          location.reload() // it restarted, and asks to sign in again
          return
        }
        if (!resp.ok) throw new Error("HTTP " + resp.status)
        r = await resp.json()
      } catch {
        setLine("CertSmith is restarting…")
        continue
      }
      const st = r.status && r.status.version === version && new Date(r.status.time).getTime() > began ? r.status : null
      if (r.version !== from) {
        setLine("Updated to " + plainVersion(r.version) + ". Reloading…")
        setTimeout(() => location.reload(), 1200)
        return
      }
      if (st && st.state === "failed") throw new Error("The update failed while " + st.step + ": " + st.message)
      if (st && st.state === "working") setLine("Now " + st.step + "…")
    }
    throw new Error("The update did not finish in time. On the server, journalctl -u certsmith-update shows why.")
  }
  return (
    <ModalFrame
      title={"Update to version " + plainVersion(version)}
      onClose={() => {
        if (!running.current) close()
      }}
      footer={
        <>
          <Grow />
          <Button variant="outline" onClick={() => !running.current && close()}>
            Cancel
          </Button>
          <SubmitButton
            onRun={async () => {
              if (!pw) throw new Error("Enter your own password to confirm")
              running.current = true
              try {
                // judged by this server's clock, so that an earlier update's outcome is not taken for this one's
                const before = await api("GET", "/api/update/status")
                const began = before.status ? new Date(before.status.time).getTime() : 0
                await api("POST", "/api/update/apply", { version, confirm: pw })
                setLine("Starting…")
                await follow(began)
              } finally {
                running.current = false
              }
            }}
          >
            Update now
          </SubmitButton>
        </>
      }
    >
      <p className="mb-4">
        The release is downloaded and its signature checked. Running work is ended, the data is backed up on this server, and CertSmith restarts: this page is
        away for about a minute. If the new version does not start, the previous one is put back.
      </p>
      <FormRow label="Your password, to confirm" htmlFor="upd-pw">
        <PasswordInput id="upd-pw" autoComplete="current-password" value={pw} onChange={setPw} />
      </FormRow>
      {line ? (
        <Meta role="status" className="mt-2">
          {line}
        </Meta>
      ) : null}
    </ModalFrame>
  )
}

export function updateDialog(version: string, from: string) {
  openModal((close) => <UpdateDialog version={version} from={from} close={close} />)
}
