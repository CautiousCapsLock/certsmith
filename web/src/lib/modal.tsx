import * as React from "react"
import { useSyncExternalStore } from "react"

import { Button } from "@/components/ui/button"
import {
  AlertDialog,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { refresh } from "@/lib/store"

// Dialogs are opened from anywhere (a button, or the middle of a connection test that needs a
// decision) and drawn by <ModalHost/> at the top of the page. Several can be open at once: a trust
// question sits over the target dialog that asked it.

type Entry = { id: number; node: React.ReactNode }
let entries: Entry[] = []
let next = 1
const listeners = new Set<() => void>()
const emit = () => listeners.forEach((l) => l())

export function openModal(render: (close: () => void) => React.ReactNode, opts?: { noRefresh?: boolean }) {
  const id = next++
  const close = () => {
    if (!entries.some((e) => e.id === id)) return
    entries = entries.filter((e) => e.id !== id)
    emit()
    if (!opts?.noRefresh) refresh()
  }
  entries = [...entries, { id, node: render(close) }]
  emit()
  return close
}

export function closeAllModals() {
  entries = []
  emit()
}

export function useModalOpen() {
  return useSyncExternalStore(
    (l) => {
      listeners.add(l)
      return () => listeners.delete(l)
    },
    () => entries.length > 0,
  )
}

export function ModalHost() {
  const list = useSyncExternalStore(
    (l) => {
      listeners.add(l)
      return () => listeners.delete(l)
    },
    () => entries,
  )
  return (
    <>
      {list.map((e) => (
        <React.Fragment key={e.id}>{e.node}</React.Fragment>
      ))}
    </>
  )
}

// A yes/no question. Resolves true when confirmed.
export function confirmAsk(opts: { title: string; description?: React.ReactNode; confirm?: string; cancel?: string; destructive?: boolean }): Promise<boolean> {
  return new Promise((resolve) => {
    let done = false
    const finish = (ok: boolean, close: () => void) => {
      if (done) return
      done = true
      close()
      resolve(ok)
    }
    openModal(
      (close) => (
        <AlertDialog open onOpenChange={(o) => !o && finish(false, close)}>
          <AlertDialogContent>
            <AlertDialogHeader>
              <AlertDialogTitle>{opts.title}</AlertDialogTitle>
              {opts.description ? <AlertDialogDescription className="whitespace-pre-line">{opts.description}</AlertDialogDescription> : null}
            </AlertDialogHeader>
            <AlertDialogFooter>
              <AlertDialogCancel onClick={() => finish(false, close)}>{opts.cancel || "Cancel"}</AlertDialogCancel>
              <Button variant={opts.destructive ? "destructive" : "default"} onClick={() => finish(true, close)}>
                {opts.confirm || "OK"}
              </Button>
            </AlertDialogFooter>
          </AlertDialogContent>
        </AlertDialog>
      ),
      { noRefresh: true },
    )
  })
}

function PromptBody(props: { label: string; onDone: (v: string | null) => void; title: string; confirm: string }) {
  const [v, setV] = React.useState("")
  return (
    <AlertDialogContent>
      <form
        className="grid gap-4"
        onSubmit={(e) => {
          e.preventDefault()
          if (v.trim()) props.onDone(v.trim())
        }}
      >
        <AlertDialogHeader>
          <AlertDialogTitle>{props.title}</AlertDialogTitle>
        </AlertDialogHeader>
        <div className="grid gap-2">
          <Label htmlFor="prompt-input">{props.label}</Label>
          <Input id="prompt-input" autoFocus value={v} onChange={(e) => setV(e.target.value)} autoComplete="off" />
        </div>
        <AlertDialogFooter>
          <AlertDialogCancel type="button" onClick={() => props.onDone(null)}>
            Cancel
          </AlertDialogCancel>
          <Button type="submit" disabled={!v.trim()}>
            {props.confirm}
          </Button>
        </AlertDialogFooter>
      </form>
    </AlertDialogContent>
  )
}

// A question with a one-line answer. Resolves to the text, or null when cancelled.
export function promptAsk(opts: { title: string; label: string; confirm?: string }): Promise<string | null> {
  return new Promise((resolve) => {
    let done = false
    openModal(
      (close) => {
        const finish = (v: string | null) => {
          if (done) return
          done = true
          close()
          resolve(v)
        }
        return (
          <AlertDialog open onOpenChange={(o) => !o && finish(null)}>
            <PromptBody title={opts.title} label={opts.label} confirm={opts.confirm || "OK"} onDone={finish} />
          </AlertDialog>
        )
      },
      { noRefresh: true },
    )
  })
}
