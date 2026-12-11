import { useSyncExternalStore } from "react"

import { api, errorText } from "@/lib/api"
import { toastBad } from "@/lib/notify"
import type { DB, PublicUser, Schema, StateResponse, UICert, UpdateInfo } from "@/lib/types"

// What the server says, kept in one place. Pages read it with useApp(); anything that changes
// something on the server calls refresh() afterwards.
export interface AppData {
  db: DB
  me: string
  users: PublicUser[]
  uiCert: UICert
  version: string
  update: UpdateInfo | null
  canUpdate: boolean
  schema: Schema
  // bumped once a minute even when nothing changed, so "3 min ago" stays true
  tick: number
}

let data: AppData | null = null
let schema: Schema | null = null
let lastSig = ""
let lastAt = 0
const listeners = new Set<() => void>()

function emit() {
  listeners.forEach((l) => l())
}

function subscribe(l: () => void) {
  listeners.add(l)
  return () => listeners.delete(l)
}

export function useApp(): AppData | null {
  return useSyncExternalStore(subscribe, () => data)
}

// The page holds data only while it is signed in.
export function clearData() {
  data = null
  lastSig = ""
  emit()
}

export function setUpdateInfo(u: UpdateInfo | null) {
  if (!data) return
  data = { ...data, update: u }
  emit()
}

// opts.background marks the automatic timer: it only changes the page when something changed
// (or once a minute).
export async function refresh(opts?: { background?: boolean }) {
  try {
    const res = await api<StateResponse>("GET", "/api/state")
    const sig = JSON.stringify([res.db, res.me, res.users, res.ui_cert, res.update, res.version])
    if (opts?.background && sig === lastSig && Date.now() - lastAt < 60000) return
    const db = res.db
    for (const k of ["dns_providers", "certificates", "targets", "events", "audit", "pending_dns", "logins"] as const) {
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      ;(db as any)[k] = (db as any)[k] || []
    }
    if (!schema) schema = await api<Schema>("GET", "/api/schema")
    data = {
      db,
      me: res.me || "",
      users: res.users || [],
      uiCert: res.ui_cert || {},
      version: res.version || "",
      update: res.update || null,
      canUpdate: !!res.can_update,
      schema,
      tick: Date.now(),
    }
    lastSig = sig
    lastAt = Date.now()
    emit()
  } catch (e) {
    if (data) toastBad(errorText(e))
  }
}

// Every 2 s while something is issuing or deploying, otherwise every 10 s; never while the tab is hidden.
let timer: number | undefined
export function startPolling() {
  if (timer) return
  let n = 0
  timer = window.setInterval(() => {
    n++
    if (document.hidden || !data) return
    const busy = data.db.certificates.some((c) => c.issuing) || data.db.targets.some((t) => t.deploying)
    if (busy || n % 5 === 0) refresh({ background: true })
  }, 2000)
}

export function stopPolling() {
  if (timer) window.clearInterval(timer)
  timer = undefined
}
