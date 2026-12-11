import { toast } from "sonner"

// Messages at the bottom of the page. A problem stays long enough to read; work in progress stays
// until the next message replaces it.
const ID = "certsmith-status"

export function toastOk(msg: string, ms = 2800) {
  toast.success(msg, { id: ID, duration: ms })
}

export function toastInfo(msg: string, ms = 2800) {
  toast(msg, { id: ID, duration: ms })
}

export function toastBusy(msg: string) {
  toast.loading(msg, { id: ID, duration: Infinity })
}

export function toastBad(msg: string, ms?: number) {
  toast.error(msg, {
    id: ID,
    duration: ms ?? Math.min(20000, Math.max(6000, String(msg).length * 70)),
  })
}
