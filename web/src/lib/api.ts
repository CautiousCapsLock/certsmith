// Every request carries the X-Certsmith header: a cross-site page cannot add it without a CORS
// preflight, which the server never approves.

export class ApiError extends Error {
  status: number
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  data: any
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  constructor(message: string, status: number, data: any) {
    super(message)
    this.status = status
    this.data = data
  }
}

export type AuthMode = "login" | "setup" | "enrol"
let authHandler: (mode: AuthMode) => void = () => {}

// The app says what to do when the session ends or a fresh install needs setting up.
export function onAuthNeeded(fn: (mode: AuthMode) => void) {
  authHandler = fn
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
export async function api<T = any>(method: string, path: string, body?: unknown): Promise<T> {
  const r = await fetch(path, {
    method,
    credentials: "same-origin",
    headers: body !== undefined ? { "X-Certsmith": "1", "Content-Type": "application/json" } : { "X-Certsmith": "1" },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  })
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  let data: any = null
  try {
    data = await r.json()
  } catch {
    /* empty body */
  }
  if (!r.ok) {
    const msg: string = (data && data.error) || r.statusText
    // an expired session or a fresh install sends the user to the right screen
    if (r.status === 401 && !path.startsWith("/api/login")) {
      authHandler("login")
      throw new ApiError("Please sign in", 401, data)
    }
    if (r.status === 403 && /setup required/.test(msg) && !path.startsWith("/api/login")) {
      authHandler("setup")
      throw new ApiError("Setup required", 403, data)
    }
    if (r.status === 403 && data && data.enrol) {
      authHandler("enrol")
      throw new ApiError(msg, 403, data)
    }
    throw new ApiError(msg, r.status, data)
  }
  return data as T
}

export function errorText(e: unknown): string {
  return e instanceof Error ? e.message : String(e)
}

// Puts text on the clipboard. navigator.clipboard exists only in a secure context (HTTPS or
// localhost), and this page may be served over plain HTTP behind a proxy, so a hidden text box and
// the older copy command are the fallback. Resolves to whether it worked.
export async function copyText(text: string): Promise<boolean> {
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text)
      return true
    }
  } catch {
    /* refused: try the fallback */
  }
  const ta = document.createElement("textarea")
  ta.value = text
  ta.setAttribute("readonly", "")
  ta.setAttribute("aria-hidden", "true")
  ta.style.cssText = "position:fixed;top:-1000px;opacity:0"
  document.body.append(ta)
  ta.select()
  let ok: boolean
  try {
    ok = document.execCommand("copy")
  } catch {
    ok = false
  }
  ta.remove()
  return ok
}
