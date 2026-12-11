import * as React from "react"
import { BookOpenIcon, LogOutIcon } from "lucide-react"
import { cn } from "cn"

import { Enrol, Login, Wizard } from "@/auth"
import { Button } from "@/components/ui/button"
import { Toaster } from "@/components/ui/sonner"
import { TooltipProvider } from "@/components/ui/tooltip"
import { api, errorText, onAuthNeeded, type AuthMode } from "@/lib/api"
import { plainVersion } from "@/lib/format"
import { closeAllModals, confirmAsk, ModalHost } from "@/lib/modal"
import { toastBad } from "@/lib/notify"
import { clearData, refresh, startPolling, stopPolling, useApp } from "@/lib/store"
import { openReadme } from "@/pages/readme"
import { Overview } from "@/pages/overview"
import { Targets } from "@/pages/targets"
import { Providers } from "@/pages/providers"
import { Events } from "@/pages/events"
import { Settings } from "@/pages/settings"

export type View = "overview" | "targets" | "dns" | "settings" | "events"

const TABS: [View, string][] = [
  ["overview", "Certificates"],
  ["targets", "Targets"],
  ["dns", "Certificate providers"],
  ["settings", "Settings"],
  ["events", "Events"],
]

const viewFromHash = (): View => {
  const v = location.hash.replace(/^#\/?/, "")
  return (TABS.find(([id]) => id === v)?.[0] || "overview") as View
}

// Unsaved changes on the Settings page. Leaving the page by another tab, by signing out, or by
// reloading or closing the browser tab asks first.
let unsavedCheck: (() => boolean) | null = null
export function setUnsavedCheck(fn: (() => boolean) | null) {
  unsavedCheck = fn
}
const hasUnsaved = () => {
  try {
    return !!unsavedCheck?.()
  } catch {
    return false
  }
}
async function okToLeave() {
  if (!hasUnsaved()) return true
  return confirmAsk({
    title: "Leave without saving?",
    description: "You have changed settings that are not saved. Leaving this page loses those changes.",
    confirm: "Leave this page",
    cancel: "Stay",
    destructive: true,
  })
}

const NavCtx = React.createContext<(v: View) => void>(() => {})
export const useNav = () => React.useContext(NavCtx)

export default function App() {
  const [auth, setAuth] = React.useState<"loading" | AuthMode | "app">("loading")
  const [view, setView] = React.useState<View>(viewFromHash)
  const app = useApp()

  const enter = React.useCallback(() => {
    setAuth("app")
    refresh()
    startPolling()
  }, [])

  const showAuth = React.useCallback((mode: AuthMode) => {
    stopPolling()
    closeAllModals()
    clearData()
    setUnsavedCheck(null)
    setAuth(mode)
  }, [])

  React.useEffect(() => {
    onAuthNeeded(showAuth)
    api("GET", "/api/session")
      .then((s) => (s.state === "ok" ? enter() : showAuth(s.state)))
      .catch((e) => toastBad(errorText(e)))
  }, [enter, showAuth])

  React.useEffect(() => {
    const onHash = () => setView(viewFromHash())
    const onUnload = (e: BeforeUnloadEvent) => {
      if (hasUnsaved()) {
        e.preventDefault()
        e.returnValue = ""
      }
    }
    window.addEventListener("hashchange", onHash)
    window.addEventListener("beforeunload", onUnload)
    return () => {
      window.removeEventListener("hashchange", onHash)
      window.removeEventListener("beforeunload", onUnload)
    }
  }, [])

  const go = React.useCallback(
    async (v: View) => {
      if (v === view) return
      if (!(await okToLeave())) return
      setUnsavedCheck(null)
      history.replaceState(null, "", "#/" + v)
      setView(v)
      window.scrollTo(0, 0)
    },
    [view],
  )

  const signOut = async () => {
    if (!(await okToLeave())) return
    try {
      await api("POST", "/api/logout")
    } catch {
      /* already signed out */
    }
    showAuth("login")
  }

  let body: React.ReactNode
  if (auth === "login") body = <Login onDone={enter} />
  else if (auth === "setup") body = <Wizard onDone={enter} />
  else if (auth === "enrol") body = <Enrol onDone={enter} onSignOut={signOut} />
  else
    body = (
      <>
        <header className="sticky top-0 z-30 border-b bg-card/95 backdrop-blur supports-backdrop-filter:bg-card/80">
          <div className="mx-auto flex max-w-[1180px] flex-wrap items-center gap-x-4 gap-y-2 px-5 py-2.5">
            <a
              href="#/overview"
              onClick={(e) => (e.preventDefault(), go("overview"))}
              className="flex items-center gap-2 text-base font-bold text-foreground hover:no-underline"
            >
              <img src="favicon.svg" alt="" width={26} height={26} className="rounded-[7px]" />
              CertSmith
            </a>
            <nav className="flex flex-wrap gap-0.5" aria-label="Pages">
              {TABS.map(([id, label]) => (
                <button
                  key={id}
                  type="button"
                  aria-current={view === id ? "page" : undefined}
                  onClick={() => go(id)}
                  className={cn(
                    "rounded-md px-2.5 py-1.5 text-[13.5px] text-muted-foreground transition-colors hover:bg-muted hover:text-foreground",
                    view === id && "bg-muted font-semibold text-foreground",
                  )}
                >
                  {label}
                </button>
              ))}
            </nav>
            <div className="flex-1" />
            <Button id="readme-btn" variant="ghost" size="sm" title="Open the instructions for using CertSmith in their own window" onClick={openReadme}>
              <BookOpenIcon />
              Readme
            </Button>
            <Button id="logout-btn" variant="ghost" size="sm" onClick={signOut}>
              <LogOutIcon />
              {app?.me ? "Sign out (" + app.me + ")" : "Sign out"}
            </Button>
          </div>
        </header>
        <main id="view" className="mx-auto max-w-[1180px] px-5 pt-6 pb-16" aria-live="polite">
          {!app ? (
            <p className="text-muted-foreground">Loading…</p>
          ) : view === "overview" ? (
            <Overview />
          ) : view === "targets" ? (
            <Targets />
          ) : view === "dns" ? (
            <Providers />
          ) : view === "settings" ? (
            <Settings />
          ) : (
            <Events />
          )}
        </main>
        <footer className="mx-auto max-w-[1180px] px-5 pb-8 text-center text-[12.5px] text-muted-foreground">
          <span>CertSmith{app?.version ? " " + plainVersion(app.version) : ""}</span>
          {app?.update?.available ? (
            <>
              {" · "}
              <a href="#/settings" onClick={(e) => (e.preventDefault(), go("settings"))}>
                Version {plainVersion(app.update.latest)} is available
              </a>
            </>
          ) : null}
          {" · "}
          <a href="THIRD_PARTY_NOTICES.txt" target="_blank" rel="noopener">
            Third-party licences
          </a>
        </footer>
      </>
    )

  return (
    <TooltipProvider delay={300}>
      <NavCtx.Provider value={go}>
        {auth === "loading" ? null : body}
        <ModalHost />
        <Toaster position="bottom-center" />
      </NavCtx.Provider>
    </TooltipProvider>
  )
}
