import * as React from "react"
import { CircleAlertIcon } from "lucide-react"
import { cn } from "cn"

import { Button } from "@/components/ui/button"
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog"
import { Spinner } from "@/components/ui/spinner"
import { errorText } from "@/lib/api"
import { toastBad } from "@/lib/notify"

// The frame of every form dialog: a title, a body that scrolls on a small screen, a row of buttons,
// and the last error kept in the dialog until the next try (a message that only flashes at the bottom
// of the page is easy to miss).

const ErrorCtx = React.createContext<(msg: string) => void>(() => {})

export function ModalFrame(props: {
  title: React.ReactNode
  onClose: () => void
  children: React.ReactNode
  footer: React.ReactNode
  size?: "sm" | "md" | "lg" | "xl"
  className?: string
}) {
  const [err, setErr] = React.useState("")
  const width = {
    sm: "sm:max-w-md",
    md: "sm:max-w-xl",
    lg: "sm:max-w-3xl",
    xl: "sm:max-w-5xl",
  }[props.size || "md"]
  return (
    <Dialog open onOpenChange={(o) => !o && props.onClose()}>
      <DialogContent className={cn("flex max-h-[calc(100dvh-2rem)] flex-col gap-0 p-0", width, props.className)}>
        <DialogHeader className="border-b px-5 py-4 pr-12">
          <DialogTitle className="text-base font-semibold">{props.title}</DialogTitle>
        </DialogHeader>
        <ErrorCtx.Provider value={setErr}>
          <div className="min-h-0 flex-1 overflow-y-auto px-5 py-4">{props.children}</div>
          {err ? (
            <div role="alert" className="mx-5 mb-3 flex gap-2 rounded-lg bg-bad-soft px-3 py-2 text-bad">
              <CircleAlertIcon className="mt-0.5 size-4 shrink-0" />
              <span className="whitespace-pre-line">{err}</span>
            </div>
          ) : null}
          <DialogFooter className="m-0 flex-row flex-wrap items-center gap-2 rounded-b-xl px-5 py-3 sm:justify-start">{props.footer}</DialogFooter>
        </ErrorCtx.Provider>
      </DialogContent>
    </Dialog>
  )
}

export function useModalError() {
  return React.useContext(ErrorCtx)
}

export function Grow() {
  return <div className="flex-1" />
}

// A button that runs something on the server: disabled while it runs, and a failure is shown in the
// dialog it sits in (and at the bottom of the page).
export function SubmitButton({
  onRun,
  children,
  busyText,
  ...props
}: Omit<React.ComponentProps<typeof Button>, "onClick"> & {
  onRun: () => Promise<unknown> | unknown
  busyText?: string
}) {
  const [busy, setBusy] = React.useState(false)
  const setErr = useModalError()
  const mounted = React.useRef(true)
  React.useEffect(
    () => () => {
      mounted.current = false
    },
    [],
  )
  return (
    <Button
      {...props}
      disabled={busy || props.disabled}
      onClick={async () => {
        setBusy(true)
        setErr("")
        try {
          await onRun()
        } catch (e) {
          toastBad(errorText(e))
          if (mounted.current) setErr(errorText(e))
        } finally {
          if (mounted.current) setBusy(false)
        }
      }}
    >
      {busy ? <Spinner /> : null}
      {busy && busyText ? busyText : children}
    </Button>
  )
}
