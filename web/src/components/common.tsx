import * as React from "react"
import { CheckIcon, ChevronRightIcon, CopyIcon, EyeIcon, EyeOffIcon } from "lucide-react"
import { cn } from "cn"

import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip"
import { copyText } from "@/lib/api"
import { toastBad, toastOk } from "@/lib/notify"

export type Tone = "idle" | "ok" | "warn" | "bad" | "info"

// A small coloured status label. With a title it explains itself on hover.
export function Chip({ tone = "idle", title, children, className }: { tone?: Tone; title?: string; children: React.ReactNode; className?: string }) {
  const b = (
    <Badge variant={tone} className={cn("h-auto min-h-5 max-w-full cursor-default text-left leading-tight whitespace-normal", className)}>
      {children}
    </Badge>
  )
  if (!title) return b
  return (
    <Tooltip>
      <TooltipTrigger render={<span className="inline-flex max-w-full" tabIndex={0} />}>{b}</TooltipTrigger>
      <TooltipContent className="max-w-xs">{title}</TooltipContent>
    </Tooltip>
  )
}

// A button with an explanation on hover.
export function Tip({ text, children }: { text?: string; children: React.ReactElement }) {
  if (!text) return children
  return (
    <Tooltip>
      <TooltipTrigger render={children} />
      <TooltipContent className="max-w-xs">{text}</TooltipContent>
    </Tooltip>
  )
}

export function Meta({ className, ...props }: React.ComponentProps<"div">) {
  return <div className={cn("text-[13px] text-muted-foreground", className)} {...props} />
}

export function ErrText({ className, ...props }: React.ComponentProps<"div">) {
  return <div className={cn("text-[13px] text-bad", className)} {...props} />
}

export function Mono({ className, ...props }: React.ComponentProps<"span">) {
  return <span className={cn("font-mono text-[12.5px]", className)} {...props} />
}

// A host name that may wrap after each dot, so a long name breaks between its labels instead of in
// the middle of one.
export function Breakable({ text }: { text: string }) {
  const out: React.ReactNode[] = []
  String(text)
    .split(/(\.)/)
    .forEach((part, i) => {
      if (part === "") return
      out.push(part)
      if (part === ".") out.push(<wbr key={i} />)
    })
  return <>{out}</>
}

// A command to paste into a terminal: shown as text, selectable, with a Copy button.
export function CommandBlock({ text, what = "Command" }: { text: string; what?: string }) {
  const [state, setState] = React.useState<"" | "ok" | "no">("")
  const timer = React.useRef<number | undefined>(undefined)
  return (
    <div className="group/cmd relative my-1.5">
      <pre className="overflow-x-auto rounded-lg border bg-muted/60 py-2.5 pr-20 pl-3 font-mono text-[12.5px] break-all whitespace-pre-wrap select-all">
        {text}
      </pre>
      <Button
        type="button"
        size="xs"
        variant="outline"
        className="absolute top-1.5 right-1.5"
        title={"Copy the " + what.toLowerCase() + " to the clipboard"}
        onClick={async () => {
          const ok = await copyText(text)
          setState(ok ? "ok" : "no")
          if (ok) toastOk(what + " copied to the clipboard")
          else toastBad("Could not copy: select the text and copy it yourself")
          window.clearTimeout(timer.current)
          timer.current = window.setTimeout(() => setState(""), 2000)
        }}
      >
        {state === "ok" ? <CheckIcon /> : <CopyIcon />}
        {state === "ok" ? "Copied" : state === "no" ? "Not copied" : "Copy"}
      </Button>
    </div>
  )
}

// A password box with a Show button. The button is only offered while the box holds something the
// person typed: a saved secret (the mask) has nothing to reveal, and it is skipped by the Tab key so
// that Tab goes from box to box.
export const MASK = "********"

export function PasswordInput({
  value,
  onChange,
  className,
  ...props
}: Omit<React.ComponentProps<typeof Input>, "type" | "onChange" | "value"> & {
  value: string
  onChange: (v: string) => void
}) {
  const [show, setShow] = React.useState(false)
  const canShow = value !== MASK && value !== ""
  return (
    <div className={cn("relative", className)}>
      <Input
        {...props}
        type={show && canShow ? "text" : "password"}
        value={value}
        className="pr-16"
        spellCheck={false}
        onChange={(e) => onChange(e.target.value)}
        onFocus={(e) => {
          if (value === MASK) e.currentTarget.select()
          props.onFocus?.(e)
        }}
      />
      {canShow ? (
        <button
          type="button"
          tabIndex={-1}
          className="absolute top-1/2 right-1.5 flex -translate-y-1/2 items-center gap-1 rounded-md px-1.5 py-0.5 text-xs text-muted-foreground hover:bg-muted hover:text-foreground"
          aria-pressed={show}
          aria-label={show ? "Hide what I typed" : "Show what I typed"}
          onClick={() => setShow(!show)}
        >
          {show ? <EyeOffIcon className="size-3.5" /> : <EyeIcon className="size-3.5" />}
          {show ? "Hide" : "Show"}
        </button>
      ) : null}
    </div>
  )
}

// One labelled form row: label, the control, then help text.
export function FormRow({
  label,
  htmlFor,
  help,
  children,
  className,
  required,
}: {
  label?: React.ReactNode
  htmlFor?: string
  help?: React.ReactNode
  children?: React.ReactNode
  className?: string
  required?: boolean
}) {
  return (
    <div className={cn("mb-4 grid gap-1.5", className)}>
      {label ? (
        <Label htmlFor={htmlFor} className="text-[13px] font-semibold">
          {label}
          {required ? <span className="text-muted-foreground"> *</span> : null}
        </Label>
      ) : null}
      {children}
      {help ? <Help>{help}</Help> : null}
    </div>
  )
}

export function Help({ className, ...props }: React.ComponentProps<"div">) {
  return <div className={cn("text-[12.5px] leading-snug text-muted-foreground", className)} {...props} />
}

// A heading that starts a part of a dialog.
export function Section({ children, className }: { children: React.ReactNode; className?: string }) {
  return <div className={cn("mt-5 mb-3 border-t pt-4 text-[13px] font-semibold tracking-wide text-muted-foreground uppercase", className)}>{children}</div>
}

// A folded part: "How to set this up", "Advanced settings", "Verbose · ACME log".
export function Fold({
  summary,
  children,
  open,
  onOpenChange,
  defaultOpen,
  className,
  summaryClassName,
}: {
  summary: React.ReactNode
  children: React.ReactNode
  open?: boolean
  onOpenChange?: (o: boolean) => void
  defaultOpen?: boolean
  className?: string
  summaryClassName?: string
}) {
  const [own, setOwn] = React.useState(!!defaultOpen)
  const isOpen = open ?? own
  const set = (o: boolean) => {
    setOwn(o)
    onOpenChange?.(o)
  }
  return (
    <div className={cn("my-2", className)}>
      <button
        type="button"
        aria-expanded={isOpen}
        className={cn("flex items-center gap-1 text-[13px] text-muted-foreground hover:text-foreground", summaryClassName)}
        onClick={() => set(!isOpen)}
      >
        <ChevronRightIcon className={cn("size-3.5 transition-transform", isOpen && "rotate-90")} />
        {summary}
      </button>
      {isOpen ? <div className="mt-2">{children}</div> : null}
    </div>
  )
}

// A scrolling log that follows its newest line while the reader is at the bottom, and otherwise
// stays where they were.
export function LogBox({ children, className }: { children: React.ReactNode; className?: string }) {
  const ref = React.useRef<HTMLPreElement>(null)
  const follow = React.useRef(true)
  React.useLayoutEffect(() => {
    const el = ref.current
    if (el && follow.current) el.scrollTop = el.scrollHeight
  })
  return (
    <pre
      ref={ref}
      onScroll={(e) => {
        const el = e.currentTarget
        follow.current = el.scrollTop + el.clientHeight >= el.scrollHeight - 4
      }}
      className={cn("max-h-72 overflow-auto rounded-lg border bg-muted/50 p-3 font-mono text-[12px] leading-relaxed break-all whitespace-pre-wrap", className)}
    >
      {children}
    </pre>
  )
}

// A checkbox with its label (and optional explanation) beside it.
export function CheckRow({
  checked,
  onChange,
  label,
  help,
  disabled,
  id,
}: {
  checked: boolean
  onChange: (v: boolean) => void
  label: React.ReactNode
  help?: React.ReactNode
  disabled?: boolean
  id?: string
}) {
  const auto = React.useId()
  const cid = id || auto
  return (
    <div className="mb-3 flex items-start gap-2.5">
      <Checkbox id={cid} className="mt-0.5" checked={checked} disabled={disabled} onCheckedChange={(v) => onChange(!!v)} />
      <div className="grid gap-0.5">
        <label htmlFor={cid} className={cn("text-[13.5px] font-medium", disabled && "opacity-60")}>
          {label}
        </label>
        {help ? <Help>{help}</Help> : null}
      </div>
    </div>
  )
}

// Page title, its explanation, and the page's own buttons.
export function PageHead({ title, sub, actions }: { title: string; sub?: React.ReactNode; actions?: React.ReactNode }) {
  return (
    <div className="mb-5 flex flex-wrap items-start justify-between gap-3">
      <div className="max-w-3xl min-w-0">
        <h1 className="text-xl font-semibold tracking-tight">{title}</h1>
        {sub ? <p className="mt-1 text-muted-foreground">{sub}</p> : null}
      </div>
      {actions ? <div className="flex flex-wrap items-center gap-2">{actions}</div> : null}
    </div>
  )
}
