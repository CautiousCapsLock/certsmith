import * as React from "react"
import { cn } from "cn"

import { CheckRow, Fold, FormRow, Help, PasswordInput } from "@/components/common"
import { Checkbox } from "@/components/ui/checkbox"
import { Input } from "@/components/ui/input"
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select"
import { Textarea } from "@/components/ui/textarea"
import type { Config, FieldDesc } from "@/lib/types"

// A plugin's form, built from its descriptor: fields sharing a "row" sit side by side, "show_if"
// fields appear only when their condition holds, and "advanced" fields are tucked into a folded part.
// The values are strings, as they are stored ("true"/"false" for a tick box, "a,b" for tick boxes).

export type Values = Record<string, string>

export function initialValues(fields: FieldDesc[], config?: Config | null): Values {
  const v: Values = {}
  for (const f of fields) {
    const have = config && config[f.key] != null ? config[f.key] : f.default
    v[f.key] = have == null ? "" : String(have)
  }
  return v
}

// "key=value" holds when the field has that value; "key~value" when the tick boxes include it.
export function cond(expr: string | undefined, values: Values) {
  const m = /^(\w+)([=~])(.*)$/.exec(expr || "")
  if (!m) return true
  const cur = values[m[1]] ?? ""
  return m[2] === "~" ? cur.split(",").includes(m[3]) : cur === m[3]
}

// The label of the first required field that is showing and has nothing in it, or "".
export function missingField(fields: FieldDesc[], values: Values) {
  for (const f of fields) {
    if (!f.required || f.type === "hidden") continue
    if (f.show_if && !cond(f.show_if, values)) continue
    if (!String(values[f.key] ?? "").trim()) return f.label
  }
  return ""
}

export type ChoiceState = Record<string, { disabled?: boolean; help?: string }>

export interface Slots {
  // drawn to the right of a field's input (the Test connection button beside a token)
  beside?: Record<string, React.ReactNode>
  // drawn under a field's input, above its help
  below?: Record<string, React.ReactNode>
  // drawn after a field (or after a row, as "row:<name>")
  after?: Record<string, React.ReactNode>
  // drawn before a field
  before?: Record<string, React.ReactNode>
}

function FieldInput({ f, value, onChange, beside }: { f: FieldDesc; value: string; onChange: (v: string) => void; beside?: React.ReactNode }) {
  const id = "f-" + f.key
  let input: React.ReactNode
  if (f.type === "textarea") {
    input = <Textarea id={id} rows={4} spellCheck={false} value={value} onChange={(e) => onChange(e.target.value)} className="font-mono text-[12.5px]" />
  } else if (f.type === "select") {
    input = (
      <NativeSelect id={id} className="w-full" value={value} onChange={(e) => onChange(e.target.value)}>
        {(f.options || []).map((o) =>
          typeof o === "object" ? (
            <NativeSelectOption key={o.value} value={o.value}>
              {o.label}
            </NativeSelectOption>
          ) : (
            <NativeSelectOption key={o} value={o}>
              {o}
            </NativeSelectOption>
          ),
        )}
      </NativeSelect>
    )
  } else if (f.type === "password") {
    input = <PasswordInput id={id} autoComplete={f.autocomplete || "off"} value={value} onChange={onChange} />
  } else {
    input = (
      <Input
        id={id}
        type={f.type === "number" ? "number" : "text"}
        autoComplete={f.autocomplete || "off"}
        spellCheck={false}
        value={value}
        onChange={(e) => onChange(e.target.value)}
      />
    )
  }
  if (!beside) return <>{input}</>
  return (
    <div className="flex items-start gap-2">
      <div className="min-w-0 flex-1">{input}</div>
      {beside}
    </div>
  )
}

function OneField({
  f,
  values,
  set,
  slots,
  choiceState,
}: {
  f: FieldDesc
  values: Values
  set: (k: string, v: string) => void
  slots?: Slots
  choiceState?: Record<string, ChoiceState>
}) {
  const value = values[f.key] ?? ""
  const rule = f.type === "checks" || f.key === "verify" // a rule above the choices and the extra addresses
  const steps =
    f.steps && f.steps.length ? (
      <Fold summary={f.steps_title || "How to set this up"}>
        <ol className="ml-5 list-decimal space-y-1 text-[13px]">
          {f.steps.map((x, i) => (
            <li key={i}>{x}</li>
          ))}
        </ol>
      </Fold>
    ) : null
  let body: React.ReactNode
  if (f.type === "bool") {
    body = (
      <div className="mb-4">
        <CheckRow id={"f-" + f.key} checked={value === "true"} onChange={(v) => set(f.key, String(v))} label={f.label} help={f.help} />
        {slots?.below?.[f.key]}
        {steps}
      </div>
    )
  } else if (f.type === "checks") {
    const on = new Set(
      value
        .split(",")
        .map((x) => x.trim())
        .filter(Boolean),
    )
    const toggle = (v: string, yes: boolean) => {
      const next = new Set(on)
      if (yes) next.add(v)
      else next.delete(v)
      // keep the order of the choices
      set(
        f.key,
        (f.choices || [])
          .map((c) => c.value)
          .filter((x) => next.has(x))
          .join(","),
      )
    }
    body = (
      <FormRow label={f.label} required={f.required} help={f.help}>
        <div className="grid gap-2.5">
          {(f.choices || []).map((c) => {
            const st = choiceState?.[f.key]?.[c.value] || {}
            const cid = "f-" + f.key + "-" + c.value
            return (
              <div key={c.value} className="flex items-start gap-2.5">
                <Checkbox
                  id={cid}
                  className="mt-0.5"
                  checked={on.has(c.value) && !st.disabled}
                  disabled={st.disabled}
                  onCheckedChange={(v) => toggle(c.value, !!v)}
                />
                <label htmlFor={cid} className={cn("grid gap-0.5", st.disabled && "opacity-70")}>
                  <span className="text-[13.5px] font-medium">{c.label}</span>
                  {st.help || c.help ? <Help>{st.help || c.help}</Help> : null}
                </label>
              </div>
            )
          })}
        </div>
        {slots?.below?.[f.key]}
        {steps}
      </FormRow>
    )
  } else {
    body = (
      <FormRow label={f.label} htmlFor={"f-" + f.key} required={f.required}>
        <FieldInput f={f} value={value} onChange={(v) => set(f.key, v)} beside={slots?.beside?.[f.key]} />
        {slots?.below?.[f.key]}
        {f.help ? <Help>{f.help}</Help> : null}
        {steps}
      </FormRow>
    )
  }
  return <div className={cn(rule && "mt-2 border-t pt-4")}>{body}</div>
}

export function SchemaForm({
  fields,
  values,
  onChange,
  slots,
  hide,
  choiceState,
}: {
  fields: FieldDesc[]
  values: Values
  onChange: (key: string, value: string) => void
  slots?: Slots
  hide?: Set<string>
  choiceState?: Record<string, ChoiceState>
}) {
  const visible = (f: FieldDesc) => f.type !== "hidden" && !hide?.has(f.key) && (!f.show_if || cond(f.show_if, values))
  const render = (list: FieldDesc[]) => {
    const out: React.ReactNode[] = []
    const seenRows = new Set<string>()
    for (const f of list) {
      if (f.row) {
        if (seenRows.has(f.row)) continue
        seenRows.add(f.row)
        const members = list.filter((x) => x.row === f.row)
        const shown = members.filter(visible)
        out.push(
          <React.Fragment key={"row:" + f.row}>
            {members.map((m) => (slots?.before?.[m.key] ? <React.Fragment key={"b" + m.key}>{slots.before[m.key]}</React.Fragment> : null))}
            {shown.length ? (
              <div className="grid gap-x-3 sm:grid-cols-[minmax(0,2fr)_minmax(0,1fr)] [&>*:nth-child(n+3)]:sm:col-span-2">
                {shown.map((m) => (
                  <OneField key={m.key} f={m} values={values} set={onChange} slots={slots} choiceState={choiceState} />
                ))}
              </div>
            ) : null}
            {members.map((m) => (slots?.after?.[m.key] ? <React.Fragment key={"a" + m.key}>{slots.after[m.key]}</React.Fragment> : null))}
            {slots?.after?.["row:" + f.row]}
          </React.Fragment>,
        )
        continue
      }
      out.push(
        <React.Fragment key={f.key}>
          {slots?.before?.[f.key]}
          {visible(f) ? <OneField f={f} values={values} set={onChange} slots={slots} choiceState={choiceState} /> : null}
          {slots?.after?.[f.key]}
        </React.Fragment>,
      )
    }
    return out
  }
  const main = fields.filter((f) => !f.advanced)
  const adv = fields.filter((f) => f.advanced)
  return (
    <>
      {render(main)}
      {adv.some(visible) ? (
        <Fold summary="Advanced settings" className="mt-2 border-t pt-3">
          {render(adv)}
        </Fold>
      ) : null}
    </>
  )
}
