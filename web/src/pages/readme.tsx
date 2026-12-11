import { Grow, ModalFrame } from "@/components/modal-frame"
import { Button } from "@/components/ui/button"
import { errorText } from "@/lib/api"
import { openModal } from "@/lib/modal"
import { toastBad } from "@/lib/notify"

// The Readme opens in a window of its own, so it can be kept beside the page while following it.
// Asking again brings that window forward, where the reader left it. Only when the browser refuses to
// open a window is the same text shown in a dialog of the page instead.
let readmeWin: Window | null = null

export function openReadme() {
  if (readmeWin && !readmeWin.closed) {
    readmeWin.focus()
    return
  }
  readmeWin = window.open("help.html", "certsmith-help", "popup=yes,width=1000,height=820,resizable=yes,scrollbars=yes")
  if (readmeWin) readmeWin.focus()
  else readmeDialog()
}

async function readmeDialog() {
  let html: string
  try {
    const r = await fetch("help.html", { credentials: "same-origin" })
    if (!r.ok) throw new Error("HTTP " + r.status)
    const doc = new DOMParser().parseFromString(await r.text(), "text/html").querySelector("main.doc")
    if (!doc) throw new Error("no content")
    doc.querySelector("h1")?.remove() // the dialog has its own title
    doc.querySelector(".sub")?.remove()
    html = doc.innerHTML // the Readme is a file served with this page, written by its authors
  } catch (e) {
    toastBad("The Readme could not be opened: " + errorText(e))
    return
  }
  openModal(
    (close) => (
      <ModalFrame
        title="Readme"
        size="xl"
        onClose={close}
        footer={
          <>
            <Grow />
            <Button onClick={close}>Close</Button>
          </>
        }
      >
        <div
          className="doc inpage"
          // contents links scroll inside the dialog; they must not change the address of the app
          onClick={(e) => {
            const a = (e.target as HTMLElement).closest('a[href^="#"]')
            if (!a) return
            e.preventDefault()
            const t = (e.currentTarget as HTMLElement).querySelector("#" + CSS.escape(a.getAttribute("href")!.slice(1)))
            t?.scrollIntoView({ behavior: "smooth", block: "start" })
          }}
          dangerouslySetInnerHTML={{ __html: html }}
        />
      </ModalFrame>
    ),
    { noRefresh: true },
  )
}
