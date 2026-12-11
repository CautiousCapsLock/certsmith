import * as React from "react"

// The colour theme is a preference of this browser. theme.js applies it before the page draws (and
// follows the system while "system" is chosen); this keeps React in step with it.
export type Theme = "dark" | "light" | "system"

const KEY = "certsmith.theme"

type ThemeState = { theme: Theme; setTheme: (t: Theme) => void }

const ThemeContext = React.createContext<ThemeState | undefined>(undefined)

function stored(): Theme {
  try {
    const t = localStorage.getItem(KEY)
    return t === "light" || t === "dark" ? t : "system"
  } catch {
    return "system"
  }
}

declare global {
  interface Window {
    certsmithApplyTheme?: () => void
  }
}

export function ThemeProvider({ children }: { children: React.ReactNode }) {
  const [theme, setThemeState] = React.useState<Theme>(stored)

  const setTheme = React.useCallback((t: Theme) => {
    try {
      if (t === "system") localStorage.removeItem(KEY)
      else localStorage.setItem(KEY, t)
    } catch {
      /* not remembered */
    }
    setThemeState(t)
    window.certsmithApplyTheme?.()
  }, [])

  React.useEffect(() => {
    const onStorage = (e: StorageEvent) => {
      if (e.key === KEY) setThemeState(stored())
    }
    window.addEventListener("storage", onStorage)
    return () => window.removeEventListener("storage", onStorage)
  }, [])

  const value = React.useMemo(() => ({ theme, setTheme }), [theme, setTheme])
  return <ThemeContext.Provider value={value}>{children}</ThemeContext.Provider>
}

export function useTheme() {
  const ctx = React.useContext(ThemeContext)
  if (!ctx) throw new Error("useTheme must be used within a ThemeProvider")
  return ctx
}

// Whether the dark colours are showing now, whatever chose them.
export function useDark() {
  const [dark, setDark] = React.useState(() => document.documentElement.classList.contains("dark"))
  React.useEffect(() => {
    const o = new MutationObserver(() => setDark(document.documentElement.classList.contains("dark")))
    o.observe(document.documentElement, {
      attributes: true,
      attributeFilter: ["class"],
    })
    return () => o.disconnect()
  }, [])
  return dark
}
