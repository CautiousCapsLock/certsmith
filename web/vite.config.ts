import { existsSync, readdirSync, readFileSync, writeFileSync } from "node:fs"
import { dirname, join, resolve, sep } from "node:path"
import type { Plugin } from "vite"
import tailwindcss from "@tailwindcss/vite"
import react from "@vitejs/plugin-react"
import { defineConfig } from "vite"

// The page is built into internal/web/static, which the Go program embeds, so building CertSmith
// needs no Node. The files are committed; CI checks that they match this source.
//
// Fixed file names (no content hashes): the server sends every file with Cache-Control: no-store, and
// fixed names keep the committed output to the same few files from one build to the next.
//
// `npm run dev` serves the page with live reload and passes /api to a CertSmith running locally
// (CERTSMITH_URL, https://127.0.0.1:8443 by default).
// bundledPackages writes the npm packages whose code or styles end up in the built page, each with its
// licence texts, to bundled-packages.json. scripts/notices (Go) reads that file, so the third-party
// notices cover the page as well as the binary without needing Node.
//
// Packages that only produce styles through Tailwind (tailwindcss itself, tw-animate-css, shadcn's
// stylesheet) are not modules of the bundle, so they are named here.
const STYLE_PACKAGES = ["tailwindcss", "tw-animate-css", "shadcn"]

type Pkg = {
  name: string
  version: string
  license: string
  texts: { name: string; text: string }[]
}

function packageRoot(id: string): string | null {
  const i = id.lastIndexOf(sep + "node_modules" + sep)
  if (i < 0) return null
  const rest = id.slice(i + 14).split(sep)
  const parts = rest[0].startsWith("@") ? rest.slice(0, 2) : rest.slice(0, 1)
  return join(id.slice(0, i + 14), ...parts)
}

function readPkg(root: string): Pkg {
  const pj = JSON.parse(readFileSync(join(root, "package.json"), "utf8"))
  const texts = readdirSync(root)
    .filter((f) => /^(licen[sc]e|copying|notice)(\..*)?$/i.test(f))
    .sort()
    .map((f) => ({ name: f, text: readFileSync(join(root, f), "utf8").trim() }))
  const license = typeof pj.license === "string" ? pj.license : (pj.license?.type ?? "")
  return { name: pj.name, version: pj.version, license, texts }
}

function bundledPackages(out: string): Plugin {
  return {
    name: "certsmith-bundled-packages",
    apply: "build",
    generateBundle() {
      const roots = new Set<string>()
      for (const id of this.getModuleIds()) {
        const r = packageRoot(id.replace(/\?.*$/, ""))
        if (r) roots.add(r)
      }
      for (const name of STYLE_PACKAGES) roots.add(join(dirname(out), "node_modules", name))
      const pkgs = [...roots]
        .filter((r) => existsSync(join(r, "package.json")))
        .map(readPkg)
        // a package's own nested package.json files (ESM/CJS markers) carry no name
        .filter((p) => p.name)
      const seen = new Map<string, Pkg>()
      for (const p of pkgs) seen.set(p.name + "@" + p.version, p)
      const list = [...seen.values()].sort((a, b) => a.name.localeCompare(b.name))
      writeFileSync(out, JSON.stringify(list, null, 2) + "\n")
    },
  }
}

export default defineConfig({
  plugins: [react(), tailwindcss(), bundledPackages(resolve(import.meta.dirname, "bundled-packages.json"))],
  base: "./",
  publicDir: false,
  resolve: {
    alias: {
      "@": resolve(import.meta.dirname, "./src"),
    },
  },
  build: {
    outDir: "../internal/web/static",
    emptyOutDir: false,
    assetsDir: "assets",
    sourcemap: false,
    chunkSizeWarningLimit: 2000,
    rollupOptions: {
      output: {
        entryFileNames: "assets/app.js",
        chunkFileNames: "assets/[name].js",
        assetFileNames: "assets/app.[ext]",
      },
    },
  },
  server: {
    proxy: {
      "/api": {
        target: process.env.CERTSMITH_URL || "https://127.0.0.1:8443",
        secure: false,
        changeOrigin: true,
      },
      "^/(theme\\.js|favicon\\.svg|help\\.html|help/.*|releases/.*|THIRD_PARTY_NOTICES\\.txt)$": {
        target: process.env.CERTSMITH_URL || "https://127.0.0.1:8443",
        secure: false,
        changeOrigin: true,
      },
    },
  },
})
