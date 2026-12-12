import assert from "node:assert/strict"
import fs from "node:fs"
import path from "node:path"
import vm from "node:vm"
import { fileURLToPath } from "node:url"

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const ROOT = path.resolve(__dirname, "..")

function loadModel() {
  const src = fs.readFileSync(path.join(ROOT, "CertModel.js"), "utf8").replace(/^\s*\.pragma\s+library\s*$/m, "")
  const sandbox = {}
  vm.createContext(sandbox)
  vm.runInContext(src, sandbox, { filename: "CertModel.js" })
  return sandbox
}

const M = loadModel()

const demo = M.buildDemoState()
assert.equal(M.computeBarState({ total: 0 }), "idle")
assert.equal(M.computeBarState(demo.summary), "warning")
assert.equal(M.computeBarState({ total: 2, alertCount: 1, criticalCount: 0, changedCount: 1, expiredCount: 0, expiringCount: 0, unverifiedCount: 0, errorCount: 0 }), "critical")
assert.equal(M.computeBarState({ total: 2, alertCount: 0, criticalCount: 0, changedCount: 0, expiredCount: 0, expiringCount: 0, unverifiedCount: 0, errorCount: 0 }), "ok")

assert.equal(M.shortFingerprint("AA:BB:CC:DD:EE:FF:00:11:22:33:44:55"), "AA:BB:CC:DD:EE:FF…44:55")
const tip = M.buildBarTooltip(demo.summary, { title: "CertLens", attention: "%1 alert(s) · %2 expired/changed · %3 expiring", hint: "<script>" })
assert.ok(tip.includes("1 alert(s) · 0 expired/changed · 1 expiring"))
assert.ok(tip.includes("&lt;script&gt;"))

for (const fname of ["BarWidget.qml", "CertPanelContent.qml", "CertLensIcon.qml", "PlainText.qml"]) {
  const src = fs.readFileSync(path.join(ROOT, fname), "utf8")
  assert.ok(!src.includes("IconButton"), `${fname} must not reference non-existent IconButton`)
  assert.ok(!src.includes("pluginSettings"), `${fname} must use setting(...) not pluginSettings`)
  assert.ok(!/\bText\s*\{/.test(src) || fname === "PlainText.qml", `${fname} must use PlainText instead of raw Text`)
}

const locales = ["en", "da", "de", "es", "fr", "ja", "pt-BR"]
const enKeys = Object.keys(JSON.parse(fs.readFileSync(path.join(ROOT, "i18n/en.json"), "utf8"))).sort()
for (const loc of locales) {
  const data = JSON.parse(fs.readFileSync(path.join(ROOT, `i18n/${loc}.json`), "utf8"))
  assert.deepEqual(Object.keys(data).sort(), enKeys, `i18n/${loc}.json keys must match en.json`)
  for (const k of enKeys) {
    assert.ok(typeof data[k] === "string" && data[k].trim().length > 0, `i18n/${loc}.json:${k} must be non-empty`)
  }
}

console.log("cert_model_test.mjs: ALL TESTS PASSED")
