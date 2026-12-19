// Build sbom_tools/static/yaml-editor.js and its licence notices.
// Usage: npm ci && npm run build
import {build} from "esbuild";
import {readFileSync, writeFileSync, readdirSync, existsSync} from "node:fs";
import {join} from "node:path";

const out = "../../sbom_tools/static";
const result = await build({
  entryPoints: ["entry.js"], bundle: true, minify: true, format: "iife",
  globalName: "YamlEditor", target: "es2020", metafile: true,
  outfile: `${out}/yaml-editor.js`,
  banner: {js: "/* sbom-review-kit YAML editor: CodeMirror 6 (MIT) and its dependencies, bundled. Licences: yaml-editor.LICENSES.txt. Source and build: tools/editor/ */"},
});

// every package that ended up in the bundle, with its licence text
const pkgs = new Map();
for (const file of Object.keys(result.metafile.inputs)) {
  const m = file.match(/node_modules[\\/]((?:@[^\\/]+[\\/])?[^\\/]+)/);
  if (m) pkgs.set(m[1].replace(/\\/g, "/"), join("node_modules", m[1]));
}
let text = "Third-party code bundled in yaml-editor.js\n==========================================\n";
for (const [name, dir] of [...pkgs].sort()) {
  const meta = JSON.parse(readFileSync(join(dir, "package.json"), "utf8"));
  const lic = readdirSync(dir).find(f => /^licen[cs]e/i.test(f));
  text += `\n${name} ${meta.version} (${meta.license})\n${"-".repeat(40)}\n`;
  text += lic ? readFileSync(join(dir, lic), "utf8").trim() + "\n" : "(no licence file in the package)\n";
}
writeFileSync(`${out}/yaml-editor.LICENSES.txt`, text);
console.log(`yaml-editor.js: ${pkgs.size} packages bundled`);
