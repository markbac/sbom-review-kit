# YAML editor bundle

Builds `sbom_tools/static/yaml-editor.js`, the editor in the UI's YAML tab:
[CodeMirror 6](https://codemirror.net/) with `@codemirror/lang-yaml`,
bundled with esbuild into one file, plus `yaml-editor.LICENSES.txt` with
the licence of every package in it (all MIT).

The built files are committed, so using the kit needs no Node.js. Rebuild
only to change or upgrade the editor:

```bash
cd tools/editor
npm ci --ignore-scripts      # exact versions from package-lock.json
npm run build                # writes ../../sbom_tools/static/
```

To upgrade, change the versions in `package.json`, run `npm install
--ignore-scripts`, rebuild, check the YAML tab, and record the new
versions (and the review) for CodeMirror in the root `components.yaml`.

`entry.js` is the only code here: it creates the editor and exposes
`YamlEditor.create(parent, {onChange, onApply})` returning `get`, `set`,
`showError`, `clearError` and `focus`. If the bundle is missing the UI
uses a plain text box instead.
