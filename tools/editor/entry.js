// The YAML tab's editor: CodeMirror 6 with YAML highlighting, line
// numbers, folding, search (Ctrl+F), undo and two-space indentation.
// Built into sbom_tools/static/yaml-editor.js; see README.md here.
import {basicSetup} from "codemirror";
import {EditorView, keymap} from "@codemirror/view";
import {EditorState} from "@codemirror/state";
import {indentWithTab} from "@codemirror/commands";
import {indentUnit} from "@codemirror/language";
import {yaml} from "@codemirror/lang-yaml";
import {setDiagnostics} from "@codemirror/lint";

// create(parent, {onChange, onApply}) -> {get, set, showError, clearError, focus}
export function create(parent, opts = {}) {
  const extensions = [
        basicSetup,
        yaml(),
        indentUnit.of("  "),
        EditorState.tabSize.of(2),
        keymap.of([
          {key: "Mod-Enter", run: () => { opts.onApply && opts.onApply(); return true; }},
          indentWithTab,
        ]),
        EditorView.updateListener.of(u => { if (u.docChanged && opts.onChange) opts.onChange(); }),
        EditorView.theme({
          "&": {height: "100%", fontSize: "13px", border: "1px solid #d8dde5", borderRadius: "6px", background: "#fff"},
          ".cm-scroller": {fontFamily: "ui-monospace, SFMono-Regular, Consolas, monospace", lineHeight: "1.45"},
          "&.cm-focused": {outline: "2px solid #dbe7fb"},
        }),
      ];
  const view = new EditorView({parent, state: EditorState.create({doc: "", extensions})});
  const api = {
    view,
    get: () => view.state.doc.toString(),
    // replace the whole text with a fresh state, so undo can't go back past it
    set(text) { view.setState(EditorState.create({doc: text, extensions})); },
    // mark a parse error at 1-based line/column and move the cursor there
    showError(message, line, column) {
      const doc = view.state.doc;
      const ln = doc.line(Math.min(Math.max(line || 1, 1), doc.lines));
      const from = Math.min(ln.from + Math.max((column || 1) - 1, 0), ln.to);
      view.dispatch(setDiagnostics(view.state, [{from, to: Math.max(from, ln.to), severity: "error", message}]));
      view.dispatch({selection: {anchor: from}, effects: EditorView.scrollIntoView(from, {y: "center"})});
    },
    clearError() { view.dispatch(setDiagnostics(view.state, [])); },
    focus() { view.focus(); },
  };
  return api;
}
