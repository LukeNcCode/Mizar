# Translating Mizar (Localization Guide)

Mizar follows the standard open-source **BCP 47 flat JSON locales** convention (`crates/mizar-gui/ui/locales/`), making translations straightforward to maintain via GitHub Pull Requests, Crowdin, or Weblate.

## Directory Layout

```text
crates/mizar-gui/ui/locales/
├── index.json     # Registry of built-in languages shown in the language menu
├── en.json        # Canonical English source of truth (fallback for missing keys)
├── zh-CN.json     # Simplified Chinese
├── zh-TW.json     # Traditional Chinese
└── ja.json        # Japanese
```

- Every `.json` file is a **flat `key -> string` UTF-8 JSON object** with dot-namespaced keys (e.g., `"cmd.extractAll"`, `"pack.tierBalTitle"`).
- Interpolation placeholders use curly braces (`{count}`, `{path}`, `{ms}`). Keep placeholder names identical to `en.json` — only translate the surrounding text.

## Live Preview Without Compiling (For Translators)

You do **not** need Rust or a compiler to test a translation live in Mizar:

1. Open Mizar and click the language button in the top-right toolbar → **Open custom locales folder...**
   - Default path on Windows: `%APPDATA%\Mizar\locales\`
   - Portable builds also scan `<mizar-gui-dir>\locales\`
2. Copy [`en.json`](../crates/mizar-gui/ui/locales/en.json) into that folder and rename it to your BCP 47 language code (for example `de.json`, `fr.json`, `ko.json`, `es.json`, or `zh-CN.json` to override a built-in language).
3. Translate the string values in any text editor. For a new language code, you may optionally add `"_language_name": "Deutsch"` to set its menu display label.
4. Click **Reload custom translations** in Mizar's language menu and select your language to preview immediately without restarting.

## Contributing a Language via Pull Request

1. Copy `crates/mizar-gui/ui/locales/en.json` to `crates/mizar-gui/ui/locales/<bcp47-code>.json` (e.g., `de.json`, `ko.json`, `pt-BR.json`).
2. Translate all string values while preserving every `{placeholder}` name verbatim.
3. Register your locale in `crates/mizar-gui/ui/locales/index.json`:
   ```json
   {
     "code": "de",
     "name": "German",
     "nativeName": "Deutsch",
     "shortLabel": "DE",
     "file": "de.json"
   }
   ```
4. Run the automated parity check to verify JSON validity, 100% key coverage, and placeholder consistency:
   ```bash
   cargo test -p mizar-gui builtin_locales_are_valid_and_in_parity_with_en
   ```
5. Open a Pull Request on GitHub!
