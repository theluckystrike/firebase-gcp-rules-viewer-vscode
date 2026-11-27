# Firebase & GCP Rules Viewer for VS Code

Inspect `firestore.rules`, `storage.rules`, `firebase.json`, `cloudbuild.yaml` and `app.yaml` files in VS Code without running `firebase`, `gcloud` or signing in to a Google Cloud project. Firebase and GCP configs often slip `allow read, write: if true`, wildcard `match /{document=**}` access, unpinned `:latest` Cloud Build images, plaintext `env` secrets, or missing `secure: always` handlers into production. This extension parses those manifests locally in plain JavaScript with zero network or CLI calls.

![Firebase & GCP Rules Viewer showing Firestore security rules, Cloud Build steps and static findings](images/screenshot.png)

## What it opens

- `firestore.rules` and `storage.rules`: `rules_version`, `service` blocks, nested `match` paths, helper `function` definitions, and `allow` predicates with open-access detection.
- `firebase.json`: `hosting` public roots, rewrites, security headers, `firestore` / `storage` rule bindings, `functions` runtimes, and `emulators` ports.
- `cloudbuild.yaml` / `cloudbuild.yml`: build `steps`, container images, `serviceAccount`, `secretEnv`, `substitutions`, and logging/machine options.
- `app.yaml`: App Engine runtime, `handlers` TLS settings, `env_variables` secret hygiene, and scaling bounds.
- Any matching file via the Command Palette or Explorer context menu, with nothing to install and zero cloud or CLI calls.

## The free part

- Summary bar: shows format (`Firestore Security Rules`, `Cloud Storage Rules`, `Firebase Project Config`, `GCP Cloud Build YAML`, or `App Engine YAML`), line count, total entries, rules and paths, build steps, hygiene checks, and static findings.
- Entries table: lists every match path, allow rule, hosting rewrite, Cloud Build step, or env variable with scope, value, and finding status.
- Rules & Paths view: compares Firestore and Storage `match` blocks, allowed operations, and predicate safety.
- Steps & Services view: lists Cloud Build steps, Firebase hosting targets, functions, and App Engine handlers side by side.
- Hygiene Audit view: flags `allow ... if true`, unauthenticated writes, wildcard `/{document=**}` write rules, unpinned `:latest` builder images, plaintext secrets in `env` or `substitutions`, and HTTP-only App Engine handlers.

## The Pro tools, with 1 free try

Pro adds the audit, diff and export steps: generate a Markdown Firebase and GCP security audit for one file or a folder, compare two Firebase or GCP configs in Markdown, or export Markdown and CSV inventories locally. Your first try of each Pro tool is free. Zovo Pro is USD 19 once, and the team licence is USD 59.

## Why not plain text

Firebase and Google Cloud repositories spread access rules, hosting headers and CI build pipelines across `firestore.rules`, `storage.rules`, `firebase.json`, `cloudbuild.yaml` and `app.yaml`, making it easy to miss an `allow write: if true` rule or a leaked API key in `env_variables`. A local inspector puts rules, build steps and static findings in one table.

## More tools by Zovo

See full docs and install options at [vscode.zovo.one/extensions/zovo-firebase-gcp-rules-viewer/](https://vscode.zovo.one/extensions/zovo-firebase-gcp-rules-viewer/), browse all Zovo VS Code extensions at [vscode.zovo.one](https://vscode.zovo.one/), or explore [Zovo Pro](https://vscode.zovo.one/pro/).
