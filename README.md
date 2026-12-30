# APKDiff

**Know what changed before you update.** — **Descubre qué cambió antes de actualizar.**

APKDiff is a local, open-source Android APK comparison tool for Windows, macOS and Linux. Version **0.1.0** introduced a desktop application and command-line tool; v0.2.0 adds a browser edition. A native Android app is not available yet. It never installs, runs or uploads the selected APK.

## Quick start / Inicio rápido

Install Python 3.11+ from [python.org](https://www.python.org/downloads/) (Tkinter is required for the optional desktop GUI; on Debian/Ubuntu install python3-tk).

```bash
python apkdiff.py --gui
python apkdiff.py old.apk new.apk
python apkdiff.py downloaded.apk
```

Choose the two files, click **Comparar**, review the report, optionally export JSON. No pip dependencies for the core. To verify APK signatures, install Google Android SDK Build Tools and add the official [apksigner](https://developer.android.com/tools/apksigner) to PATH or pass `--apksigner /path/to/apksigner`. Without it the status is explicitly **not_checked**.

### What it compares

- APK SHA-256, package identifier, versions and target SDK (when present).
- Added and removed declared permissions, components, explicitly exported components.
- Current signing-certificate SHA-256 digests, only when the official verifier succeeds.
- Admits ordinary binary Android manifests and bounded plain XML fixtures.

The report is a static snapshot, not a verdict on safety. A matching certificate does not establish trust without a trusted reference; changes may be a valid key rotation. Manifest declarations are not runtime grants. Implicitly exported components, signing lineage, split APKs, APK sets, trackers and behavioral/malware detection are not supported in v0.1. Do not use this tool to replace Play Protect or justify installing untrusted software.

## Español

APKDiff compara dos archivos APK **sin instalarlos**. Elige una versión anterior obtenida de una fuente confiable y una actualización, revisa los permisos añadidos y los cambios de componentes. La comparación de certificados solo se realiza si apksigner verifica ambas APK; una coincidencia no demuestra que el software sea seguro. La interfaz de escritorio está en español y la salida JSON utiliza claves estables en inglés.

## Tests

```bash
python -m unittest -v
```

Tests use synthetic APK-like archives, including a binary manifest, malformed input, duplicate manifests and permission changes. No real private apps or credentials are included. Official signature verification requires an installed Android SDK; the first release's local tests do not exercise a real signed APK.

## Roadmap

- Android native APK and accessibility review.
- Real signed fixture tests, signing lineage, split APK support.
- Side-by-side report with explanatory permission labels.
- Optional CI integration for developers.

## Contributing

Report bugs and feature requests via [Issues](https://github.com/bryanpdro-bit/apkdiff/issues). Use synthetic examples, not confidential APKs or signed production artifacts. See [SECURITY.md](SECURITY.md). MIT license.

## Browser edition / Versión web (v0.2.0)

[Open APKDiff in your browser](https://bryanpdro-bit.github.io/apkdiff/). No Python or account needed. Select an APK and optionally a trusted reference; compare manifest declarations and file hashes. APKs are read locally, with a 128 MiB cap per file; the page has no outbound network connections for analysis. Browser support for raw DEFLATE and Web Crypto is required. ZIP64, split APKs and signature verification are **not** supported in the web edition. Use the desktop version and official Android SDK apksigner for signature checks.

For local operation, clone the repository and run `python -m http.server 8000 --bind 127.0.0.1 --directory web`, then open `http://127.0.0.1:8000`. Test with `node --test web/test.mjs`. GitHub Pages deploys the static browser edition via Actions; the desktop edition remains available.

En español: la herramienta web compara APK sin subirlas ni instalarlas. No garantiza que una aplicación sea segura y no comprueba su firma en el navegador.

The same browser interface is available at the repository's Pages root and under `/web/` on branch-based hosting.
