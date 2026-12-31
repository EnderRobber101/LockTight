#!/usr/bin/env python3
"""Build LockTight's static GitHub Pages site from docs/*.md."""

import argparse
import html
import os
import re
import shutil
from pathlib import Path
import markdown

REPO_URL = "https://github.com/EnderRobber101/LockTight"
RELEASE_TAG = "v1.1.1"
DMG_FILENAME = "LockTight-1.1.1-build-3.dmg"
DMG_SHA256 = "bd82458304a92e4ba762cee19b800363769b970d41160b30441a00beadad3c53"

# Ordered list of docs: (filename, slug, sidebar title, short description)
DOCS = [
    ("SETUP.md", "setup", "Setup Guide", "First-time install, Google Drive connection, creating a vault, adding another Mac, updating, and FAQ."),
    ("USAGE.md", "usage", "Usage & CLI Reference", "Building from source, Mac app walkthrough, full CLI & Finder mount reference, backups, and local storage."),
    ("GOOGLE_OAUTH_SETUP.md", "google-oauth-setup", "Google OAuth Setup", "Manual step-by-step Google Cloud Desktop OAuth client setup and troubleshooting."),
    ("LIMITS.md", "limits", "Google Drive & App Limits", "Real-world daily upload/download limits, Google Drive API quota units, and LockTight overhead."),
    ("TESTING.md", "testing", "Testing", "Automated Rust/Swift suites, chaos and scale runs, Finder mount smoke tests, and live Drive scripts."),
    ("ARCHITECTURE.md", "architecture", "Architecture", "System architecture, crate and app module breakdown, and what each test suite verifies."),
    ("DESIGN.md", "design", "Design & Threat Model", "Threat model, cryptographic design, file formats, review findings, and known limitations."),
    ("CRYPTO_REVIEW.md", "crypto-review", "Cryptography Review", "Focused entry point and reading guide for independent cryptographic reviewers."),
    ("RELEASE.md", "release", "Release Checklist", "Release status, upgrade compatibility policy, pre-release checklist, and verification status."),
    ("LOCAL_SHARING.md", "local-sharing", "Local Sharing", "Design, limits, and tests of the optional WebDAV-over-HTTPS sharing on LAN and Tailscale/NetBird subnets."),
    ("PLAN.md", "plan", "Project Plan", "Original phased engineering plan and implementation history."),
]

DOC_SLUG_BY_FILE = {fn.lower(): slug for fn, slug, _, _ in DOCS}


def github_slugify(value: str, separator: str = "-") -> str:
    """Approximate GitHub Markdown heading ID generation."""
    s = value.strip().lower()
    # Keep unicode letters/digits, spaces, and hyphens; drop punctuation
    s = re.sub(r"[^\w\s-]", "", s)
    s = re.sub(r"\s+", separator, s)
    return s


def render_markdown(md_text: str, base: str) -> str:
    # Convert GitHub-style alerts (> [!WARNING], > [!NOTE], etc.) into clean HTML divs
    def convert_alerts(text: str) -> str:
        lines = text.splitlines()
        out = []
        i = 0
        while i < len(lines):
            m = re.match(r"^>\s*\[!(WARNING|CAUTION|IMPORTANT|NOTE|TIP)\]\s*$", lines[i])
            if m:
                kind = m.group(1)
                block = []
                i += 1
                while i < len(lines) and lines[i].startswith(">"):
                    block.append(re.sub(r"^>\s?", "", lines[i]))
                    i += 1
                cls = "callout callout-warn" if kind in ("WARNING", "CAUTION") else "callout"
                inner = markdown.markdown(
                    "\n".join(block),
                    extensions=["fenced_code", "tables", "sane_lists"],
                )
                out.append(f'<div class="{cls}"><div class="callout-title">{kind.title()}</div>{inner}</div>')
            else:
                out.append(lines[i])
                i += 1
        return "\n".join(out)

    prepared = convert_alerts(md_text)
    rendered = markdown.markdown(
        prepared,
        extensions=["fenced_code", "tables", "sane_lists", "toc"],
        extension_configs={"toc": {"slugify": github_slugify}},
    )

    # Rewrite relative .md and LICENSE links to site routes / GitHub URLs
    def rewrite_href(match: re.Match) -> str:
        href = match.group(1)
        if href.startswith(("http://", "https://", "mailto:", "#")):
            return match.group(0)
        path_part, _, frag = href.partition("#")
        frag_suffix = f"#{frag}" if frag else ""
        if path_part.startswith("../"):
            cleaned_up = path_part[3:]
            if cleaned_up == "README.md" and not frag:
                return f'href="{base}/"'
            if cleaned_up in ("LICENSE", "README.md") or cleaned_up.startswith(("crates/", "app/", "scripts/", "vendor/")):
                return f'href="{REPO_URL}/blob/main/{cleaned_up}{frag_suffix}"'
        cleaned = path_part[2:] if path_part.startswith("./") else path_part
        if cleaned in ("LICENSE", "vendor/nfsserve/LICENSE"):
            return f'href="{REPO_URL}/blob/main/{cleaned}{frag_suffix}"'
        name = Path(cleaned).name.lower()
        if name in DOC_SLUG_BY_FILE:
            slug = DOC_SLUG_BY_FILE[name]
            return f'href="{base}/docs/{slug}/{frag_suffix}"'
        return match.group(0)

    rendered = re.sub(r'href="([^"]+)"', rewrite_href, rendered)
    return rendered


def page_shell(title: str, active: str, base: str, body_html: str) -> str:
    def nav_cls(name: str) -> str:
        return ' class="active"' if active == name else ""

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{html.escape(title)}</title>
  <link rel="icon" type="image/png" href="{base}/icon.png">
  <link rel="stylesheet" href="{base}/style.css">
</head>
<body>
  <header class="topbar">
    <div class="topbar-inner">
      <a class="brand" href="{base}/">
        <img src="{base}/icon.png" alt="LockTight icon">
        <span>LockTight</span>
      </a>
      <nav class="nav">
        <a href="{base}/"{nav_cls("home")}>Home</a>
        <a href="{base}/install/"{nav_cls("install")}>Install</a>
        <a href="{base}/docs/"{nav_cls("docs")}>Docs</a>
        <a href="{REPO_URL}" target="_blank" rel="noopener">GitHub ↗</a>
      </nav>
    </div>
  </header>
  {body_html}
  <footer class="footer">
    LockTight · Experimental macOS encrypted storage &amp; backup ·
    <a href="{REPO_URL}" target="_blank" rel="noopener">GitHub</a> ·
    <a href="{REPO_URL}/releases" target="_blank" rel="noopener">Releases</a> ·
    <a href="{base}/privacy/">Privacy</a> ·
    <a href="{base}/terms/">Terms</a> ·
    <a href="{REPO_URL}/blob/main/LICENSE" target="_blank" rel="noopener">Apache 2.0 + Commons Clause</a>
  </footer>
</body>
</html>
"""


def docs_sidebar(base: str, active_slug: str | None) -> str:
    items = []
    idx_cls = ' class="active"' if active_slug is None else ""
    items.append(f'<li><a href="{base}/docs/"{idx_cls}>Overview</a></li>')
    for _, slug, label, _ in DOCS:
        cls = ' class="active"' if active_slug == slug else ""
        items.append(f'<li><a href="{base}/docs/{slug}/"{cls}>{html.escape(label)}</a></li>')
    return (
        '<aside class="sidebar">'
        '<div class="sidebar-title">Documentation</div>'
        f'<ul>{"".join(items)}</ul>'
        "</aside>"
    )


def build_home(base: str) -> str:
    features = [
        ("Post-quantum hybrid encryption",
         "AES-256-GCM in 64 KiB frames, hybrid ML-KEM-1024 + X25519 key wrapping, ML-DSA-87 + Ed25519 catalog signatures, Argon2id passphrase locking, and a 24-word BIP-39 recovery kit."),
        ("Tamper detection & rollback protection",
         "Authenticated AEAD frames, SHA-512 file verification on read/restore, hybrid-signed catalogs with a local rollback high-water mark, and resumable Full Checks."),
        ("Reed–Solomon parity & repair",
         "Configurable parity (default 40+2, ~5% extra space) to rebuild missing or corrupted blobs, plus catalog recovery from your Mac's verified copy."),
        ("Encrypted folder backups",
         "Scheduled encrypted backups of chosen Mac folders using a separate offline key file—your Mac can write backups, while restoring requires the key file."),
        ("Metadata hiding",
         "Files are packed into uniform 256 MiB blobs with random keyed names so Google Drive never sees filenames, folder trees, or individual file sizes."),
        ("Native Finder folder, Local Sharing & menu bar app",
         "Hardened loopback-only NFSv3 mount at ~/LockTight, Touch ID Secure Enclave quick unlock, scheduled or after-changes auto-uploads, optional TLS 1.3 WebDAV Local Sharing (off by default), offline files, and your own least-privilege Google OAuth client."),
    ]
    cards = "".join(
        f'<div class="card"><h3><span class="badge-check">✓</span>{html.escape(t)}</h3><p>{html.escape(d)}</p></div>'
        for t, d in features
    )
    body = f"""
  <main class="container">
    <section class="hero">
      <img class="hero-icon" src="{base}/icon.png" alt="LockTight app icon">
      <h1>LockTight</h1>
      <p class="tagline">
        Experimental post-quantum encrypted storage and backup on your own Google Drive, for macOS.
      </p>
      <div class="pill">Apple silicon (M1+) · macOS 14 or later · Source Available</div>
      <div class="actions">
        <a class="btn btn-primary" href="{base}/install/">Install LockTight</a>
        <a class="btn" href="{base}/docs/">Read the Docs</a>
        <a class="btn" href="{REPO_URL}/releases/latest" target="_blank" rel="noopener">Latest Release ↗</a>
      </div>
    </section>

    <div class="callout callout-warn">
      <div class="callout-title">Experimental project — use at your own risk (data loss is possible)</div>
      <p>
        LockTight is an experimental beta. Its custom container format, hybrid composition, parity code,
        and post-quantum Rust libraries have <strong>not</strong> received an independent third-party
        security or cryptography audit. <strong>Do not store the only copy of anything important in
        LockTight.</strong> Always keep separate backups of irreplaceable data.
      </p>
    </div>

    <section class="section">
      <h2>Features</h2>
      <div class="grid">{cards}</div>
    </section>

    <section class="section">
      <h2>Explore</h2>
      <div class="grid">
        <a class="card card-link" href="{base}/install/">
          <h3>Install &amp; First-Time Setup →</h3>
          <p>Download the macOS installer, verify its SHA-256 checksum, connect your own Google Cloud OAuth client, or build from source.</p>
        </a>
        <a class="card card-link" href="{base}/docs/">
          <h3>Full Documentation →</h3>
          <p>Browse the rendered Markdown guides: Usage &amp; CLI reference, Google OAuth setup, Testing, Architecture, Design, and Cryptography Review.</p>
        </a>
      </div>
    </section>

    <section class="section">
      <div class="callout">
        <div class="callout-title">AI Usage Disclosure</div>
        <p>
          I want to be upfront about how this was built: I used an <strong>LLM</strong> heavily to write
          the Rust engine, SwiftUI Mac app, tests, and docs. That said, <strong>this was not simply
          &ldquo;vibe coded.&rdquo;</strong> I planned out the architecture, threat model, crypto design,
          storage layout, failure modes, and trade-offs up front, directed every stage, and tested it on
          a real Mac and real Google Drive. Because an LLM wrote most of the code and no independent
          outside expert has audited it yet, please treat this as an experimental project.
          <a href="{base}/docs/design/#19-fixes-from-the-developer-review-and-the-security-audit">Read the review history</a>
          or <a href="{base}/docs/crypto-review/">cryptography review guide</a>.
        </p>
      </div>
    </section>
  </main>
"""
    return page_shell("LockTight — Encrypted Storage on Google Drive for macOS", "home", base, body)


def build_install(base: str, setup_md: str) -> str:
    setup_html = render_markdown(setup_md, base)
    body = f"""
  <main class="container narrow">
    <div class="download-box">
      <h2>Download LockTight for macOS</h2>
      <p style="color: var(--muted); margin-top: 0;">
        Requires Apple silicon (M1 or later) and macOS 14+. Signed ad hoc—see step 1 below for allowing the first launch.
      </p>
      <div class="actions" style="justify-content: flex-start; margin: 1rem 0;">
        <a class="btn btn-primary" href="{REPO_URL}/releases/download/{RELEASE_TAG}/{DMG_FILENAME}">Download {DMG_FILENAME}</a>
        <a class="btn" href="{REPO_URL}/releases/latest" target="_blank" rel="noopener">All Release Files ↗</a>
        <a class="btn" href="{base}/docs/usage/#building-from-source">Build from Source</a>
      </div>
      <div class="prose">
        <p style="margin: 0.75rem 0 0.35rem; font-size: 0.9rem;">Verify your download with SHA-256:</p>
        <pre><code>shasum -a 256 ~/Downloads/{DMG_FILENAME}
# Expected:
# {DMG_SHA256}  {DMG_FILENAME}</code></pre>
      </div>
    </div>

    <div class="callout callout-warn">
      <div class="callout-title">Experimental beta — keep separate backups</div>
      <p>
        LockTight has not been independently audited and data loss is possible. Never keep the only copy
        of important files inside LockTight.
      </p>
    </div>

    <div class="doc-meta">
      <span>Source: <code>docs/SETUP.md</code></span>
      <a href="{REPO_URL}/blob/main/docs/SETUP.md" target="_blank" rel="noopener">View raw Markdown on GitHub ↗</a>
    </div>

    <article class="prose">
      {setup_html}
    </article>
  </main>
"""
    return page_shell("Install — LockTight", "install", base, body)


def build_docs_index(base: str) -> str:
    cards = "".join(
        f'<a class="card card-link" href="{base}/docs/{slug}/">'
        f'<h3>{html.escape(label)}</h3>'
        f'<p>{html.escape(desc)}</p>'
        f'<p style="margin-top: 0.5rem; font-size: 0.8rem;"><code>docs/{html.escape(fn)}</code></p>'
        f"</a>"
        for fn, slug, label, desc in DOCS
    )
    body = f"""
  <main class="container">
    <div class="docs-layout">
      {docs_sidebar(base, None)}
      <div class="prose">
        <h1>Documentation</h1>
        <p>
          Every page below is rendered directly from the Markdown files in
          <a href="{REPO_URL}/tree/main/docs" target="_blank" rel="noopener"><code>docs/</code></a>
          whenever <code>main</code> is updated.
        </p>
        <div class="grid">{cards}</div>
      </div>
    </div>
  </main>
"""
    return page_shell("Documentation — LockTight", "docs", base, body)


def build_doc_page(base: str, fn: str, slug: str, label: str, md_text: str) -> str:
    rendered = render_markdown(md_text, base)
    body = f"""
  <main class="container">
    <div class="docs-layout">
      {docs_sidebar(base, slug)}
      <div style="min-width: 0;">
        <div class="doc-meta">
          <span>Source: <code>docs/{html.escape(fn)}</code></span>
          <a href="{REPO_URL}/blob/main/docs/{html.escape(fn)}" target="_blank" rel="noopener">View raw Markdown on GitHub ↗</a>
        </div>
        <article class="prose">
          {rendered}
        </article>
      </div>
    </div>
  </main>
"""
    return page_shell(f"{label} — LockTight Docs", "docs", base, body)


def build_simple_page(base: str, title: str, source_rel: str, md_text: str) -> str:
    rendered = render_markdown(md_text, base)
    body = f"""
  <main class="container narrow">
    <div class="doc-meta">
      <span>Source: <code>{html.escape(source_rel)}</code></span>
      <a href="{REPO_URL}/blob/main/{html.escape(source_rel)}" target="_blank" rel="noopener">View raw Markdown on GitHub ↗</a>
    </div>
    <article class="prose">
      {rendered}
    </article>
  </main>
"""
    return page_shell(f"{title} — LockTight", "", base, body)


def main() -> None:
    parser = argparse.ArgumentParser(description="Build LockTight GitHub Pages site")
    parser.add_argument("--base", default="", help="Base URL path (e.g. /LockTight)")
    parser.add_argument("--out", default="_site", help="Output directory")
    args = parser.parse_args()

    base = args.base.rstrip("/")
    root = Path(__file__).resolve().parent.parent
    docs_dir = root / "docs"
    site_src = root / "site"
    out_dir = (root / args.out).resolve()

    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True)

    # Static assets
    shutil.copy2(site_src / "style.css", out_dir / "style.css")
    shutil.copy2(site_src / "icon.png", out_dir / "icon.png")
    (out_dir / ".nojekyll").write_text("", encoding="utf-8")

    # Home page
    (out_dir / "index.html").write_text(build_home(base), encoding="utf-8")

    # Install page (wraps docs/SETUP.md)
    install_dir = out_dir / "install"
    install_dir.mkdir(parents=True)
    setup_md = (docs_dir / "SETUP.md").read_text(encoding="utf-8")
    (install_dir / "index.html").write_text(build_install(base, setup_md), encoding="utf-8")

    # Privacy Policy & Terms of Service pages
    for slug, title, md_name in [
        ("privacy", "Privacy Policy", "privacy.md"),
        ("terms", "Terms of Service", "terms.md"),
    ]:
        pdir = out_dir / slug
        pdir.mkdir(parents=True)
        md_text = (site_src / md_name).read_text(encoding="utf-8")
        (pdir / "index.html").write_text(
            build_simple_page(base, title, f"site/{md_name}", md_text),
            encoding="utf-8",
        )

    # Docs overview + individual rendered docs pages
    docs_out = out_dir / "docs"
    docs_out.mkdir(parents=True)
    (docs_out / "index.html").write_text(build_docs_index(base), encoding="utf-8")

    for fn, slug, label, _ in DOCS:
        md_path = docs_dir / fn
        if not md_path.exists():
            raise FileNotFoundError(f"Missing expected doc: {md_path}")
        page_dir = docs_out / slug
        page_dir.mkdir(parents=True)
        md_text = md_path.read_text(encoding="utf-8")
        (page_dir / "index.html").write_text(
            build_doc_page(base, fn, slug, label, md_text),
            encoding="utf-8",
        )

    print(f"Built LockTight site in {out_dir} ({len(DOCS) + 5} HTML pages)")


if __name__ == "__main__":
    main()
