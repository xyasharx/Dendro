"""Regression tests for Component 32 documentation and GitHub Pages site hardening."""

from __future__ import annotations

import base64
import hashlib
import html
import json
import re
import shutil
import struct
import subprocess
import textwrap
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlsplit

import defusedxml.ElementTree as ET
import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
DOCS_DIR = REPO_ROOT / "docs"
INDEX_HTML = DOCS_DIR / "index.html"
STYLE_CSS = DOCS_DIR / "assets" / "style.css"
SITE_JS = DOCS_DIR / "assets" / "site.js"
SITEMAP_XML = DOCS_DIR / "sitemap.xml"
README_MD = REPO_ROOT / "README.md"
SECURITY_MD = REPO_ROOT / "SECURITY.md"
AGENTS_MD = REPO_ROOT / "AGENTS.md"

_VOID_ELEMENTS = frozenset(
    {
        "area",
        "base",
        "br",
        "col",
        "embed",
        "hr",
        "img",
        "input",
        "link",
        "meta",
        "param",
        "source",
        "track",
        "wbr",
    }
)


class _HtmlAuditor(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=False)
        self.stack: list[tuple[str, int]] = []
        self.ids: dict[str, tuple[str, int]] = {}
        self.duplicate_ids: list[tuple[str, int]] = []
        self.id_refs: list[tuple[str, str, int]] = []
        self.hrefs: list[tuple[str, int]] = []
        self.errors: list[str] = []
        self.inline_styles: list[tuple[str, int]] = []
        self.inline_handlers: list[tuple[str, str, int]] = []
        self.unsafe_blank_targets: list[tuple[str, int]] = []
        self.metas: list[dict[str, str]] = []
        self.sources: list[dict[str, str]] = []
        self.imgs: list[dict[str, str]] = []
        self.script_tags: list[tuple[dict[str, str], str]] = []
        self._active_script: dict[str, str] | None = None
        self._script_buf: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        line, _ = self.getpos()
        attr_map: dict[str, str] = {}
        for key, value in attrs:
            key_l = key.lower()
            val = "" if value is None else value
            attr_map[key_l] = val
            if key_l == "style":
                self.inline_styles.append((tag, line))
            if key_l.startswith("on"):
                self.inline_handlers.append((tag, key_l, line))

        if "id" in attr_map:
            ident = attr_map["id"]
            if ident in self.ids:
                self.duplicate_ids.append((ident, line))
            self.ids[ident] = (tag, line)

        for ref_attr in ("aria-labelledby", "aria-controls", "aria-describedby", "for"):
            if ref_attr in attr_map:
                for token in attr_map[ref_attr].split():
                    self.id_refs.append((ref_attr, token, line))

        if "href" in attr_map:
            self.hrefs.append((attr_map["href"], line))

        if attr_map.get("target") == "_blank":
            rel_tokens = set(attr_map.get("rel", "").split())
            if "noopener" not in rel_tokens:
                self.unsafe_blank_targets.append((tag, line))

        if tag == "figcaption" and (not self.stack or self.stack[-1][0] != "figure"):
            parent = self.stack[-1] if self.stack else None
            self.errors.append(
                f"L{line}: <figcaption> must be a child of <figure>, not {parent}"
            )

        if tag == "meta":
            self.metas.append(attr_map)
        elif tag == "source":
            self.sources.append(attr_map)
        elif tag == "img":
            self.imgs.append(attr_map)
        elif tag == "script":
            self._active_script = attr_map
            self._script_buf = []

        if tag not in _VOID_ELEMENTS:
            self.stack.append((tag, line))

    def handle_data(self, data: str) -> None:
        if self._active_script is not None:
            self._script_buf.append(data)

    def handle_endtag(self, tag: str) -> None:
        line, _ = self.getpos()
        if tag == "script" and self._active_script is not None:
            self.script_tags.append((self._active_script, "".join(self._script_buf)))
            self._active_script = None
        if tag in _VOID_ELEMENTS:
            return
        if not self.stack or self.stack[-1][0] != tag:
            top = self.stack[-1] if self.stack else None
            self.errors.append(f"L{line}: unexpected </{tag}> (open: {top})")
        else:
            self.stack.pop()


def _parse_index() -> tuple[str, _HtmlAuditor]:
    text = INDEX_HTML.read_text(encoding="utf-8")
    auditor = _HtmlAuditor()
    auditor.feed(text)
    auditor.close()
    return text, auditor


def _webp_dimensions(path: Path) -> tuple[int, int]:
    data = path.read_bytes()
    assert data[:4] == b"RIFF" and data[8:12] == b"WEBP", f"Not WebP: {path}"
    chunk = data[12:16]
    if chunk == b"VP8X":
        width = 1 + int.from_bytes(data[24:27], "little")
        height = 1 + int.from_bytes(data[27:30], "little")
        return width, height
    raise AssertionError(f"Unsupported WebP chunk {chunk!r} in {path}")


def _png_dimensions(path: Path) -> tuple[int, int]:
    data = path.read_bytes()
    assert data[:8] == b"\x89PNG\r\n\x1a\n", f"Not PNG: {path}"
    width, height = struct.unpack(">II", data[16:24])
    return int(width), int(height)


def _contrast_ratio(fg_hex: str, bg_hex: str) -> float:
    def _lum(value: str) -> float:
        raw = value.lstrip("#")
        channels = [int(raw[i : i + 2], 16) / 255.0 for i in (0, 2, 4)]
        linear = [
            c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4
            for c in channels
        ]
        return 0.2126 * linear[0] + 0.7152 * linear[1] + 0.0722 * linear[2]

    lighter, darker = sorted((_lum(fg_hex), _lum(bg_hex)), reverse=True)
    return (lighter + 0.05) / (darker + 0.05)


def test_index_html_structure_and_aria_references() -> None:
    _, auditor = _parse_index()
    assert auditor.stack == []
    assert auditor.errors == []
    assert auditor.duplicate_ids == []
    assert auditor.inline_styles == []
    assert auditor.inline_handlers == []
    assert auditor.unsafe_blank_targets == []

    missing_refs = [ref for ref in auditor.id_refs if ref[1] not in auditor.ids]
    assert missing_refs == []

    missing_anchors = [
        (href, line)
        for href, line in auditor.hrefs
        if href.startswith("#") and href[1:] not in auditor.ids
    ]
    assert missing_anchors == []


def test_index_html_csp_hashes_and_referrer() -> None:
    _, auditor = _parse_index()
    csp_metas = [
        m
        for m in auditor.metas
        if m.get("http-equiv", "").lower() == "content-security-policy"
    ]
    assert len(csp_metas) == 1
    csp = html.unescape(csp_metas[0]["content"])
    directives: dict[str, list[str]] = {}
    for part in csp.split(";"):
        tokens = part.strip().split()
        if tokens:
            directives[tokens[0].lower()] = tokens[1:]

    assert directives["default-src"] == ["'none'"]
    assert directives["base-uri"] == ["'none'"]
    assert directives["form-action"] == ["'none'"]
    assert directives["style-src"] == ["'self'"]
    assert directives["img-src"] == ["'self'"]
    assert "frame-ancestors" not in directives
    assert "'unsafe-inline'" not in csp
    assert "'unsafe-eval'" not in csp

    script_src = set(directives["script-src"])
    assert "'self'" in script_src
    declared_hashes = {tok for tok in script_src if tok.startswith("'sha256-")}

    expected_hashes: set[str] = set()
    external_scripts: list[str] = []
    for attrs, body in auditor.script_tags:
        if attrs.get("type", "").lower() == "application/ld+json":
            continue
        if "src" in attrs:
            external_scripts.append(attrs["src"])
            continue
        digest = base64.b64encode(hashlib.sha256(body.encode("utf-8")).digest()).decode(
            "ascii"
        )
        expected_hashes.add(f"'sha256-{digest}'")

    assert external_scripts == ["assets/site.js"]
    assert declared_hashes == expected_hashes
    assert len(expected_hashes) == 2

    referrer_metas = [
        m for m in auditor.metas if m.get("name", "").lower() == "referrer"
    ]
    assert referrer_metas == [
        {"name": "referrer", "content": "strict-origin-when-cross-origin"}
    ]


def test_index_html_media_dimensions_and_json_ld_parity() -> None:
    text, auditor = _parse_index()
    dark_webp = _webp_dimensions(DOCS_DIR / "assets" / "screenshot-dark.webp")
    light_webp = _webp_dimensions(DOCS_DIR / "assets" / "screenshot-light.webp")
    dark_png = _png_dimensions(DOCS_DIR / "assets" / "screenshot-dark.png")
    og_png = _png_dimensions(DOCS_DIR / "assets" / "og.png")

    webp_sources = [s for s in auditor.sources if s.get("type") == "image/webp"]
    assert len(webp_sources) == 2
    by_id = {s["id"]: (int(s["width"]), int(s["height"])) for s in webp_sources}
    assert by_id["showcase-source-dark"] == dark_webp
    assert by_id["showcase-source-light"] == light_webp

    showcase_img = next(img for img in auditor.imgs if img.get("id") == "showcase-img")
    assert (int(showcase_img["width"]), int(showcase_img["height"])) == dark_png

    meta_props = {m["property"]: m["content"] for m in auditor.metas if "property" in m}
    assert (
        int(meta_props["og:image:width"]),
        int(meta_props["og:image:height"]),
    ) == og_png

    ld_bodies = [
        body
        for attrs, body in auditor.script_tags
        if attrs.get("type") == "application/ld+json"
    ]
    assert len(ld_bodies) == 1
    graph = {node["@type"]: node for node in json.loads(ld_bodies[0])["@graph"]}
    software = graph["SoftwareApplication"]
    assert software["applicationCategory"] == "UtilitiesApplication"

    primary_img = graph["WebPage"]["primaryImageOfPage"]
    assert (primary_img["width"], primary_img["height"]) == dark_webp
    for shot in software["screenshot"]:
        expected = light_webp if shot["url"].endswith("light.webp") else dark_webp
        assert (shot["width"], shot["height"]) == expected

    visible_answers = [
        re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", "", match))).strip()
        for match in re.findall(
            r'<div class="faq-answer">(.*?)</div>', text, flags=re.DOTALL
        )
    ]
    ld_answers = [
        re.sub(r"\s+", " ", q["acceptedAnswer"]["text"]).strip()
        for q in graph["FAQPage"]["mainEntity"]
    ]
    assert visible_answers == ld_answers


def test_docs_assets_svg_sitemap_and_relative_links() -> None:
    icon_svg = DOCS_DIR / "assets" / "icon.svg"
    svg_text = icon_svg.read_text(encoding="utf-8")
    ET.parse(icon_svg)
    assert "<script" not in svg_text.lower()
    assert not re.search(r"\son[a-z]+\s*=", svg_text, flags=re.IGNORECASE)
    assert (
        icon_svg.read_bytes()
        == (REPO_ROOT / "io.github.xyasharx.Dendro.svg").read_bytes()
    )

    ET.parse(SITEMAP_XML)
    assert (DOCS_DIR / ".nojekyll").is_file()

    page = INDEX_HTML.read_text(encoding="utf-8")
    docs_resolved = DOCS_DIR.resolve()
    for target in re.findall(r'(?:src|href|srcset)="([^"]+)"', page):
        for candidate in target.split(","):
            raw_url = candidate.strip().split()[0]
            if raw_url.startswith(("#", "http://", "https://", "mailto:", "data:")):
                continue
            path_part = urlsplit(raw_url).path
            resolved = (DOCS_DIR / path_part).resolve()
            assert resolved == docs_resolved or docs_resolved in resolved.parents
            assert resolved.exists(), f"Missing docs asset: {raw_url}"


def test_style_css_accessibility_and_modern_rules() -> None:
    css = STYLE_CSS.read_text(encoding="utf-8")
    assert css.count("{") == css.count("}")
    assert "-webkit-backdrop-filter: blur(12px);" in css
    assert "@media (prefers-contrast: more)" in css
    assert "html:not(.has-js) .theme-toggle" in css
    assert ".copy-btn.is-error" in css
    assert ".showcase-figure" in css
    assert "scroll-margin-top: 5rem;" in css.split(".requirements {")[1].split("}")[0]
    assert "dendro/ui/theme_palettes.py" in css
    assert "1920px" not in css

    assert _contrast_ratio("#f38ba8", "#3b1e29") >= 4.5
    assert _contrast_ratio("#a61c3c", "#fceef1") >= 4.5
    assert _contrast_ratio("#888ea8", "#1e1e2e") >= 4.5
    assert _contrast_ratio("#595f72", "#eff1f5") >= 4.5


def test_site_js_modern_apis_and_state_machine() -> None:
    js_text = SITE_JS.read_text(encoding="utf-8")
    assert "addListener" not in js_text
    assert "execCommand" not in js_text
    assert "innerHTML" not in js_text

    node = shutil.which("node")
    if node is None:
        pytest.skip("node executable is not installed in this environment")

    subprocess.run([node, "--check", str(SITE_JS)], check=True, timeout=30)

    harness = textwrap.dedent(
        """\
        const assert = require("node:assert/strict");
        const fs = require("node:fs");
        const vm = require("node:vm");

        class Node {}
        class Element extends Node {
          constructor(tag, id = "") {
            super();
            this.tagName = tag;
            this.id = id;
            this.attrs = new Map();
            this.classes = new Set();
            this.listeners = new Map();
            this.children = [];
            this.textContent = "";
            this.media = "";
            this.focused = false;
            this.classList = {
              add: (...cs) => cs.forEach((c) => this.classes.add(c)),
              remove: (...cs) => cs.forEach((c) => this.classes.delete(c)),
              contains: (c) => this.classes.has(c),
              toggle: (c, force) => {
                if (force === undefined) {
                  if (this.classes.has(c)) this.classes.delete(c);
                  else this.classes.add(c);
                } else if (force) this.classes.add(c);
                else this.classes.delete(c);
              },
            };
          }
          setAttribute(k, v) { this.attrs.set(k, String(v)); }
          getAttribute(k) { return this.attrs.has(k) ? this.attrs.get(k) : null; }
          addEventListener(type, fn) {
            if (!this.listeners.has(type)) this.listeners.set(type, []);
            this.listeners.get(type).push(fn);
          }
          dispatch(type, event = {}) {
            for (const fn of this.listeners.get(type) || []) fn(event);
          }
          focus() { this.focused = true; }
          contains(other) {
            if (other === this) return true;
            return this.children.some((c) => c.contains(other));
          }
          closest(sel) {
            return sel === "a" && this.tagName === "A" ? this : null;
          }
        }

        const root = new Element("HTML");
        const themeBtn = new Element("BUTTON", "theme-toggle");
        const lightSrc = new Element("SOURCE", "showcase-source-light");
        const darkSrc = new Element("SOURCE", "showcase-source-dark");
        const darkMeta = new Element("META", "theme-color-dark");
        const lightMeta = new Element("META", "theme-color-light");
        const navToggle = new Element("BUTTON", "nav-toggle");
        navToggle.setAttribute("aria-expanded", "false");
        const navLinks = new Element("DIV", "site-nav-links");
        const navLinkA = new Element("A");
        navLinks.children.push(navLinkA);
        const header = new Element("HEADER");
        header.children.push(navToggle, navLinks, themeBtn);
        const outside = new Element("DIV");

        const codeBlock = new Element("DIV");
        const copyBtn = new Element("BUTTON");
        copyBtn.textContent = "Copy";
        const copyStatus = new Element("SPAN");
        const pre = new Element("PRE");
        const cmd1 = new Element("SPAN");
        cmd1.textContent = "sudo dnf copr enable xyasharx/dendro -y";
        const cmd2 = new Element("SPAN");
        cmd2.textContent = "sudo dnf install dendro -y";
        pre.querySelectorAll = (sel) => (sel === ".cmd" ? [cmd1, cmd2] : []);
        codeBlock.querySelector = (sel) => ({ ".copy-btn": copyBtn, ".copy-status": copyStatus, pre }[sel] || null);

        const byId = new Map(
          [themeBtn, lightSrc, darkSrc, darkMeta, lightMeta, navToggle, navLinks].map((e) => [e.id, e])
        );
        const docListeners = new Map();
        const timers = new Map();
        let nextTimerId = 1;
        let selectedElement = null;

        const mqlMap = new Map();
        const makeMql = (q) => {
          const listeners = [];
          const mql = {
            matches: false,
            addEventListener: (t, fn) => { if (t === "change") listeners.push(fn); },
            fire: (matches) => { mql.matches = matches; listeners.forEach((fn) => fn({ matches })); },
          };
          mqlMap.set(q, mql);
          return mql;
        };

        const pendingWrites = [];
        const navObj = {
          clipboard: {
            writeText: (txt) => new Promise((resolve, reject) => pendingWrites.push({ txt, resolve, reject })),
          },
        };

        const sandbox = {
          Node,
          Element,
          navigator: navObj,
          localStorage: {
            setItem() { throw new Error("SecurityError"); },
          },
          document: {
            documentElement: root,
            getElementById: (id) => byId.get(id) || null,
            querySelector: (sel) => (sel === ".site-header" ? header : null),
            querySelectorAll: (sel) => (sel === ".code-block" ? [codeBlock] : []),
            addEventListener: (t, fn) => {
              if (!docListeners.has(t)) docListeners.set(t, []);
              docListeners.get(t).push(fn);
            },
            createRange: () => ({ selectNodeContents: (el) => { selectedElement = el; } }),
          },
          window: {
            matchMedia: makeMql,
            setTimeout: (fn) => { const id = nextTimerId++; timers.set(id, fn); return id; },
            clearTimeout: (id) => { timers.delete(id); },
            getSelection: () => ({ removeAllRanges() {}, addRange() {} }),
          },
        };
        const fireDoc = (t, ev) => (docListeners.get(t) || []).forEach((fn) => fn(ev));

        vm.runInNewContext(fs.readFileSync(process.argv[1], "utf8"), sandbox);

        // 1. OS preference changes reflected before explicit toggle
        assert.equal(themeBtn.getAttribute("aria-pressed"), "false");
        mqlMap.get("(prefers-color-scheme: light)").fire(true);
        assert.equal(themeBtn.getAttribute("aria-pressed"), "true");
        assert.equal(themeBtn.getAttribute("aria-label"), "Switch to dark theme");

        // 2. Explicit toggle works even when localStorage throws, and pins media attrs
        themeBtn.dispatch("click");
        assert.equal(root.getAttribute("data-theme"), "dark");
        assert.equal(darkSrc.media, "all");
        assert.equal(lightSrc.media, "not all");
        assert.equal(darkMeta.media, "all");
        assert.equal(lightMeta.media, "not all");

        // 3. Disclosure menu open, inside click stays open, Escape closes with focus return
        navToggle.dispatch("click");
        assert.equal(navToggle.getAttribute("aria-expanded"), "true");
        assert.equal(navLinks.classList.contains("is-open"), true);
        fireDoc("click", { target: navToggle });
        assert.equal(navToggle.getAttribute("aria-expanded"), "true");
        fireDoc("keydown", { key: "Escape" });
        assert.equal(navToggle.getAttribute("aria-expanded"), "false");
        assert.equal(navToggle.focused, true);

        // Link click, outside click, and desktop breakpoint close menu
        navToggle.dispatch("click");
        navLinks.dispatch("click", { target: navLinkA });
        assert.equal(navToggle.getAttribute("aria-expanded"), "false");
        navToggle.dispatch("click");
        fireDoc("click", { target: outside });
        assert.equal(navToggle.getAttribute("aria-expanded"), "false");
        navToggle.dispatch("click");
        mqlMap.get("(min-width: 44.01rem)").fire(true);
        assert.equal(navToggle.getAttribute("aria-expanded"), "false");

        // 4. Copy button: out-of-order stale rejection does not clobber newer success
        (async () => {
          copyBtn.dispatch("click");
          copyBtn.dispatch("click");
          assert.equal(pendingWrites.length, 2);
          assert.equal(
            pendingWrites[0].txt,
            "sudo dnf copr enable xyasharx/dendro -y\\nsudo dnf install dendro -y"
          );
          pendingWrites[1].resolve();
          await Promise.resolve();
          assert.equal(copyBtn.textContent, "Copied");
          assert.equal(copyBtn.classList.contains("is-copied"), true);

          pendingWrites[0].reject(new Error("NotAllowedError"));
          await Promise.resolve();
          await Promise.resolve();
          assert.equal(copyBtn.textContent, "Copied");
          assert.equal(copyBtn.classList.contains("is-error"), false);

          // Timer resets cleanly
          for (const fn of Array.from(timers.values())) fn();
          assert.equal(copyBtn.textContent, "Copy");
          assert.equal(copyStatus.textContent, "");

          // Latest rejection surfaces visible error & selects command text
          selectedElement = null;
          copyBtn.dispatch("click");
          pendingWrites[2].reject(new Error("NotAllowedError"));
          await Promise.resolve();
          await Promise.resolve();
          assert.equal(copyBtn.textContent, "Copy failed");
          assert.equal(copyBtn.classList.contains("is-error"), true);
          assert.equal(selectedElement, pre);

          // Missing Clipboard API falls back visibly and selects command text
          delete navObj.clipboard;
          selectedElement = null;
          copyBtn.dispatch("click");
          assert.equal(copyBtn.textContent, "Selected");
          assert.equal(copyBtn.classList.contains("is-error"), true);
          assert.equal(selectedElement, pre);
        })().catch((err) => {
          console.error(err);
          process.exit(1);
        });
        """
    )
    subprocess.run([node, "-e", harness, str(SITE_JS)], check=True, timeout=30)


def test_markdown_docs_relative_links_and_accuracy() -> None:
    for doc_path in (README_MD, SECURITY_MD, AGENTS_MD):
        text = doc_path.read_text(encoding="utf-8")
        for match in re.finditer(r'(?:\]\(|src="|href=")([^)"\s#]+)', text):
            target = match.group(1)
            if target.startswith(("http://", "https://", "mailto:", "data:")):
                continue
            assert (REPO_ROOT / target).exists(), (
                f"Broken link {target!r} in {doc_path.name}"
            )

    security = SECURITY_MD.read_text(encoding="utf-8")
    assert "Renovate" not in security
    assert "update-release-pins.yml" in security
    assert "dendro-repo-helper" in security
    assert "dendro-versionlock-helper" in security
    assert "dendro-mark-helper" in security

    agents = AGENTS_MD.read_text(encoding="utf-8")
    assert "90 test files" not in agents
    assert "74 test files" not in agents
    assert "(ci, pages, release, update-release-pins)" in agents
    assert "docs/index.html" in agents
    assert "dendro/core/rpm_workers.py" in agents
    assert "def _query_native_librpm(" in (
        REPO_ROOT / "dendro" / "core" / "rpm_workers.py"
    ).read_text(encoding="utf-8")

    readme = README_MD.read_text(encoding="utf-8")
    assert "${XDG_CONFIG_HOME:-~/.config}/dendro/github_pat" in readme
    assert "bandit -q -c pyproject.toml -r dendro tools setup.py -lll" in readme
    assert "python3 -m mypy" in readme
    assert "ci/prepare_appstream_validator.sh" in readme
    assert "getfedora.org" not in readme
    assert "versionlock" in readme and "install-reason" in readme
