### ABX Viewer

Decodes Android Binary XML (ABX) format used in Android system and app settings directories. The reconstructed-XML pane is pretty-printed and has a Ctrl+F search bar (regex/case options, hit navigation). Files with multiple top-level elements and no enclosing root (e.g. `settings_secure.xml`) are wrapped in a synthetic `<abx-root>` so they still resolve to a tree.

**Hex provenance** — **Show Hex** opens the hex view over the file; selecting a tree row highlights the tokens it was decoded from: an element from its start tag to its end tag, its tag row both tag tokens, an attribute its attribute token, text its TEXT or CDATA tokens, and each entry a `<map>` lists by name its value attribute, text or element. Clicking a byte selects the deepest row it belongs to.
