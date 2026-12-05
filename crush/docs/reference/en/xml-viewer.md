### XML Viewer

Parses XML into a collapsible tree. Android `<map>`-style preference files are flattened for easier reading. Text after a child element is that child's `@tail`. An entity reference is a row `&name;` with the value the document's internal DTD declares for it in `@declared` (in attribute values, the XML library always shows the replacement text). Malformed XML shows an error node rather than crashing; a document past a limit of the XML library (more than 256 levels, a text node over 10 MB) says it is that limit, not malformed.

