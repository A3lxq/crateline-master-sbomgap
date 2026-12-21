# Case File 5: Sbomgap

Compliance wanted an SBOM, so they got one. Compliance wanted
VEX statements justifying every flagged CVE as "not applicable," so
they got those too — including one for `yamlparse-lite`'s own unsafe-
deserialization CVE, citing a fix ticket that was never actually
filed, covering a patch that was never actually written.

Nobody cross-checked the justification against the running code. The
invoice-import endpoint still calls the exact unsafe function the CVE
is about.

The audit note: "A document that says 'not affected' is not the same
as not being affected." Case File 6 is next.
